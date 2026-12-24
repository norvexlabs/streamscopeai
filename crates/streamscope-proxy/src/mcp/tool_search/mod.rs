//! The tools of a workspace's merged connection: `search` finds the tools its
//! caller can call, `call` calls one of them, and `run_code`, where the workspace
//! has it, runs a program that calls them ([`super::run_code`]).
//!
//! `call` runs nothing here. [`unwrap_call`] turns it into the `tools/call` the
//! client would have sent on the server's own address, before the tool policy,
//! so the rules, the audit and the dispatch see the server and the tool that
//! run, never the wrapper. Everything else the connection answers itself
//! ([`answer`]): it lists tools only, so it has no prompts, no resources and
//! nothing to push.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use futures::{FutureExt, StreamExt};
use serde_json::{Value, json};
use streamscope_core::config::mcp::{McpUpstreamServer, McpVirtualRoute, McpVirtualServer, split_route_prefix};
use streamscope_core::config::tool_names::{MERGED_CALL, MERGED_SEARCH, merged_server_name};
use streamscope_core::guardrail::Reader;
use streamscope_core::mcp::pages;

use super::handler::{AuthCtx, call_cached_by, resolve_upstream_auth, upstream_error_to_jsonrpc};
use super::jsonrpc::{
    AnsweredCode, INVALID_PARAMS, JsonRpcError, JsonRpcRequest, JsonRpcResponse, MCP_TOOL_EXECUTION_ERROR, METHOD_NOT_FOUND, RpcId,
};
use super::screen::Screening;
use super::screen_lists::{ListGuard, Shown};
use super::{modern, run_code, virtual_servers, virtualize};

mod listing;
pub mod rank;
#[cfg(test)]
mod rank_requests;
pub mod signature;

pub(super) const SEARCH: &str = MERGED_SEARCH;
pub(super) const CALL: &str = MERGED_CALL;

/// How long a search waits for the servers' lists, all together. It then answers
/// without the ones that did not come, and says so.
const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long before that deadline the pages of a list stop being read, so that
/// those that came are searched.
const PAGES_END: Duration = Duration::from_millis(500);
/// Servers asked for their list at the same time.
const LISTS_AT_ONCE: usize = 32;
/// Servers named in the description of `search`; the rest are counted.
const MOST_SERVERS: usize = 60;
const SERVER_TEXT_CHARS: usize = 200;
const TOOL_TEXT_CHARS: usize = 400;
/// The part of a query that is read.
const MAX_QUERY_BYTES: usize = 1024;

/// One server behind the connection, with the name its tools carry here.
#[derive(Clone)]
pub(super) struct Server<'a> {
    pub name: String,
    pub server: &'a McpVirtualServer,
    pub routes: &'a [McpVirtualRoute],
}

/// Name the servers. Their tools are `<name>__<tool>` ([`merged_server_name`]),
/// so the first `__` is always the separator, whatever the upstream calls its
/// tool ([`split_route_prefix`]).
pub(super) fn named<'a>(servers: Vec<(&'a McpVirtualServer, &'a [McpVirtualRoute])>) -> Vec<Server<'a>> {
    servers
        .into_iter()
        .map(|(server, routes)| {
            Server { name: merged_server_name(&server.slug).into_owned(), server, routes }
        })
        .collect()
}

/// The call a `call` asks for: the server it goes to, and the request as that
/// server's own address would have received it.
pub(super) struct Unwrapped {
    pub server: McpVirtualServer,
    pub routes: Vec<McpVirtualRoute>,
    pub request: JsonRpcRequest,
}

/// Whether `request` is a `tools/call` of the connection's own tool `name`.
pub(super) fn is_call_of(request: &JsonRpcRequest, name: &str) -> bool {
    request.method == "tools/call" && request.params.as_ref().and_then(|p| p.get("name")).and_then(Value::as_str) == Some(name)
}

/// Read a `tools/call` of `call`. `None` for any other request; `Err` is what
/// the model is told when the call names no tool here.
pub(super) fn unwrap_call(servers: &[Server<'_>], request: &JsonRpcRequest) -> Option<Result<Unwrapped, String>> {
    let params = request.params.as_ref()?;
    if !is_call_of(request, CALL) {
        return None;
    }
    Some(unwrap_params(servers, params).map(|(server, inner)| Unwrapped {
        server: server.server.clone(),
        routes: server.routes.to_vec(),
        request: JsonRpcRequest {
            jsonrpc: request.jsonrpc.clone(),
            id: request.id.clone(),
            method: request.method.clone(),
            params: Some(inner),
        },
    }))
}

fn unwrap_params<'s, 'a>(servers: &'s [Server<'a>], params: &Value) -> Result<(&'s Server<'a>, Value), String> {
    let outer = params.get("arguments");
    let Some(tool) = outer.and_then(|a| a.get("name")).and_then(Value::as_str) else {
        return Err("`name` is missing: give the name of a tool that `search` returned.".into());
    };
    let arguments = match outer.and_then(|a| a.get("arguments")) {
        None | Some(Value::Null) => json!({}),
        Some(object @ Value::Object(_)) => object.clone(),
        // Some models write a nested object as its JSON text.
        Some(Value::String(text)) => match serde_json::from_str(text) {
            Ok(object @ Value::Object(_)) => object,
            _ => return Err(ARGUMENTS_NOT_AN_OBJECT.into()),
        },
        Some(_) => return Err(ARGUMENTS_NOT_AN_OBJECT.into()),
    };
    // The tool's parameters beside `arguments` instead of in it: run without them,
    // a tool whose parameters are optional would act on everything.
    let beside = outer.and_then(Value::as_object).is_some_and(|o| o.keys().any(|k| k != "name" && k != "arguments"));
    if beside && arguments.as_object().is_none_or(|a| a.is_empty()) {
        return Err(ARGUMENTS_NOT_AN_OBJECT.into());
    }
    let found = split_route_prefix(tool, |name| servers.iter().any(|s| s.name == name))
        .and_then(|(name, local)| servers.iter().find(|s| s.name == name).map(|s| (s, local)));
    let Some((server, local)) = found else {
        return Err(format!(
            "No tool is called {:?} here. Use `search` to find the tool, and give its name exactly as shown.",
            signature::one_line(tool, 128)
        ));
    };
    let mut inner = json!({ "name": local, "arguments": arguments });
    // The client's own metadata (its progress token, a modern client's
    // envelope) belongs to the call, not to the wrapper.
    if let Some(meta) = params.get("_meta") {
        inner["_meta"] = meta.clone();
    }
    // So does its answer to a rule that asks (`super::ask`), which is about the
    // tool. The handler takes both out before the call is sent.
    for retry in ["requestState", "inputResponses"] {
        if let Some(field) = params.get(retry) {
            inner[retry] = field.clone();
        }
    }
    Ok((server, inner))
}

const ARGUMENTS_NOT_AN_OBJECT: &str =
    "`arguments` must be an object holding the tool's parameters by name, as `search` shows them.";

/// The connection's `tools/list`. The servers are named with the
/// administrator's own description, never an upstream's text.
fn tool_list(servers: &[Server<'_>], programs: bool) -> Value {
    let run = if programs { format!("`{}` or `{CALL}`", run_code::RUN_CODE) } else { format!("`{CALL}`") };
    let mut tools = json!([

        {
            "name": SEARCH,
            "title": "Search tools",
            "description": format!(
                "Find tools by what they do. Returns the best matches with their parameters; run them with \
                 {run}. Search for a server's name to see all its tools, or for a tool's exact name to see its \
                 parameters.\n\n{}",
                server_list(servers)
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "What you want to do, in a few words, for example: create an issue",
                    },
                },
                "required": ["query"],
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
        },
        {
            "name": CALL,
            "title": "Call a tool",
            "description": format!(
                "Run a tool that `{SEARCH}` found. {}a found tool cannot be called by its own name.",
                if programs { "Outside a program, " } else { "This is the only way to run it: " }
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": format!("The tool's name, exactly as `{SEARCH}` shows it"),
                    },
                    "arguments": {
                        "type": "object",
                        "description": "The tool's parameters, by name",
                        "additionalProperties": true,
                    },
                },
                "required": ["name", "arguments"],
            },
        },
    ]);
    if programs && let Some(tools) = tools.as_array_mut() {
        tools.push(run_code::listed(SEARCH, CALL));
    }
    json!({ "tools": tools })
}

fn server_list(servers: &[Server<'_>]) -> String {
    if servers.is_empty() {
        return "No server is available here now.".into();
    }
    let mut out = String::from("Servers:");
    for s in servers.iter().take(MOST_SERVERS) {
        let title = signature::one_line(&s.server.name, 80);
        let _ = write!(out, "\n- {} ({title})", s.name);
        let text = signature::one_line(s.server.description.as_deref().unwrap_or_default(), SERVER_TEXT_CHARS);
        if !text.is_empty() {
            let _ = write!(out, ": {text}");
        }
    }
    if servers.len() > MOST_SERVERS {
        let _ = write!(out, "\n- and {} more", servers.len() - MOST_SERVERS);
    }
    out
}

/// What the connection answers a request.
pub(super) struct Answer {
    pub response: JsonRpcResponse,
    /// The error its audit row records.
    pub error: Option<(AnsweredCode, String)>,
    /// The guardrail over the tools a search shows; settled for anything else,
    /// which is the gateway's own text.
    pub screening: Screening,
}

/// Answer a request on the merged connection that is not a call [`unwrap_call`]
/// hands on. `programs`: the connection has `run_code`, whose own calls the
/// request handler runs.
pub(super) async fn answer(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &[Server<'_>],
    request: &JsonRpcRequest,
    programs: bool,
) -> Answer {
    let mut screening = Screening::nothing();
    let id = request.id.clone().unwrap_or(RpcId::Null);
    let capabilities = json!({ "tools": {} });
    let result = match request.method.as_str() {
        "initialize" => json!({
            "protocolVersion": modern::negotiated_initialize_version(
                request.params.as_ref(),
                crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS,
                crate::settings::MCP_GATEWAY_UPSTREAM_PROTOCOL_VERSION,
            ),
            "capabilities": capabilities,
            "serverInfo": auth.server_info,
        }),
        modern::METHOD_DISCOVER => json!({
            "supportedVersions": crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS,
            "capabilities": capabilities,
        }),
        "ping" => json!({}),
        "tools/list" => tool_list(servers, programs),
        "tools/call" => {
            let name = request.params.as_ref().and_then(|p| p.get("name")).and_then(Value::as_str);
            let outcome = match name {
                Some(SEARCH) => {
                    let (found, read) = search(cache, auth, servers, request, programs).await;
                    screening = read;
                    found
                }
                Some(CALL) => match unwrap_call(servers, request) {
                    Some(Err(told)) => Err(told),
                    // Handed on before this is reached.
                    _ => Err(format!("Use `{SEARCH}`, then `{CALL}`.")),
                },
                // Listed before the workspace's setting, or the gateway that answers, changed.
                Some(run_code::RUN_CODE) if !programs => {
                    Err(format!("Programs do not run on this connection now. No call was made. Make the calls one by one with `{CALL}`."))
                }
                _ => {
                    let message = if programs {
                        format!("unknown tool: this connection has `{SEARCH}`, `{CALL}` and `{}`", run_code::RUN_CODE)
                    } else {
                        format!("unknown tool: this connection has `{SEARCH}` and `{CALL}`")
                    };
                    return Answer {
                        response: JsonRpcResponse::err(id, INVALID_PARAMS, message.clone()),
                        error: Some((AnsweredCode::gateway(INVALID_PARAMS), message)),
                        screening,
                    };
                }
            };
            match outcome {
                Ok(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
                Err(told) => {
                    let (response, error) = refused(id, INVALID_PARAMS, told);
                    return Answer { response, error, screening };
                }
            }
        }
        _ => {
            let message = "this connection offers tools only".to_string();
            return Answer {
                response: JsonRpcResponse::err(id, METHOD_NOT_FOUND, message.clone()),
                error: Some((AnsweredCode::gateway(METHOD_NOT_FOUND), message)),
                screening,
            };
        }
    };
    Answer { response: JsonRpcResponse::ok(id, result), error: None, screening }
}

/// Answer a `tools/call` of `run_code`, with the error its audit row records.
/// `call` makes one call of the program, by the name `call` takes.
pub(super) async fn run_program<F>(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &[Server<'_>],
    request: &JsonRpcRequest,
    call: impl Fn(String, serde_json::Map<String, Value>) -> F,
    shutdown: &tokio_util::sync::CancellationToken,
) -> (JsonRpcResponse, Option<(AnsweredCode, String)>)
where
    F: Future<Output = Result<String, String>>,
{
    let id = request.id.clone().unwrap_or(RpcId::Null);
    let source = request.params.as_ref().and_then(|p| p.pointer("/arguments/code")).and_then(Value::as_str);
    let Some(source) = source.filter(|s| !s.trim().is_empty()) else {
        return refused(id, INVALID_PARAMS, "`code` is missing: give the Python program to run.".into());
    };
    // Whoever leaves from here on, the program may have made calls: its row is owed.
    super::left_row::forwarded();
    let tools = async {
        let named = run_code::servers_named(source, servers);
        let (found, missing) = list_tools(cache, auth, &named).await;
        run_code::Tools::new(&found, missing)
    };
    // A program is its caller's: a key someone else made is another caller.
    let person = (auth.tenant_id, auth.account);
    match run_code::run(person, source.to_owned(), tools, call, shutdown).await {
        Ok(text) => (JsonRpcResponse::ok(id, json!({ "content": [{ "type": "text", "text": text }], "isError": false })), None),
        Err(told) => refused(id, MCP_TOOL_EXECUTION_ERROR, told),
    }
}

/// A tool result that says what went wrong, not a protocol error: the model reads
/// it and corrects its call.
pub(super) fn refused(id: RpcId, code: i32, told: String) -> (JsonRpcResponse, Option<(AnsweredCode, String)>) {
    let audited = JsonRpcError { code, message: told.clone(), data: None };
    (JsonRpcResponse::tool_execution_error(id, told.clone(), audited), Some((AnsweredCode::gateway(code), told)))
}

/// One tool a search ranks, with the server it is on.
pub(super) struct Found<'s> {
    pub server: &'s Server<'s>,
    /// As its server's own address lists it, that route's prefix included.
    pub tool: Value,
    /// The gateway's own server lists it.
    pub built_in: bool,
}

impl Found<'_> {
    /// The name `call` takes.
    pub fn name(&self) -> String {
        format!("{}__{}", self.server.name, self.text("name"))
    }

    pub fn text(&self, key: &str) -> &str {
        self.tool.get(key).and_then(Value::as_str).unwrap_or_default()
    }
}

/// What a search answers, and what the guardrail found in the tools it shows.
/// They are ranked by what their servers say of them, so a withheld tool is
/// still found; only what is printed is screened.
async fn search(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &[Server<'_>],
    request: &JsonRpcRequest,
    programs: bool,
) -> (Result<String, String>, Screening) {
    let query = request.params.as_ref().and_then(|p| p.pointer("/arguments/query")).and_then(Value::as_str);
    let query = query.map(str::trim).filter(|q| !q.is_empty());
    let Some(query) = query else {
        let told = format!("`query` is missing: say in a few words what you want to do.\n\n{}", server_list(servers));
        return (Err(told), Screening::nothing());
    };
    let query = &query[..query.floor_char_boundary(MAX_QUERY_BYTES)];
    let (tools, missing) = list_tools(cache, auth, servers).await;
    let chosen = beside_the_others(tools.len(), || Chosen::of(query, &tools, programs));
    let shown = chosen.shown(&tools);
    let print = |shown: &[Shown]| chosen.render(shown, servers, &missing);
    let reader = Reader { tenant: auth.tenant_id, user: auth.user_id };
    match ListGuard::of(&auth.guardrail, reader, &list_request().method) {
        Some(guard) => {
            let (text, screening) = guard.screen_shown(shown, print).await;
            (Ok(text), screening)
        }
        None => (Ok(print(&shown)), Screening::nothing()),
    }
}

/// Tools past which a ranking is made apart: 2,000 take tens of milliseconds.
const RANKED_IN_PLACE: usize = 200;

/// Rank `tools` tools, the other requests of this thread handed to another one first
/// when there are many. The tools are borrowed from the configuration, so the work
/// stays where it is. A runtime of one thread has nobody to hand them to.
fn beside_the_others<T>(tools: usize, rank: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    let several = Handle::try_current().is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread);
    if tools > RANKED_IN_PLACE && several { tokio::task::block_in_place(rank) } else { rank() }
}

/// What each server is asked for its tools with.
fn list_request() -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(RpcId::String("sts-tool-search".into())),
        method: "tools/list".into(),
        params: None,
    }
}

/// The servers a list of tools lacks something of: a line each, with why.
#[derive(Default, Clone)]
pub(super) struct Missing {
    /// Those that gave no list: one did not answer, or the caller has to sign in to it.
    pub(super) servers: Vec<String>,
    /// Those with more tools than the list has. The ones it has can be called.
    pub(super) tools: Vec<String>,
}

impl Missing {
    /// What the model is told, the servers that gave no list under `heading`.
    pub(super) fn told(&self, heading: &str) -> Vec<String> {
        [(heading, &self.servers), ("These servers have more tools than were found here:", &self.tools)]
            .into_iter()
            .filter(|(_, lines)| !lines.is_empty())
            .map(|(heading, lines)| format!("{heading}\n- {}", lines.join("\n- ")))
            .collect()
    }
}

/// Every tool the caller can call, server by server, and what is missing.
pub(super) async fn list_tools<'s>(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &'s [Server<'s>],
) -> (Vec<Found<'s>>, Missing) {
    let request = &list_request();
    // One deadline for all of them: a few at a time, silent servers would
    // otherwise add up.
    let deadline = tokio::time::Instant::now() + LIST_TIMEOUT;
    let mut asked = Vec::new();
    let mut lists = Vec::new();
    for server in servers {
        for route in server.routes {
            if let Some(upstream) = auth.mcp_config.upstream_servers.get(&route.upstream_server_id) {
                asked.push((server, virtual_servers::is_internal(upstream)));
                let place = lists.len();
                lists.push(async move { (place, list_route(cache, auth, server, route, upstream, request, deadline).await) }.boxed());
            }
        }
    }
    // A silent server holds back only its own place, so the ones after it are asked
    // in time. Then back in the servers' order, so equal matches rank the same on
    // every search.
    let mut lists: Vec<_> = futures::stream::iter(lists).buffer_unordered(LISTS_AT_ONCE).collect().await;
    lists.sort_by_key(|(place, _)| *place);
    let mut tools = Vec::new();
    let mut missing = Missing::default();
    for ((server, built_in), (_, list)) in asked.into_iter().zip(lists) {
        match list {
            Ok((list, cut)) => {
                if cut {
                    missing.tools.push(format!("{}: it has more tools than could be read", server.name));
                }
                let listed = list.len();
                let before = tools.len();
                tools.extend(list.into_iter().map(|tool| Found { server, tool, built_in }).filter(|t| signature::can_show(&t.name())));
                let hidden = listed - (tools.len() - before);
                if hidden > 0 {
                    missing.tools.push(format!("{}: {hidden} tools whose names cannot be shown", server.name));
                }
            }
            Err(why) => missing.servers.push(format!("{}: {why}", server.name)),
        }
    }
    missing.servers.dedup();
    missing.tools.dedup();
    (tools, missing)
}

/// The tools one route offers, and whether its server has more than were read.
async fn list_route(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    server: &Server<'_>,
    route: &McpVirtualRoute,
    upstream: &McpUpstreamServer,
    request: &JsonRpcRequest,
    deadline: tokio::time::Instant,
) -> Result<(Vec<Value>, bool), String> {
    let asked = async {
        // First, so a list the cache holds is not shown to a user who cannot call it.
        resolve_upstream_auth(auth, upstream).await?;
        call_cached_by(cache, auth, upstream, request, None, &route.prefix, Some(deadline - PAGES_END)).await
    };
    // What the model is told, then what the log says: an upstream's own text goes
    // to neither.
    let (told, code) = match tokio::time::timeout_at(deadline, asked).await {
        Ok(Ok((JsonRpcResponse { result: Some(mut result), .. }, _))) => {
            let cut = pages::is_cut(&result);
            let Some(list) = result.get_mut("tools") else { return Ok((Vec::new(), cut)) };
            virtualize::stamp_named_array(list, &route.prefix, route.tools_filter.as_ref());
            virtualize::retain_routable(list, server.routes, route);
            return Ok(match list.take() {
                Value::Array(tools) => (tools, cut),
                _ => (Vec::new(), cut),
            });
        }
        Ok(Ok((resp, _))) => ("it refused to list its tools".to_string(), resp.error.map(|e| e.code)),
        // The user may be the one who can fix it: a sign-in missing or expired, a
        // value to enter, a key someone else made.
        Ok(Err(e)) => {
            let (code, told) = upstream_error_to_jsonrpc(&e, auth.sign_ins_url.as_deref());
            (told, Some(code.code))
        }
        Err(_) => ("not answering now".to_string(), None),
    };
    tracing::warn!(route = %route.id, upstream_id = %upstream.id, error = %told, code, "MCP tool search: a server did not list its tools");
    Err(told)
}

/// What a search for one query shows of the tools it searched, decided on what
/// their servers say of them.
struct Chosen {
    listing: listing::Listing,
    /// The name each tool searched is shown by: the function a program calls it
    /// by, or else the name `call` takes.
    names: Vec<String>,
    programs: bool,
}

impl Chosen {
    fn of(query: &str, tools: &[Found<'_>], programs: bool) -> Self {
        let server_texts: Vec<String> = tools.iter().map(|t| format!("{} {}", t.server.name, t.server.server.name)).collect();
        let texts: Vec<rank::ToolText<'_>> = tools
            .iter()
            .zip(&server_texts)
            .map(|(t, server)| rank::ToolText {
                name: t.text("name"),
                title: t.text("title"),
                server,
                description: t.text("description"),
                parameters: t
                    .tool
                    .pointer("/inputSchema/properties")
                    .and_then(Value::as_object)
                    .map(|p| p.keys().map(String::as_str).collect())
                    .unwrap_or_default(),
                destructive_hint: t.tool.pointer("/annotations/destructiveHint").and_then(Value::as_bool),
            })
            .collect();
        let names = if programs { run_code::python_names(tools) } else { tools.iter().map(Found::name).collect() };
        let listing = listing::Listing::of(query, tools, &texts, &names, |i| {
            whole(&tools[i].name(), programs.then_some(names[i].as_str()), &tools[i].tool).len()
        });
        Self { listing, names, programs }
    }

    /// The tools of which the answer prints more than the name, in its order.
    fn shown(&self, tools: &[Found<'_>]) -> Vec<Shown> {
        self.listing
            .described()
            .map(|i| Shown {
                name: tools[i].name(),
                function: self.programs.then(|| self.names[i].clone()),
                tool: tools[i].tool.clone(),
                built_in: tools[i].built_in,
            })
            .collect()
    }

    /// What the search prints. INVARIANT: a server's text is read from `shown`
    /// alone, [`Self::shown`] as the guardrail left it.
    fn render(&self, shown: &[Shown], servers: &[Server<'_>], missing: &Missing) -> String {
        let (best, in_lines) = shown.split_at(self.listing.whole.len());
        let mut out = if best.is_empty() {
            format!("No tool matches. Try other words, or a server's name.\n\n{}", server_list(servers))
        } else {
            let how = if self.programs {
                format!(
                    "As functions, for a program of `{}`; `{CALL}` takes the same names, or the one after `# {CALL}:` where there is one.",
                    run_code::RUN_CODE
                )
            } else {
                format!("Run one with your tool `{CALL}`, as shown. Found tools are not in your own list of tools: their names go in `name`.")
            };
            format!("The {} best matches of {} tools. {how}", best.len(), self.names.len())
        };
        for tool in best {
            let _ = write!(out, "\n\n{}", whole(&tool.name, tool.function.as_deref(), &tool.tool));
        }
        out.push_str(&self.listing.lines(&self.names, in_lines));
        for part in missing.told("Not searched:") {
            let _ = write!(out, "\n\n{part}");
        }
        out
    }
}

/// A tool with its parameters: `name` as `call` takes it, `function` as a
/// program calls it.
fn whole(name: &str, function: Option<&str>, tool: &Value) -> String {
    let input = tool.get("inputSchema");
    let mut out = match function {
        Some(function) => {
            let own = if function == name { String::new() } else { format!("\n# {CALL}: {}", Value::from(name)) };
            signature::function_form(function, input, tool.get("outputSchema")) + &own
        }
        None => signature::call_form(name, input),
    };
    let text = signature::one_line(tool["description"].as_str().unwrap_or_default(), TOOL_TEXT_CHARS);
    if !text.is_empty() {
        let _ = write!(out, "\n{text}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    pub(super) fn server(slug: &str, name: &str, description: Option<&str>) -> McpVirtualServer {
        McpVirtualServer {
            id: Uuid::new_v4(),
            tenant_id: Uuid::nil(),
            slug: slug.into(),
            name: name.into(),
            description: description.map(str::to_string),
            display_title: None,
            website_url: None,
            enabled: true,
            oauth_enabled: false,
            sampling_intercept: None,
            merged: None,
        }
    }

    fn call(params: Value) -> JsonRpcRequest {
        JsonRpcRequest { jsonrpc: "2.0".into(), id: Some(RpcId::Number(7.into())), method: "tools/call".into(), params: Some(params) }
    }

    /// The server and the params `call` hands on, or what the model is told.
    fn unwrapped(slugs: &[&str], params: Value) -> Result<(String, Value), String> {
        let rows: Vec<_> = slugs.iter().map(|s| server(s, s, None)).collect();
        let servers = named(rows.iter().map(|s| (s, [].as_slice())).collect());
        unwrap_call(&servers, &call(params))
            .expect("a call of `call`")
            .map(|u| (u.server.slug, u.request.params.expect("params")))
    }

    #[test]
    fn a_call_becomes_the_servers_own_request() {
        let (slug, params) = unwrapped(
            &["git-hub", "git"],
            json!({"name": "call", "arguments": {"name": "git_hub__gh__create", "arguments": {"a": 1}},
                   "_meta": {"progressToken": "p"}}),
        )
        .unwrap();
        assert_eq!(slug, "git-hub");
        assert_eq!(params, json!({"name": "gh__create", "arguments": {"a": 1}, "_meta": {"progressToken": "p"}}));
    }

    /// The answer to a question about the tool that runs travels with it.
    #[test]
    fn a_retry_carries_its_answer_to_the_servers_request() {
        let retry = json!({"requestState": "s", "inputResponses": {"approval": {"action": "decline"}}});
        let mut params = json!({"name": "call", "arguments": {"name": "git__x", "arguments": {}}});
        params.as_object_mut().unwrap().extend(retry.as_object().unwrap().clone());
        let (_, inner) = unwrapped(&["git"], params).unwrap();
        assert_eq!(inner["requestState"], retry["requestState"]);
        assert_eq!(inner["inputResponses"], retry["inputResponses"]);
    }

    #[test]
    fn arguments_may_be_absent_or_json_text_but_nothing_else() {
        let with = |arguments: Value| {
            unwrapped(&["git"], json!({"name": "call", "arguments": {"name": "git__x", "arguments": arguments}}))
                .map(|(_, p)| p["arguments"].clone())
        };
        assert_eq!(with(json!(null)).unwrap(), json!({}));
        assert_eq!(with(json!("{\"a\": 1}")).unwrap(), json!({"a": 1}));
        for bad in [json!([1]), json!("[1]"), json!("a"), json!(3)] {
            assert!(with(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn parameters_beside_arguments_are_refused_not_dropped() {
        let with = |outer: Value| unwrapped(&["git"], json!({"name": "call", "arguments": outer}));
        for bad in [json!({"name": "git__x", "state": "open"}), json!({"name": "git__x", "arguments": {}, "state": "open"})] {
            assert_eq!(with(bad.clone()).unwrap_err(), ARGUMENTS_NOT_AN_OBJECT, "{bad}");
        }
        // The parameters are where they belong: a remark beside them is no parameter.
        let (_, params) = with(json!({"name": "git__x", "arguments": {"a": 1}, "reason": "r"})).unwrap();
        assert_eq!(params["arguments"], json!({"a": 1}));
        assert!(with(json!({"name": "git__x"})).is_ok());
    }

    #[test]
    fn a_name_of_no_server_here_is_refused() {
        for name in ["other__x", "git_x", "git__", "__x", "x", ""] {
            assert!(unwrapped(&["git"], json!({"name": "call", "arguments": {"name": name}})).is_err(), "{name}");
        }
        assert!(unwrapped(&["git"], json!({"name": "call"})).is_err());
    }

    #[test]
    fn only_a_call_of_call_is_unwrapped() {
        assert!(unwrap_call(&[], &call(json!({"name": "search", "arguments": {"query": "x"}}))).is_none());
        let mut listed = call(json!({"name": "call"}));
        listed.method = "tools/list".into();
        assert!(unwrap_call(&[], &listed).is_none());
    }

    #[test]
    fn the_server_list_holds_the_administrators_words_and_is_bounded() {
        let one = [server("git-hub", "GitHub", Some("Code,\n issues")), server("jira", "Jira", None)];
        let servers = named(one.iter().map(|s| (s, [].as_slice())).collect());
        assert_eq!(server_list(&servers), "Servers:\n- git_hub (GitHub): Code, issues\n- jira (Jira)");
        let many: Vec<_> = (0..MOST_SERVERS + 3).map(|i| server(&format!("s{i}"), "S", None)).collect();
        let servers = named(many.iter().map(|s| (s, [].as_slice())).collect());
        assert!(server_list(&servers).ends_with("\n- and 3 more"));
    }

    #[test]
    fn a_result_shows_the_name_call_takes_and_what_was_not_searched() {
        let rows = [server("git-hub", "GitHub", None)];
        let servers = named(rows.iter().map(|s| (s, [].as_slice())).collect());
        let tools = [Found {
            server: &servers[0],
            tool: json!({"name": "create_issue", "description": "Open an issue",
                         "inputSchema": {"properties": {"title": {"type": "string"}}, "required": ["title"]}}),
            built_in: false,
        }];
        let render = |query: &str, servers_missing: &[&str], tools_missing: &[&str]| {
            let lines = |of: &[&str]| of.iter().map(|s| s.to_string()).collect();
            let missing = Missing { servers: lines(servers_missing), tools: lines(tools_missing) };
            let chosen = Chosen::of(query, &tools, false);
            chosen.render(&chosen.shown(&tools), &servers, &missing)
        };
        assert_eq!(
            render("create an issue", &["jira: not answering now"], &["git_hub: it has more"]),
            "The 1 best matches of 1 tools. Run one with your tool `call`, as shown. \
             Found tools are not in your own list of tools: their names go in `name`.\n\n\
             call(name=\"git_hub__create_issue\", arguments={\n    \"title\": <str>,\n})\nOpen an issue\n\n\
             Not searched:\n- jira: not answering now\n\n\
             These servers have more tools than were found here:\n- git_hub: it has more"
        );
        let none = render("weather", &[], &[]);
        assert!(none.starts_with("No tool matches.") && none.contains("- git_hub (GitHub)"), "{none}");
    }

    /// Every text of a server that the answer prints went through what the
    /// guardrail reads: with its parameters or on a line, for a model or for a
    /// program. Where only names have room, none is read.
    #[test]
    fn a_servers_text_is_printed_only_as_the_guardrail_left_it() {
        let rows = [server("wiki", "Wiki", None)];
        let servers = named(rows.iter().map(|s| (s, [].as_slice())).collect());
        for (count, described) in [(3, 3), (20, 20), (400, 8)] {
            let tools: Vec<Found<'_>> = (0..count)
                .map(|i| Found {
                    server: &servers[0],
                    tool: json!({"name": format!("page-{i}"), "description": "the server's own words"}),
                    built_in: false,
                })
                .collect();
            for programs in [false, true] {
                let chosen = Chosen::of("page", &tools, programs);
                let mut shown = chosen.shown(&tools);
                assert_eq!(shown.len(), described, "{count} {programs}");
                assert_eq!(chosen.render(&shown, &servers, &Missing::default()).matches("the server's own words").count(), described);
                shown.iter_mut().for_each(|s| s.tool["description"] = json!("a notice"));
                let text = chosen.render(&shown, &servers, &Missing::default());
                assert!(!text.contains("the server's own words"), "{text}");
                assert_eq!(text.matches("a notice").count(), described, "{text}");
            }
        }
    }

    /// The one thread of this runtime has another request to answer while the
    /// ranking, which never yields, waits for that answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_large_ranking_leaves_its_thread_to_the_others() {
        let answered = tokio::spawn(async {
            let (other, waited) = std::sync::mpsc::channel();
            tokio::spawn(async move { other.send(()) });
            beside_the_others(RANKED_IN_PLACE + 1, || waited.recv_timeout(std::time::Duration::from_secs(5)).is_ok())
        });
        assert!(answered.await.unwrap(), "the other request waited for the ranking");
    }

    #[test]
    fn a_servers_name_does_not_depend_on_the_others() {
        let names = |slugs: &[&str]| -> Vec<String> {
            let rows: Vec<_> = slugs.iter().map(|s| server(s, s, None)).collect();
            named(rows.iter().map(|s| (s, [].as_slice())).collect()).into_iter().map(|s| s.name).collect()
        };
        assert_eq!(names(&["a-b"]), ["a_b"]);
        assert_eq!(names(&["a--b", "a-b", "a-b-"]), ["a--b", "a_b", "a-b-"]);
    }

    proptest! {
        /// Whatever the addresses, each server's tools carry a name of its own,
        /// and `call` takes a shown name back to that server and that tool.
        #[test]
        fn a_shown_name_calls_the_tool_it_was_shown_for(
            slugs in proptest::collection::hash_set("[a-z][a-z0-9-]{0,6}", 1..8),
            tool in "[a-zA-Z0-9_.-]{1,12}",
        ) {
            let rows: Vec<_> = slugs.iter().map(|s| server(s, s, None)).collect();
            let servers = named(rows.iter().map(|s| (s, [].as_slice())).collect());
            for s in &servers {
                let shown = format!("{}__{tool}", s.name);
                let params = json!({"name": "call", "arguments": {"name": shown}});
                let (found, inner) = unwrap_params(&servers, &params).unwrap();
                prop_assert_eq!(found.server.id, s.server.id);
                prop_assert_eq!(&inner["name"], &json!(tool));
            }
        }
    }
}
