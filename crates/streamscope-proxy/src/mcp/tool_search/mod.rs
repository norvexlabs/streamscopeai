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

use super::handler::{AuthCtx, call_cached, resolve_upstream_auth, upstream_error_to_jsonrpc};
use super::jsonrpc::{
    AnsweredCode, INVALID_PARAMS, JsonRpcError, JsonRpcRequest, JsonRpcResponse, MCP_TOOL_EXECUTION_ERROR, METHOD_NOT_FOUND, RpcId,
};
use super::{modern, run_code, virtualize};

pub mod rank;
#[cfg(test)]
mod rank_requests;
pub mod signature;

pub(super) const SEARCH: &str = "search";
pub(super) const CALL: &str = "call";

/// Tools one search shows.
const MOST_TOOLS: usize = 8;
/// How long a search waits for the servers' lists, all together. It then answers
/// without the ones that did not come, and says so.
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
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

/// Name the servers. Their tools are `<name>__<tool>`; a name has no `__` and
/// ends in no `_`, so the first `__` is always the separator, whatever the
/// upstream calls its tool ([`split_route_prefix`]).
///
/// A name comes from the address alone, never from the other servers: a name a
/// model holds must not start to mean another server when the grants change. So
/// an address `_` cannot spell without meeting another (`a--b`, `a-`) is kept
/// as it is.
pub(super) fn named<'a>(servers: Vec<(&'a McpVirtualServer, &'a [McpVirtualRoute])>) -> Vec<Server<'a>> {
    servers
        .into_iter()
        .map(|(server, routes)| {
            let slug = &server.slug;
            let name = if slug.contains("--") || slug.ends_with('-') { slug.clone() } else { slug.replace('-', "_") };
            Server { name, server, routes }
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
                 {run}. Search for a server's name to see its tools.\n\n{}",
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

/// Answer a request on the merged connection that is not a call [`unwrap_call`]
/// hands on, with the error its audit row records. `programs`: the connection
/// has `run_code`, whose own calls the request handler runs.
pub(super) async fn answer(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &[Server<'_>],
    request: &JsonRpcRequest,
    programs: bool,
) -> (JsonRpcResponse, Option<(AnsweredCode, String)>) {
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
                Some(SEARCH) => search(cache, auth, servers, request, programs).await,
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
                    return (
                        JsonRpcResponse::err(id, INVALID_PARAMS, message.clone()),
                        Some((AnsweredCode::gateway(INVALID_PARAMS), message)),
                    );
                }
            };
            match outcome {
                Ok(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
                Err(told) => return refused(id, INVALID_PARAMS, told),
            }
        }
        _ => {
            let message = "this connection offers tools only".to_string();
            return (
                JsonRpcResponse::err(id, METHOD_NOT_FOUND, message.clone()),
                Some((AnsweredCode::gateway(METHOD_NOT_FOUND), message)),
            );
        }
    };
    (JsonRpcResponse::ok(id, result), None)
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
        let (found, unavailable) = list_tools(cache, auth, &named).await;
        run_code::Tools::new(&found, unavailable)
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

async fn search(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &[Server<'_>],
    request: &JsonRpcRequest,
    programs: bool,
) -> Result<String, String> {
    let query = request.params.as_ref().and_then(|p| p.pointer("/arguments/query")).and_then(Value::as_str);
    let query = query.map(str::trim).filter(|q| !q.is_empty());
    let Some(query) = query else {
        return Err(format!("`query` is missing: say in a few words what you want to do.\n\n{}", server_list(servers)));
    };
    let query = &query[..query.floor_char_boundary(MAX_QUERY_BYTES)];
    let (tools, unavailable) = list_tools(cache, auth, servers).await;
    Ok(render(query, &tools, servers, &unavailable, programs))
}

/// Every tool the caller can call, server by server, and what is missing: a
/// server that did not answer, or one the caller has to sign in to.
pub(super) async fn list_tools<'s>(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    servers: &'s [Server<'s>],
) -> (Vec<Found<'s>>, Vec<String>) {
    let request = JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(RpcId::String("sts-tool-search".into())),
        method: "tools/list".into(),
        params: None,
    };
    let request = &request;
    // One deadline for all of them: a few at a time, silent servers would
    // otherwise add up.
    let deadline = tokio::time::Instant::now() + LIST_TIMEOUT;
    let mut asked = Vec::new();
    let mut lists = Vec::new();
    for server in servers {
        for route in server.routes {
            if let Some(upstream) = auth.mcp_config.upstream_servers.get(&route.upstream_server_id) {
                asked.push(server);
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
    let mut unavailable = Vec::new();
    for (server, (_, list)) in asked.into_iter().zip(lists) {
        match list {
            Ok(list) => {
                let listed = list.len();
                let before = tools.len();
                tools.extend(list.into_iter().map(|tool| Found { server, tool }).filter(|t| signature::can_show(&t.name())));
                let hidden = listed - (tools.len() - before);
                if hidden > 0 {
                    unavailable.push(format!("{}: {hidden} tools whose names cannot be shown", server.name));
                }
            }
            Err(why) => unavailable.push(format!("{}: {why}", server.name)),
        }
    }
    unavailable.dedup();
    (tools, unavailable)
}

async fn list_route(
    cache: &Arc<super::cache::CapabilityCache>,
    auth: &AuthCtx,
    server: &Server<'_>,
    route: &McpVirtualRoute,
    upstream: &McpUpstreamServer,
    request: &JsonRpcRequest,
    deadline: tokio::time::Instant,
) -> Result<Vec<Value>, String> {
    let asked = async {
        // First, so a list the cache holds is not shown to a user who cannot call it.
        resolve_upstream_auth(auth, upstream).await?;
        call_cached(cache, auth, upstream, request, None, &route.prefix).await
    };
    // What the model is told, then what the log says: an upstream's own text goes
    // to neither.
    let (told, code) = match tokio::time::timeout_at(deadline, asked).await {
        Ok(Ok((JsonRpcResponse { result: Some(mut result), .. }, _))) => {
            let Some(list) = result.get_mut("tools") else { return Ok(Vec::new()) };
            virtualize::stamp_named_array(list, &route.prefix, route.tools_filter.as_ref());
            virtualize::retain_routable(list, server.routes, route);
            return Ok(match list.take() {
                Value::Array(tools) => tools,
                _ => Vec::new(),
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

fn render(query: &str, tools: &[Found<'_>], servers: &[Server<'_>], unavailable: &[String], programs: bool) -> String {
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
    let best = rank::rank(query, &texts, MOST_TOOLS);
    let mut out = if best.is_empty() {
        format!("No tool matches. Try other words, or a server's name.\n\n{}", server_list(servers))
    } else {
        let how = if programs {
            format!("As functions, for a program of `{}`", run_code::RUN_CODE)
        } else {
            format!("Run one by calling `{CALL}` as shown.")
        };
        format!("The {} best matches of {} tools. {how}", best.len(), tools.len())
    };
    let python = if programs { run_code::python_names(tools) } else { Vec::new() };
    if programs && !best.is_empty() {
        let _ = write!(out, "; `{CALL}` takes the same names, or the one after `# {CALL}:` where there is one.");
    }
    for i in best {
        let tool = &tools[i];
        let (name, input) = (tool.name(), tool.tool.get("inputSchema"));
        let shown = match python.get(i) {
            Some(function) => {
                let own = if *function == name { String::new() } else { format!("\n# {CALL}: {}", Value::String(name)) };
                signature::function_form(function, input, tool.tool.get("outputSchema")) + &own
            }
            None => signature::call_form(&name, input),
        };
        let _ = write!(out, "\n\n{shown}");
        let text = signature::one_line(tool.text("description"), TOOL_TEXT_CHARS);
        if !text.is_empty() {
            let _ = write!(out, "\n{text}");
        }
    }
    if !unavailable.is_empty() {
        let _ = write!(out, "\n\nNot searched:");
        for line in unavailable {
            let _ = write!(out, "\n- {line}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    fn server(slug: &str, name: &str, description: Option<&str>) -> McpVirtualServer {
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
        }];
        assert_eq!(
            render("create an issue", &tools, &servers, &["jira: not answering now".into()], false),
            "The 1 best matches of 1 tools. Run one by calling `call` as shown.\n\n\
             call(name=\"git_hub__create_issue\", arguments={\n    \"title\": <str>,\n})\nOpen an issue\n\n\
             Not searched:\n- jira: not answering now"
        );
        let none = render("weather", &tools, &servers, &[], false);
        assert!(none.starts_with("No tool matches.") && none.contains("- git_hub (GitHub)"), "{none}");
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
