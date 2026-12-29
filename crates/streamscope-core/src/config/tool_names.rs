//! Which MCP server a tool name the LLM sees belongs to.
//!
//! A client exposes a gateway virtual server's tool to its model under a name
//! it builds itself, from the server key the provisioned config writes (the
//! virtual server's slug) and the tool name the virtual server lists. The MCP
//! specification fixes only the tool name within one server, so every client
//! joins the two its own way:
//!
//! | Client | Name |
//! |---|---|
//! | Claude Code, Codex, Qwen Code | `mcp__<server>__<tool>` |
//! | Gemini CLI, Crush | `mcp_<server>_<tool>` |
//! | OpenCode | `<server>_<tool>` |
//!
//! [`resolve_tool_name`] is the ONE place a tool name is split into the name
//! the field profiles know and the MCP server it belongs to — on the request,
//! on the answer, and in the console's read-time classification — so a call is
//! classified the same wherever it is read. A virtual server's slug is mapped
//! to the upstream behind its route: that upstream's name is what the MCP
//! gateway itself stamps on a call, and what an MCP-scoped field profile names.
//!
//! What it does not do: a name a client truncated or hashed to fit a length
//! cap, or a server key the developer chose, is never placed on a virtual
//! server; it resolves as the client wrote it.

use std::borrow::Cow;
use std::collections::HashMap;

use serde_json::Value;

use crate::config::mcp::{resolve_route_prefix, split_route_prefix};
use crate::config::tool_rules::{FieldProfileSet, matches_glob};

/// The clients whose MCP tool name is the BARE `<server>_<tool>` — no lead
/// that marks it as an MCP tool, so it is read only for a client known to
/// write it, and only when the whole name is not one of the client's own
/// tools ([`FieldProfileSet::names_tool_literally`]). Globs over `app_id`, as
/// a field profile's `app_filter`. Every other client's forms
/// (`mcp__…__`, `mcp_…_`) mark themselves and are read for any client.
const BARE_FORM_CLIENTS: &[&str] = &["opencode|opencode*"];

/// The server name a merged connection's own tools carry. No upstream is behind
/// them, so the gateway names it, as it names `builtin-web`; the shipped field
/// profiles are keyed on it.
pub const MERGED_SERVER: &str = "builtin-tools";

/// The tool of a merged connection that finds the others.
pub const MERGED_SEARCH: &str = "search";
/// The tool of it that runs one of them: the model names the tool and gives its
/// arguments inside.
pub const MERGED_CALL: &str = "call";
/// The tool of it that runs a program calling them.
pub const MERGED_RUN_CODE: &str = "run_code";

/// The clients whose own tool runs another of their tools, named inside its
/// arguments as [`MERGED_CALL`] names one: `(app_filter, tool)`.
const CLIENT_WRAPPERS: &[(&str, &str)] = &[("qwen*", "tool_call")];

/// The name a server's tools carry on a merged connection: `<name>__<tool>`.
///
/// It comes from the address alone, never from the other servers: a name a
/// model holds must not start to mean another server when the grants change. An
/// address that `_` cannot spell without meeting another (`a--b`, `a-`) is kept
/// as it is, so a name has no `__` and ends in no `_`, and the first `__` is
/// always the separator.
pub fn merged_server_name(slug: &str) -> Cow<'_, str> {
    if slug.contains("--") || slug.ends_with('-') || !slug.contains('-') {
        Cow::Borrowed(slug)
    } else {
        Cow::Owned(slug.replace('-', "_"))
    }
}

/// One route of a virtual server, as the resolver needs it.
#[derive(Debug, Clone)]
pub struct ToolNameRoute {
    pub virtual_server_slug: String,
    pub prefix: String,
    pub upstream_name: String,
    /// Orders routes sharing a prefix across virtual servers: the lowest id
    /// wins the bare `<prefix>__<tool>` reading.
    pub route_id: uuid::Uuid,
}

#[derive(Debug, Clone)]
struct VirtualServerNames {
    slug: String,
    /// `(prefix, upstream name)` per route, `""` for the empty-prefix route.
    routes: Vec<(String, String)>,
}

impl VirtualServerNames {
    /// The upstream a tool name under this virtual server routes to, and the
    /// name that upstream knows the tool by — the gateway's own dispatch
    /// ([`resolve_route_prefix`]).
    fn route<'a>(&'a self, tool: &'a str) -> Option<(&'a str, &'a str)> {
        let prefixes: Vec<&str> = self.routes.iter().map(|(p, _)| p.as_str()).collect();
        let (prefix, local) = resolve_route_prefix(tool, &prefixes)?;
        let upstream = self.routes.iter().find(|(p, _)| p == prefix)?;
        Some((upstream.1.as_str(), local))
    }
}

/// A tenant's virtual servers, indexed for [`resolve_tool_name`]. Built once
/// per configuration (the proxy's snapshot, the console's read) through
/// [`McpToolNames::new`], so both read the same index.
#[derive(Debug, Clone, Default)]
pub struct McpToolNames {
    /// Longest slug first: where two slugs both fit a name, the longer one is
    /// read (`web-tools_x` is `web-tools` + `x`, not `web` + `tools_x`).
    servers: Vec<VirtualServerNames>,
    /// Every non-empty route prefix → the upstream of its lowest-id route.
    prefixes: HashMap<String, String>,
    /// The addresses of the workspaces' merged connections, which have tools of
    /// their own and no route.
    merged: Vec<String>,
    /// The name a request sent for one of the client's tools → the name the
    /// tool goes by ([`McpToolNames::with_sent_names`]).
    sent: HashMap<String, String>,
}

impl McpToolNames {
    pub fn new(routes: Vec<ToolNameRoute>) -> Self {
        let mut by_slug: HashMap<String, VirtualServerNames> = HashMap::new();
        let mut prefixed: Vec<&ToolNameRoute> = Vec::new();
        for r in &routes {
            by_slug
                .entry(r.virtual_server_slug.clone())
                .or_insert_with(|| VirtualServerNames { slug: r.virtual_server_slug.clone(), routes: Vec::new() })
                .routes
                .push((r.prefix.clone(), r.upstream_name.clone()));
            if !r.prefix.is_empty() {
                prefixed.push(r);
            }
        }
        let mut servers: Vec<VirtualServerNames> = by_slug.into_values().collect();
        servers.sort_by(|a, b| b.slug.len().cmp(&a.slug.len()).then_with(|| a.slug.cmp(&b.slug)));
        prefixed.sort_by(|a, b| a.prefix.cmp(&b.prefix).then(a.route_id.cmp(&b.route_id)));
        let mut prefixes: HashMap<String, String> = HashMap::new();
        for r in prefixed {
            match prefixes.entry(r.prefix.clone()) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(r.upstream_name.clone());
                }
                std::collections::hash_map::Entry::Occupied(kept) => {
                    if kept.get() != &r.upstream_name {
                        tracing::warn!(
                            prefix = %r.prefix,
                            kept_upstream = %kept.get(),
                            ignored_upstream = %r.upstream_name,
                            ignored_route_id = %r.route_id,
                            "MCP route prefix shared by routes to different upstreams; a bare `<prefix>__<tool>` name the LLM sees resolves to the lowest route id. Keep prefixes unique within a tenant."
                        );
                    }
                }
            }
        }
        Self { servers, prefixes, merged: Vec::new(), sent: HashMap::new() }
    }

    /// Adds the merged connections' addresses.
    pub fn with_merged(mut self, mut slugs: Vec<String>) -> Self {
        slugs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        self.merged = slugs;
        self
    }

    /// The same names, for one request that sent some of the client's tools
    /// under a shorter name: a model calls a tool by the name it was sent, and
    /// every rule reads the call as the tool's own (`declared`: sent name → own
    /// name).
    pub fn with_sent_names(&self, declared: HashMap<String, String>) -> Self {
        Self { sent: declared, ..self.clone() }
    }

    /// The name the tool called as `name` goes by.
    pub fn declared_name<'a>(&'a self, name: &'a str) -> &'a str {
        self.sent.get(name).map_or(name, String::as_str)
    }

    /// The tool a merged connection's `call` names in `name`, read as the
    /// gateway routes it.
    fn named_inside<'a>(&'a self, name: &'a str) -> Option<ToolName<'a>> {
        let server = |written: &str| self.servers.iter().find(|vs| merged_server_name(&vs.slug) == written);
        let (written, tool) = split_route_prefix(name, |written| server(written).is_some())?;
        let (upstream, local) = server(written)?.route(tool)?;
        // The client calls the connection, at the gateway.
        Some(ToolName { names_its_server: true, ..ToolName::served(local, upstream) })
    }
}

/// `slug` as a client may write it: a client that keeps only `[A-Za-z0-9_]`
/// writes its `-` as `_`, and a self-delimiting form (`mcp__<slug>__`,
/// `mcp_<slug>_`) is read in any case. The bare form (`exact_case`) keeps the
/// slug's case: there the name may be a tool of the client's own, and one
/// starting with a slug in another case (`W_A` beside server `w`) is not that
/// server's.
fn slug_eq(slug: &str, written: &str, exact_case: bool) -> bool {
    slug.len() == written.len()
        && slug.bytes().zip(written.bytes()).all(|(s, w)| {
            let fold = |b: u8| match b {
                b'-' => b'_',
                b if exact_case => b,
                b => b.to_ascii_lowercase(),
            };
            fold(s) == fold(w)
        })
}

/// `name` with `slug` (as a client may write it) and then `sep` cut from its
/// front, or `None` when it does not start that way.
fn strip_slug<'n>(name: &'n str, slug: &str, sep: &str, exact_case: bool) -> Option<&'n str> {
    let head = name.get(..slug.len())?;
    slug_eq(slug, head, exact_case).then(|| name[slug.len()..].strip_prefix(sep)).flatten()
}

/// A tool name split for the field profiles: the name its server knows it by,
/// and the MCP server it belongs to (`None` for a tool of no MCP server).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolName<'a> {
    pub local: &'a str,
    pub mcp_server: Option<&'a str>,
    /// The name was read as a tool of one of the tenant's virtual servers —
    /// a tool the gateway itself serves — rather than one the client brought.
    pub gateway: bool,
    /// The name states the gateway's server the client calls the tool at: a virtual
    /// server, or a workspace's merged connection. Not `<prefix>__<tool>`, which is
    /// `gateway` too and may be a tool of the client's own.
    pub names_its_server: bool,
}

impl<'a> ToolName<'a> {
    fn bare(name: &'a str) -> Self {
        Self { local: name, mcp_server: None, gateway: false, names_its_server: false }
    }

    pub(crate) fn served(local: &'a str, upstream: &'a str) -> Self {
        Self { local, mcp_server: Some(upstream), gateway: true, names_its_server: false }
    }
}

/// Split the tool name `name` a model saw (or called) into the name its MCP
/// server knows it by and that server. A name the request sent in place of a
/// longer one is read as the longer one. In order:
///
/// 1. `mcp__<server>__<tool>`: a virtual server's slug whose `<tool>` routes
///    on that server resolves to the route's upstream; any other `<server>`
///    (one the developer wrote into the client themselves) is kept as written,
///    split at its first `__`.
/// 2. `mcp_<slug>_<tool>`, for a virtual server's slug, when `<tool>` routes
///    on that server.
/// 3. `<slug>_<tool>`, the same — only for a client in [`BARE_FORM_CLIENTS`],
///    and never for a whole name the client's own field profiles name
///    literally (its `web_search` is its own tool, not virtual server `web`).
/// 4. `<prefix>__<tool>`, a route prefix of the tenant, read as that route's
///    upstream.
/// 5. Otherwise the whole name, of no MCP server.
///
/// In forms 1 to 3 the address of a merged connection is read too, for its own
/// tools alone ([`MERGED_SERVER`]). [`resolve_tool_call`] reads which tool its
/// `call` runs.
///
/// A `-` in a slug matches a client's `_` ([`slug_eq`]); where two slugs fit,
/// the longer is read. `app_id` is what the client claims to be: it only adds
/// form 3, read after the self-delimiting forms, so it never takes away a
/// reading they give.
pub fn resolve_tool_name<'a>(
    name: &'a str,
    app_id: Option<&str>,
    servers: Option<&'a McpToolNames>,
    profiles: Option<&FieldProfileSet>,
) -> ToolName<'a> {
    let name = servers.map_or(name, |s| s.declared_name(name));
    if let Some(body) = name.strip_prefix("mcp__") {
        // A virtual server's slug is matched whole rather than cut at the
        // first `__`: a slug ending in `-`, written `_`, runs into the separator.
        if let Some(found) = servers.and_then(|s| read_slug_form(body, s, "__", false)) {
            return found;
        }
        // A name the `mcp__` form does not split (a slug starting `mcp-`,
        // written `mcp_`, in another client's form) is read by the forms
        // below.
        if let Some((server, tool)) = body.split_once("__")
            && !server.is_empty()
            && !tool.is_empty()
        {
            return ToolName { local: tool, mcp_server: Some(server), gateway: false, names_its_server: false };
        }
    }
    let Some(servers) = servers else {
        return ToolName::bare(name);
    };
    if let Some(rest) = name.strip_prefix("mcp_")
        && let Some(found) = read_slug_form(rest, servers, "_", false)
    {
        return found;
    }
    if app_id.is_some_and(|app| BARE_FORM_CLIENTS.iter().any(|g| matches_glob(app, g)))
        && let Some(found) = read_slug_form(name, servers, "_", true)
        && !profiles.is_some_and(|p| p.names_tool_literally(name, app_id))
    {
        return found;
    }
    if let Some((prefix, local)) = name.split_once("__")
        && !local.is_empty()
        && let Some(upstream) = servers.prefixes.get(prefix)
    {
        return ToolName::served(local, upstream.as_str());
    }
    ToolName::bare(name)
}

/// `<slug><sep><tool>` for the longest virtual-server slug whose `<tool>`
/// routes on that server. In the `bare` form a slug `mcp` is never read: there
/// it is the lead of another client's form, not a server.
fn read_slug_form<'a>(
    rest: &'a str,
    servers: &'a McpToolNames,
    sep: &str,
    bare: bool,
) -> Option<ToolName<'a>> {
    let own = servers.servers.iter().filter(|vs| !(bare && vs.slug == "mcp")).find_map(|vs| {
        let tool = strip_slug(rest, &vs.slug, sep, bare).filter(|t| !t.is_empty())?;
        let (upstream, local) = vs.route(tool)?;
        Some((vs.slug.len(), ToolName { names_its_server: true, ..ToolName::served(local, upstream) }))
    });
    let merged = servers.merged.iter().filter(|slug| !(bare && *slug == "mcp")).find_map(|slug| {
        let tool = strip_slug(rest, slug, sep, bare)?;
        [MERGED_SEARCH, MERGED_CALL, MERGED_RUN_CODE]
            .contains(&tool)
            // Nobody can be asked about a program: a rule that asks about one has
            // to block it, so it does not say that the gateway asks.
            .then(|| {
                let read = ToolName::served(tool, MERGED_SERVER);
                (slug.len(), ToolName { names_its_server: tool != MERGED_RUN_CODE, ..read })
            })
    });
    // The longer address is read, as between two servers.
    match (own, merged) {
        (Some(own), Some(merged)) => Some(if merged.0 > own.0 { merged.1 } else { own.1 }),
        (own, merged) => own.or(merged).map(|(_, tool)| tool),
    }
}

/// A call as the rules read it: the tool that runs, with its own arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct CallReading<'a> {
    pub tool: ToolName<'a>,
    pub arguments: Option<Cow<'a, Value>>,
    /// How many tools the call was made through ([`resolve_tool_call`]):
    /// `arguments` are the ones on the wire (0), or that many `arguments` deep
    /// in them.
    pub through: usize,
}

/// Read a call the model made. A tool that runs another one never hides it: a
/// merged connection's `call`, and the clients' own in [`CLIENT_WRAPPERS`], are
/// read as the tool they name. A client's own may name the connection's `call`,
/// which is read through too. Nothing else nests. A call whose inner name is no
/// tool here is read as the wrapper: the gateway refuses it. `arguments` are the
/// call's [`opened_arguments`].
pub fn resolve_tool_call<'a>(
    name: &'a str,
    arguments: Option<&'a Value>,
    app_id: Option<&str>,
    servers: Option<&'a McpToolNames>,
    profiles: Option<&FieldProfileSet>,
) -> CallReading<'a> {
    let tool = resolve_tool_name(name, app_id, servers, profiles);
    if let Some(inner) = client_wrapped_name(name, arguments, app_id) {
        let inner = resolve_tool_name(inner, app_id, servers, profiles);
        return match through_merged(&inner, arguments.and_then(|a| a.get("arguments")), servers) {
            Some((tool, arguments)) => CallReading { tool, arguments, through: 2 },
            None => CallReading { tool: inner, arguments: arguments.and_then(inner_arguments), through: 1 },
        };
    }
    match through_merged(&tool, arguments, servers) {
        Some((tool, arguments)) => CallReading { tool, arguments, through: 1 },
        None => CallReading { tool, arguments: arguments.map(Cow::Borrowed), through: 0 },
    }
}

/// The tool a merged connection's `call` runs, with its arguments; `None` when
/// `tool` is not that `call`, or names no tool here.
fn through_merged<'a>(
    tool: &ToolName<'_>,
    arguments: Option<&'a Value>,
    servers: Option<&'a McpToolNames>,
) -> Option<(ToolName<'a>, Option<Cow<'a, Value>>)> {
    if !(tool.gateway && tool.mcp_server == Some(MERGED_SERVER) && tool.local == MERGED_CALL) {
        return None;
    }
    let arguments = arguments?;
    let named = servers?.named_inside(inner_name(arguments)?)?;
    Some((named, inner_arguments(arguments)))
}

/// `arguments` as [`resolve_tool_call`] reads them: a call through the client's
/// own wrapper ([`CLIENT_WRAPPERS`]) whose tool is given its arguments as JSON
/// text has them as the object that text spells.
pub fn opened_arguments<'v>(
    name: &str,
    arguments: Option<&'v Value>,
    app_id: Option<&str>,
) -> Option<Cow<'v, Value>> {
    let sent = arguments?;
    if client_wrapped_name(name, arguments, app_id).is_none() {
        return Some(Cow::Borrowed(sent));
    }
    Some(match (inner_arguments(sent), sent) {
        (Some(Cow::Owned(object)), Value::Object(wrapper)) => {
            let mut wrapper = wrapper.clone();
            wrapper.insert("arguments".to_string(), object);
            Cow::Owned(Value::Object(wrapper))
        }
        _ => Cow::Borrowed(sent),
    })
}

/// The tool a call through the client's own wrapper ([`CLIENT_WRAPPERS`]) names,
/// as the client declares it.
pub fn client_wrapped_name<'a>(name: &str, arguments: Option<&'a Value>, app_id: Option<&str>) -> Option<&'a str> {
    let app = app_id?;
    CLIENT_WRAPPERS.iter().any(|(g, t)| *t == name && matches_glob(app, g)).then(|| inner_name(arguments?)).flatten()
}

fn inner_name(arguments: &Value) -> Option<&str> {
    arguments.get("name").and_then(Value::as_str).filter(|n| !n.is_empty())
}

/// The arguments a wrapped call gives its tool. Some models write the object as
/// its JSON text, which the gateway reads too.
fn inner_arguments(outer: &Value) -> Option<Cow<'_, Value>> {
    match outer.get("arguments")? {
        object @ Value::Object(_) => Some(Cow::Borrowed(object)),
        Value::String(text) => serde_json::from_str(text).ok().filter(Value::is_object).map(Cow::Owned),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tool_rules::FieldProfile;
    use proptest::prelude::*;

    fn names(routes: &[(&str, &str, &str)]) -> McpToolNames {
        McpToolNames::new(
            routes
                .iter()
                .map(|(slug, prefix, upstream)| ToolNameRoute {
                    virtual_server_slug: slug.to_string(),
                    prefix: prefix.to_string(),
                    upstream_name: upstream.to_string(),
                    route_id: uuid::Uuid::new_v4(),
                })
                .collect(),
        )
    }

    /// Whether a rule that asks can be left to the gateway: only for a tool the
    /// client calls there, by its own address or through a merged connection.
    #[test]
    fn a_name_says_whether_its_call_comes_to_the_gateway() {
        let s = names(&[("web", "", "builtin-web"), ("all", "db", "db-up")]).with_merged(vec!["tools".into()]);
        let through = |name: &str| serde_json::json!({"name": name, "arguments": {}});
        for (name, args, app, gateway, comes) in [
            ("mcp__web__web_fetch", None, None, true, true),
            ("mcp__tools__call", None, None, true, true),
            ("mcp__tools__search", None, None, true, true),
            ("mcp__tools__call", Some(through("web__web_fetch")), None, true, true),
            ("tool_call", Some(through("mcp__web__web_fetch")), Some("qwen-code"), true, true),
            ("tool_call", Some(through("run_shell_command")), Some("qwen-code"), false, false),
            // Nobody can be asked about a program.
            ("mcp__tools__run_code", None, None, true, false),
            // A client's own function can have this name.
            ("db__query", None, None, true, false),
            ("mcp__tools__delete", None, None, false, false),
            ("call", None, None, false, false),
        ] {
            let read = resolve_tool_call(name, args.as_ref(), app, Some(&s), None).tool;
            assert_eq!((read.gateway, read.names_its_server), (gateway, comes), "{name} {args:?}");
        }
    }

    fn profile(json: serde_json::Value) -> FieldProfile {
        serde_json::from_value(json).expect("a valid field profile")
    }

    /// The seeded profiles a gateway web call and a client's own web tool meet.
    fn web_profiles() -> FieldProfileSet {
        FieldProfileSet::new(vec![
            profile(serde_json::json!({"tool_id": "web_fetch", "tool_pattern": "web_fetch",
                "mcp_server": "builtin-web", "field": "url", "normalizer": "url"})),
            profile(serde_json::json!({"tool_id": "web_search", "tool_pattern": "web_search|websearch",
                "field": "query", "normalizer": "raw"})),
        ])
    }

    fn resolve<'a>(name: &'a str, app: Option<&str>, servers: &'a McpToolNames) -> (&'a str, Option<&'a str>) {
        let t = resolve_tool_name(name, app, Some(servers), Some(&web_profiles()));
        (t.local, t.mcp_server)
    }

    #[test]
    fn a_gateway_tool_resolves_to_its_upstream_under_every_clients_form() {
        let web = names(&[("web", "", "builtin-web")]);
        for (name, app) in [
            ("mcp__web__web_fetch", Some("claude-code")),
            ("mcp__web__web_fetch", Some("codex")),
            ("mcp_web_web_fetch", Some("gemini-cli")),
            ("mcp_web_web_fetch", Some("crush")),
            ("web_web_fetch", Some("opencode")),
        ] {
            assert_eq!(resolve(name, app, &web), ("web_fetch", Some("builtin-web")), "{name} under {app:?}");
            let t = resolve_tool_name(name, app, Some(&web), Some(&web_profiles()));
            assert_eq!(
                web_profiles().resolve_tool_id(t.local, app, t.mcp_server),
                Some("web_fetch"),
                "{name} must reach the upstream's own profile"
            );
        }
    }

    #[test]
    fn a_bare_name_is_read_only_for_a_client_that_writes_it_and_not_for_its_own_tool() {
        let web = names(&[("web", "", "builtin-web")]);
        assert_eq!(resolve("web_web_fetch", Some("opencode"), &web), ("web_fetch", Some("builtin-web")));
        // The client's own tool, named literally by a profile, stays its own.
        assert_eq!(resolve("web_search", Some("opencode"), &web), ("web_search", None));
        // Another client's bare name is never read as a server's.
        assert_eq!(resolve("web_web_fetch", Some("claude-code"), &web), ("web_web_fetch", None));
        assert_eq!(resolve("web_web_fetch", None, &web), ("web_web_fetch", None));
    }

    #[test]
    fn the_longer_slug_wins_and_a_dash_matches_an_underscore() {
        let both = names(&[("web", "", "builtin-web"), ("web-tools", "", "tools-up")]);
        assert_eq!(resolve("mcp_web_tools_x", None, &both), ("x", Some("tools-up")));
        assert_eq!(resolve("mcp__web_tools__x", None, &both), ("x", Some("tools-up")));
        assert_eq!(resolve("mcp__web-tools__x", None, &both), ("x", Some("tools-up")));
        assert_eq!(resolve("web-tools_x", Some("opencode"), &both), ("x", Some("tools-up")));
        assert_eq!(resolve("mcp_web_x", None, &both), ("x", Some("builtin-web")));
    }

    #[test]
    fn a_server_that_is_not_a_virtual_server_keeps_its_written_name() {
        let web = names(&[("web", "", "builtin-web")]);
        assert_eq!(resolve("mcp__github__create_issue", None, &web), ("create_issue", Some("github")));
        assert_eq!(resolve("mcp_github_create_issue", None, &web), ("mcp_github_create_issue", None));
        assert_eq!(resolve("Bash", Some("opencode"), &web), ("Bash", None));
        // An empty server or tool segment is no MCP name.
        assert_eq!(resolve("mcp____web_fetch", None, &web), ("mcp____web_fetch", None));
        assert_eq!(resolve("mcp__github__", None, &web), ("mcp__github__", None));
        // Without the tenant's servers only the self-delimiting form is read.
        let t = resolve_tool_name("mcp__web__web_fetch", None, None, None);
        assert_eq!((t.local, t.mcp_server), ("web_fetch", Some("web")));
        let t = resolve_tool_name("mcp_web_web_fetch", None, None, None);
        assert_eq!((t.local, t.mcp_server), ("mcp_web_web_fetch", None));
    }

    #[test]
    fn a_route_prefix_resolves_under_a_server_and_bare() {
        let gh = names(&[("gh-tools", "gh", "github-up"), ("gh-tools", "", "plain-up")]);
        assert_eq!(resolve("mcp__gh-tools__gh__create_issue", None, &gh), ("create_issue", Some("github-up")));
        assert_eq!(resolve("mcp__gh-tools__list", None, &gh), ("list", Some("plain-up")));
        assert_eq!(resolve("gh_tools_gh__create_issue", Some("opencode"), &gh), ("create_issue", Some("github-up")));
        assert_eq!(resolve("gh__create_issue", None, &gh), ("create_issue", Some("github-up")));
        // A name claiming a prefix with nothing after it is no route's.
        assert_eq!(resolve("mcp__gh-tools__gh__", None, &gh), ("gh__", Some("gh-tools")));
    }

    #[test]
    fn a_slug_named_mcp_is_never_read_in_the_bare_form() {
        let m = names(&[("mcp", "", "m-up")]);
        assert_eq!(resolve("mcp_x", Some("opencode"), &m), ("mcp_x", None));
        assert_eq!(resolve("mcp_mcp_x", None, &m), ("x", Some("m-up")));
        assert_eq!(resolve("mcp__mcp__x", None, &m), ("x", Some("m-up")));
    }

    #[test]
    fn servers_sharing_an_upstream_or_named_like_another_resolve_by_their_own_routes() {
        let s = names(&[("a", "", "b"), ("b", "", "c"), ("d", "", "b")]);
        assert_eq!(resolve("mcp__a__t", None, &s), ("t", Some("b")));
        assert_eq!(resolve("mcp__b__t", None, &s), ("t", Some("c")));
        assert_eq!(resolve("mcp__d__t", None, &s), ("t", Some("b")));
    }

    /// A gateway call's server is the upstream behind the virtual server, as on
    /// the MCP path: a profile keyed on the slug matches only where the
    /// tenant's virtual servers are not known. The call is the gateway's.
    #[test]
    fn a_profile_keyed_on_a_slug_gives_way_to_the_upstreams() {
        let web = names(&[("web", "", "builtin-web")]);
        let by_slug = FieldProfileSet::new(vec![profile(serde_json::json!({"tool_id": "slug_keyed",
            "tool_pattern": "web_fetch", "mcp_server": "web", "field": "url", "normalizer": "url"}))]);
        let unknown_servers = resolve_tool_name("mcp__web__web_fetch", None, None, Some(&by_slug));
        assert_eq!(by_slug.resolve_tool_id(unknown_servers.local, None, unknown_servers.mcp_server), Some("slug_keyed"));
        assert!(!unknown_servers.gateway);
        let known_servers = resolve_tool_name("mcp__web__web_fetch", None, Some(&web), Some(&by_slug));
        assert_eq!(by_slug.resolve_tool_id(known_servers.local, None, known_servers.mcp_server), None);
        assert!(known_servers.gateway);
    }

    /// A tool of the client's own whose name starts with a server's slug in
    /// another case is the client's: the case a slug is written in is kept.
    #[test]
    fn a_slug_in_another_case_is_not_the_server() {
        let s = names(&[("a", "", "u1"), ("u", "", "u2"), ("w", "", "u3")]);
        assert_eq!(resolve("U_a", Some("opencode"), &s), ("U_a", None));
        assert_eq!(resolve("W_A", Some("opencode"), &s), ("W_A", None));
        // Positive control: the slug as written reads as the server, and a
        // self-delimiting form reads it in any case.
        assert_eq!(resolve("u_a", Some("opencode"), &s), ("a", Some("u2")));
        assert_eq!(resolve("mcp__U__a", None, &s), ("a", Some("u2")));
        assert_eq!(resolve("mcp_W_A", None, &s), ("A", Some("u3")));
    }

    /// A slug that starts `mcp-` written in the bare form (`mcp___A` for
    /// server `mcp--`) begins like the `mcp__` form, which does not split it:
    /// it is read by the bare form. Positive control: a name the `mcp__` form
    /// splits stays the developer's own server's.
    #[test]
    fn a_slug_starting_mcp_is_read_in_the_bare_form() {
        let s = names(&[("mcp--", "", "the-upstream")]);
        let t = resolve_tool_name("mcp___A", Some("opencode"), Some(&s), None);
        assert_eq!((t.local, t.mcp_server), ("A", Some("the-upstream")));
        let own = resolve_tool_name("mcp__theirs__A", Some("opencode"), Some(&s), None);
        assert_eq!((own.local, own.mcp_server), ("A", Some("theirs")));
    }

    /// A merged connection's own tools are the gateway's under every client's
    /// form, and no other name on that address is read.
    #[test]
    fn a_merged_connections_tools_are_read_under_every_clients_form() {
        let s = names(&[("web", "", "builtin-web")]).with_merged(vec!["web-all".into()]);
        for (name, app) in [
            ("mcp__web-all__search", Some("claude-code")),
            ("mcp__web_all__search", Some("codex")),
            ("mcp_web-all_search", Some("crush")),
            ("web-all_search", Some("opencode")),
        ] {
            assert_eq!(resolve(name, app, &s), ("search", Some(MERGED_SERVER)), "{name}");
        }
        assert_eq!(resolve("mcp__web-all__run_code", None, &s), ("run_code", Some(MERGED_SERVER)));
        assert_eq!(resolve("mcp__web-all__other", None, &s), ("other", Some("web-all")));
        // A client's own tool of the same name stays its own.
        assert_eq!(resolve("search", Some("crush"), &s), ("search", None));
    }

    #[test]
    fn a_call_is_read_as_the_tool_it_names() {
        let s = names(&[("git-hub", "", "github-up"), ("a--b", "x", "odd-up")]).with_merged(vec!["tools".into()]);
        let read = |args: serde_json::Value| {
            let r = resolve_tool_call("mcp__tools__call", Some(&args), None, Some(&s), None);
            (r.tool.local.to_string(), r.tool.mcp_server.map(str::to_string), r.arguments.map(Cow::into_owned), r.through)
        };
        let issue = serde_json::json!({"title": "t"});
        let expected = ("create_issue".to_string(), Some("github-up".to_string()), Some(issue.clone()), 1);
        assert_eq!(read(serde_json::json!({"name": "git_hub__create_issue", "arguments": issue})), expected);
        // The object as its JSON text.
        assert_eq!(read(serde_json::json!({"name": "git_hub__create_issue", "arguments": issue.to_string()})), expected);
        // An address `_` cannot spell keeps its own, and its route's prefix is read.
        let odd = read(serde_json::json!({"name": "a--b__x__t", "arguments": {}}));
        assert_eq!((odd.0.as_str(), odd.1.as_deref()), ("t", Some("odd-up")));
        // No tool here: the call stays the wrapper, with its own arguments.
        for args in [
            serde_json::json!({"name": "nothing__t", "arguments": {}}),
            serde_json::json!({"name": "git-hub__t", "arguments": {}}),
            serde_json::json!({"arguments": {}}),
        ] {
            let r = read(args.clone());
            assert_eq!(r, ("call".into(), Some(MERGED_SERVER.into()), Some(args), 0));
        }
    }

    /// Only the client known to have the wrapper is read through it.
    #[test]
    fn a_clients_own_wrapper_is_read_as_the_tool_it_runs() {
        let args = serde_json::json!({"name": "run_shell_command", "arguments": {"command": "ls"}});
        let qwen = resolve_tool_call("tool_call", Some(&args), Some("qwen-code"), None, None);
        assert_eq!((qwen.tool.local, qwen.through), ("run_shell_command", 1));
        assert_eq!(qwen.arguments.as_deref(), args.get("arguments"));
        let other = resolve_tool_call("tool_call", Some(&args), Some("claude-code"), None, None);
        assert_eq!((other.tool.local, other.through), ("tool_call", 0));
        assert_eq!(other.arguments.as_deref(), Some(&args));
    }

    /// A client that reaches its MCP tools through its own wrapper calls the
    /// connection's `call` inside it.
    #[test]
    fn a_clients_wrapper_around_the_connections_call_is_read_through_both() {
        let s = names(&[("github", "", "github-up")]).with_merged(vec!["tools".into()]);
        let read = |args: &serde_json::Value| {
            let opened = opened_arguments("tool_call", Some(args), Some("qwen-code"));
            let r = resolve_tool_call("tool_call", opened.as_deref(), Some("qwen-code"), Some(&s), None);
            (r.tool.local.to_string(), r.tool.mcp_server.map(str::to_string), r.arguments.map(Cow::into_owned), r.through)
        };
        let inner = serde_json::json!({"name": "github__delete_repo", "arguments": {"repo": "a"}});
        let real = read(&serde_json::json!({"name": "mcp__tools__call", "arguments": inner.clone()}));
        assert_eq!(real, ("delete_repo".into(), Some("github-up".into()), Some(serde_json::json!({"repo": "a"})), 2));
        // What the `call` is given, and what its tool is, as JSON text.
        let text = serde_json::json!({"name": "github__delete_repo", "arguments": r#"{"repo": "a"}"#}).to_string();
        // An encoder may escape any character of the name.
        let escaped = inner.to_string().replace("github__", r"github\u005f_");
        assert_ne!(escaped, inner.to_string());
        for given in [inner.to_string(), text, escaped] {
            assert_eq!(read(&serde_json::json!({"name": "mcp__tools__call", "arguments": given})), real);
        }
        // A name the connection does not have: its `call`, as a direct one is.
        let unknown = serde_json::json!({"name": "nothing__t", "arguments": {}});
        let refused = read(&serde_json::json!({"name": "mcp__tools__call", "arguments": unknown}));
        assert_eq!(refused, ("call".into(), Some(MERGED_SERVER.into()), Some(unknown), 1));
    }

    fn slug() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,12}".prop_filter("not the bare lead", |s| s != "mcp")
    }
    fn prefix() -> impl Strategy<Value = String> {
        prop_oneof![Just(String::new()), "[a-z][a-z0-9]{0,5}"]
    }
    fn tool() -> impl Strategy<Value = String> {
        "[A-Za-z][A-Za-z0-9.-]{0,10}(_[A-Za-z0-9]{1,4}){0,2}"
    }

    proptest! {
        /// Every form a client writes a gateway tool under reads back as the
        /// upstream's name for the tool and that upstream.
        #[test]
        fn every_written_form_reads_back_the_upstreams_tool(slug in slug(), prefix in prefix(), tool in tool()) {
            let servers = names(&[(&slug, &prefix, "the-upstream")]);
            let wire = if prefix.is_empty() { tool.clone() } else { format!("{prefix}__{tool}") };
            let underscored = slug.replace('-', "_");
            for (name, app) in [
                (format!("mcp__{slug}__{wire}"), "claude-code"),
                (format!("mcp__{underscored}__{wire}"), "codex"),
                (format!("mcp_{slug}_{wire}"), "gemini-cli"),
                (format!("{underscored}_{wire}"), "opencode"),
            ] {
                let t = resolve_tool_name(&name, Some(app), Some(&servers), None);
                prop_assert_eq!((t.local, t.mcp_server), (tool.as_str(), Some("the-upstream")), "{}", name);
            }
        }

        /// Whatever server and tool a `call` names, it reads as the call of
        /// that tool on its own address.
        #[test]
        fn a_call_reads_as_its_tools_own_call(slug in slug(), prefix in prefix(), tool in tool()) {
            let servers = names(&[(&slug, &prefix, "the-upstream")]).with_merged(vec!["0merged".into()]);
            let wire = if prefix.is_empty() { tool.clone() } else { format!("{prefix}__{tool}") };
            let args = serde_json::json!({"name": format!("{}__{wire}", merged_server_name(&slug)), "arguments": {"a": 1}});
            let read = resolve_tool_call("mcp__0merged__call", Some(&args), None, Some(&servers), None);
            prop_assert_eq!(read.through, 1);
            prop_assert_eq!((read.tool.local, read.tool.mcp_server), (tool.as_str(), Some("the-upstream")));
        }

        /// A whole name the client's profiles name literally is never read as
        /// a virtual server's, in the bare form.
        #[test]
        fn a_literal_builtin_never_reads_as_a_server(slug in slug(), tool in tool()) {
            let servers = names(&[(&slug, "", "the-upstream")]);
            let name = format!("{}_{tool}", slug.replace('-', "_"));
            let own = FieldProfileSet::new(vec![profile(serde_json::json!({"tool_id": "own",
                "tool_pattern": name.clone(), "app_filter": "opencode", "field": "x", "normalizer": "raw"}))]);
            let t = resolve_tool_name(&name, Some("opencode"), Some(&servers), Some(&own));
            prop_assert_eq!((t.local, t.mcp_server), (name.as_str(), None));
        }

        /// A server whose slug a name does not carry never changes how the
        /// name reads.
        #[test]
        fn an_unrelated_server_changes_nothing(slug in slug(), other in slug(), tool in tool()) {
            let fold = |s: &str| s.replace('-', "_");
            prop_assume!(!fold(&tool).contains(&fold(&other)) && !fold(&slug).contains(&fold(&other)));
            let one = names(&[(&slug, "", "u1")]);
            let two = names(&[(&slug, "", "u1"), (&other, "", "u2")]);
            for name in [
                format!("mcp__{slug}__{tool}"),
                format!("mcp_{slug}_{tool}"),
                format!("{}_{tool}", fold(&slug)),
                tool.clone(),
            ] {
                let a = resolve_tool_name(&name, Some("opencode"), Some(&one), None);
                let b = resolve_tool_name(&name, Some("opencode"), Some(&two), None);
                prop_assert_eq!(a, b, "{}", name);
            }
        }
    }
}
