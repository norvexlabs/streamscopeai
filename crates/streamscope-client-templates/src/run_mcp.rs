//! The MCP servers `ssai run` gives a client at each start.
//!
//! Claude Code reads its own MCP servers for every folder from a file it also
//! keeps its state in, which nothing else may write. A configuration in the
//! home folder therefore has no file for the gateway's servers: the CLI keeps
//! what this module renders in its own record, and `ssai run` hands it to the
//! client on its command line.
//!
//! INVARIANT: what is given holds no value of the user's and no key. An entry
//! that still has a placeholder to fill is left out ([`given_servers`]): on
//! the command line the user could never fill it, and it would hide the
//! server of that name they added with their own value.

use std::collections::BTreeMap;

use crate::render::{render_unless_empty, Value, MCP_ITEM_ENABLED, PLACEHOLDER_START, PROJECT_SCOPE};
use crate::types::{ClientProfileTemplate, TemplateFormat};
use crate::RenderError;

/// Servers by name, each as the client's own configuration holds one.
pub type Servers = serde_json::Map<String, serde_json::Value>;

/// The servers a client written with `template` is given at each `ssai run`:
/// those of the gateway that are on and need no value of the user's. Empty
/// when the template gives none, and for a project's own configuration, whose
/// servers are in the project's file.
pub fn given_servers(template: &ClientProfileTemplate, placeholders: &BTreeMap<String, Value>) -> Result<Servers, RenderError> {
    let mut servers = rendered(template, placeholders)?;
    servers.retain(|_, entry| !entry.to_string().contains(PLACEHOLDER_START));
    Ok(servers)
}

/// Whether [`given_servers`] is every gateway server of this render that is
/// on: the client then needs nothing else for `ssai run`.
pub fn gives_all(given: &Servers, placeholders: &BTreeMap<String, Value>) -> bool {
    gateway_servers_on(placeholders).iter().all(|item| matches!(item.get("slug"), Some(Value::String(slug)) if given.contains_key(slug)))
}

/// The template's whole answer, placeholders included.
pub(crate) fn rendered(template: &ClientProfileTemplate, placeholders: &BTreeMap<String, Value>) -> Result<Servers, RenderError> {
    let Some(body) = &template.run_mcp else { return Ok(Servers::new()) };
    if matches!(placeholders.get(PROJECT_SCOPE), Some(Value::Bool(true))) {
        return Ok(Servers::new());
    }
    // The body is handed only what it may give, so `@last` tells it where the
    // last comma goes, and no template can forget one of the two conditions.
    let mut handed = placeholders.clone();
    handed.insert("mcp_servers".into(), Value::List(gateway_servers_on(placeholders)));
    let Some(text) = render_unless_empty(body, TemplateFormat::Json, &handed)? else { return Ok(Servers::new()) };
    let invalid = |message: &str| RenderError::InvalidOutput { format: TemplateFormat::Json, message: message.into() };
    let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| invalid(&e.to_string()))?;
    let Some(servers) = doc.as_object().filter(|d| d.len() == 1).and_then(|d| d.get("mcpServers")).and_then(|s| s.as_object()) else {
        return Err(invalid("run_mcp must be {\"mcpServers\": {…}} and nothing else"));
    };
    if servers.values().any(|s| s.get("command").is_some() || s.get("url").is_none_or(|u| !u.is_string())) {
        return Err(invalid("run_mcp gives only servers with a `url`: a command of the user's computer is not given on a command line"));
    }
    Ok(servers.clone())
}

fn gateway_servers_on(placeholders: &BTreeMap<String, Value>) -> Vec<BTreeMap<String, Value>> {
    let Some(Value::List(items)) = placeholders.get("mcp_servers") else { return Vec::new() };
    let is = |item: &BTreeMap<String, Value>, key: &str, value: bool| matches!(item.get(key), Some(Value::Bool(b)) if *b == value);
    items.iter().filter(|item| !is(item, "local", true) && !is(item, MCP_ITEM_ENABLED, false)).cloned().collect()
}

#[cfg(test)]
#[path = "run_mcp_tests.rs"]
mod tests;
