//! The gateway's MCP servers `ssai run` gives a client whose files hold none:
//! what is kept of them in the client's record, and what is said.

use anyhow::{Context as _, Result};
use streamscope_client_templates::render::PROJECT_SCOPE;
use streamscope_client_templates::run_mcp::Servers;
use streamscope_client_templates::{given_servers, gives_all, Value};

use crate::api::ClientBundle;
use crate::state::{ManagedClient, WorkspaceManifest};

/// The servers `cb`'s client is given at each `ssai run`: none for a client
/// set up in a project, whose file holds them.
pub(crate) fn servers(cb: &ClientBundle, in_project: bool) -> Result<Servers> {
    let mut placeholders = cb.placeholders.clone();
    placeholders.insert(PROJECT_SCOPE.into(), Value::Bool(in_project));
    given_servers(&cb.template, &placeholders).with_context(|| format!("render the MCP servers of {}", cb.label))
}

/// The client works only under `ssai run`: the workspace refuses it elsewhere,
/// or its files hold the address only a sandbox answers
/// ([`crate::gateway_address`]).
pub(crate) fn sandbox_required(cb: &ClientBundle) -> bool {
    cb.gateway_origin.is_some() || matches!(cb.placeholders.get("run_keys_enforced"), Some(Value::Bool(true)))
}

/// Whether the steps that add the servers by hand are of use: for a start
/// without `ssai run`, which a workspace that requires the sandbox refuses,
/// and for a server `ssai run` does not give.
pub(crate) fn steps_needed(cb: &ClientBundle, given: &Servers) -> bool {
    given.is_empty() || !sandbox_required(cb) || !gives_all(given, &cb.placeholders)
}

/// Name them.
pub(crate) fn say(cb: &ClientBundle, given: &Servers) {
    if !given.is_empty() {
        let names: Vec<&str> = given.keys().map(String::as_str).collect();
        println!("  {} {} (given at each `ssai run {}`)", crate::ui::muted("MCP servers:"), names.join(", "), cb.client_id);
    }
}

/// What a run of `managed` gives: its recorded servers that are at the
/// gateway. Any other would be one the check of what a client loads never saw.
pub(crate) fn for_run(managed: &ManagedClient, ws: &WorkspaceManifest, host_key: &str) -> Servers {
    let claude = managed.launch_command.as_deref().is_some_and(|c| crate::run_keys::agent(c) == "claude");
    if !claude {
        return Servers::new();
    }
    let gateway = super::run::gateway_origins(host_key, &ws.proxy_origins);
    let mut servers = managed.run_mcp.clone();
    servers.retain(|_, entry| crate::sandbox::trust::is_gateways(entry, &gateway));
    servers
}

#[cfg(test)]
#[path = "given_mcp_tests.rs"]
mod tests;
