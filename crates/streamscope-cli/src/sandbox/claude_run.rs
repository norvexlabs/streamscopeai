//! What a run gives Claude Code beside its files: the settings that carry the
//! run's key, and the gateway's MCP servers.
//!
//! Claude Code reads its MCP servers for every folder from `~/.claude.json`,
//! which it also keeps its state in, so nothing but Claude Code writes there.
//! A client set up in the home folder has its servers in the record of
//! `ssai provision` instead, and each run gives them with `--mcp-config`
//! (checked on 2.1.358): several such arguments add up and the last one wins,
//! a server given so wins over one of that name in a file, and Claude Code
//! asks no approval for it.
//!
//! INVARIANTS
//! - No key is in the argument: a server reads it from `STREAMSCOPE_MCP_KEY`,
//!   or asks `ssai run-key` ([`streamscope_client_templates::given_servers`]).
//! - Nothing of the developer's is lost: ours comes first, so their own
//!   `--mcp-config` wins; a server of their own with that name is kept in
//!   place of ours; `--strict-mcp-config` means theirs alone.
//! - The check of what a client loads ([`super::trust`]) reads the developer's
//!   arguments, never these, and only a server at the gateway is given: its
//!   check stays whole.
//! - The sandboxed tool cannot change what the next run gives: the record is
//!   in a folder no sandbox opens, and there is no file but on Windows, where
//!   the account may only read it.

use streamscope_client_templates::run_mcp::Servers;

use super::trust::FoundServer;
use super::LaunchSpec;

/// What the run gives Claude Code; nothing for another client.
#[derive(Debug, Clone, Default)]
pub struct ClaudeRun {
    /// The settings given above its files: its MCP servers then send the run's
    /// key where it does not run their header command (a folder not trusted
    /// yet) or where they have none (a server added by `claude mcp add`). Holds
    /// the key: a private file, never an argument.
    #[cfg_attr(windows, allow(dead_code, reason = "the sandbox account reads no file of the developer's"))]
    pub settings: Option<String>,
    /// The gateway's MCP servers, by name.
    pub servers: Servers,
}

/// The argument; written `--mcp-config=<value>`, since the plain form also
/// takes the arguments after it.
const FLAG: &str = "--mcp-config";

/// The developer asks for the servers of their own arguments alone.
const STRICT: &str = "--strict-mcp-config";

/// The most one argument may hold: Linux refuses one over 128 KiB.
const ARGUMENT_BYTES: usize = 120 << 10;

/// Where an administrator of the computer puts the only servers Claude Code
/// may load. It then refuses to start with an argument that gives others.
fn only_managed() -> bool {
    let places: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\ClaudeCode\managed-mcp.json"]
    } else if cfg!(target_os = "macos") {
        &["/Library/Application Support/ClaudeCode/managed-mcp.json"]
    } else if cfg!(target_os = "freebsd") {
        &["/etc/claude-code/managed-mcp.json", "/compat/linux/etc/claude-code/managed-mcp.json"]
    } else {
        &["/etc/claude-code/managed-mcp.json"]
    };
    places.iter().any(|p| std::path::Path::new(p).exists())
}

/// Whether the servers in `place` go by their own name in Claude Code: its own
/// file and a project's. A plugin's have the plugin's name before theirs, and
/// a subagent's are its own.
fn goes_by_name(place: &str) -> bool {
    let mut parts = place.rsplit(['/', '\\']);
    let file = parts.next().unwrap_or_default();
    file == ".claude.json" || (file == ".mcp.json" && !parts.any(|dir| dir == ".claude"))
}

/// `servers` as this run gives them, for a client started with `args` and
/// having `own` servers that are not the gateway's; and what is said of it.
fn given(mut servers: Servers, own: &[FoundServer], args: &[String], only_managed: bool) -> (Servers, Vec<String>) {
    let strict = args.iter().take_while(|a| *a != "--").any(|a| a == STRICT);
    if servers.is_empty() || strict {
        return (Servers::new(), Vec::new());
    }
    if only_managed {
        let why = "this computer's administrator sets which MCP servers Claude Code loads: the gateway's are not added";
        return (Servers::new(), vec![why.into()]);
    }
    let mut notes = Vec::new();
    servers.retain(|name, _| {
        let Some(theirs) = own.iter().find(|s| s.name == *name && s.places.iter().any(|p| goes_by_name(p))) else { return true };
        notes.push(format!(
            "{} has an MCP server named {name}, so the gateway's {name} is not given to Claude Code in this run — rename yours to have both",
            theirs.places.join(", ")
        ));
        false
    });
    (servers, notes)
}

/// The argument that gives `servers`.
fn argument(servers: &Servers) -> Option<String> {
    (!servers.is_empty()).then(|| format!("{FLAG}={}", serde_json::json!({ "mcpServers": servers })))
}

/// The arguments of a client that runs on this computer, `args` being the
/// developer's: the gateway's servers before them. Call it once what the
/// client loads was checked, or keep the developer's arguments for the check.
pub(super) fn give_here(spec: &mut LaunchSpec) -> anyhow::Result<()> {
    let servers = std::mem::take(&mut spec.claude.servers);
    if servers.is_empty() {
        return Ok(());
    }
    let own = super::trust::Here::own_servers(spec)?;
    let (servers, notes) = given(servers, &own, &spec.args, only_managed());
    notes.iter().for_each(|n| crate::ui::note("", n));
    #[cfg(windows)]
    let argument = match servers.is_empty() {
        true => None,
        // A batch launcher (an npm install's `claude.cmd`) can be given no quote.
        false => {
            let text = serde_json::json!({ "mcpServers": servers }).to_string();
            let file = super::windows::prepare::place_named(&servers_dir()?, "json", text.as_bytes())?;
            let argument = format!("{FLAG}={}", file.display());
            // Granted to the sandbox account to read, as those are.
            spec.ca_files.push(file);
            Some(argument)
        }
    };
    #[cfg(not(windows))]
    let argument = bounded(argument(&servers));
    spec.args.splice(0..0, argument);
    Ok(())
}

/// The same inside a container, where `args` starts with the program: `own` is
/// what the check found there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "the container sandbox runs on Linux"))]
pub(super) fn give_in_container(argv: &[String], servers: &Servers, own: &[FoundServer]) -> Vec<String> {
    let (servers, notes) = given(servers.clone(), own, argv, only_managed());
    notes.iter().for_each(|n| crate::ui::note("", n));
    let (program, args) = argv.split_at(argv.len().min(1));
    program.iter().cloned().chain(bounded(argument(&servers))).chain(args.iter().cloned()).collect()
}

fn bounded(argument: Option<String>) -> Option<String> {
    argument.filter(|a| {
        let fits = a.len() <= ARGUMENT_BYTES;
        if !fits {
            crate::ui::warn("", "too many MCP servers to give to Claude Code: none of the gateway's is given in this run");
        }
        fits
    })
}

/// Where Windows keeps what a run gives: a file for each content, so a run
/// never changes the one another run reads.
#[cfg_attr(not(windows), allow(dead_code, reason = "a file only on Windows"))]
fn servers_dir() -> anyhow::Result<std::path::PathBuf> {
    Ok(crate::state::cache_dir()?.join("sandbox-mcp"))
}

/// Remove those files: the next run writes the one it needs again.
pub fn forget_files() {
    #[cfg(windows)]
    if let Ok(dir) = servers_dir() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
#[path = "claude_run_tests.rs"]
mod tests;
