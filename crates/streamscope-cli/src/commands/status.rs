//! `ssai status` — login state per gateway plus the health of every
//! file we provisioned (present / edited since provisioning / missing), in the
//! project of the current folder and in the global setup.

use anyhow::Result;

use crate::places::{self, Place};
use crate::state::{expand_tilde, sha256_hex, HostKey, HostsFile, Manifest, WorkspaceManifest};

pub async fn run(selector: Option<&str>) -> Result<()> {
    let hosts = HostsFile::load()?;
    // Login state is global; the tools are those of every place that applies
    // here. A place that does not read is this command's error once the other
    // one is shown.
    let mut unread: Option<anyhow::Error> = None;
    let mut read: Vec<(Place, Manifest)> = Vec::new();
    for place in places::here()? {
        match Manifest::load(&place.paths) {
            Ok(manifest) => read.push((place, manifest)),
            Err(e) => {
                unread.get_or_insert(e.context(place.label()));
            }
        }
    }

    // Every gateway known here: the ones logged in AND the ones a manifest
    // provisions — a provisioned gateway you are logged out of still has files
    // on disk to report. A manifest entry whose key spells a logged-in gateway
    // differently is that gateway's, matched as `sync` matches it.
    let mut keys: Vec<&HostKey> = hosts.hosts.keys().collect();
    for (_, manifest) in &read {
        let claimed: Vec<&HostKey> = hosts.hosts.keys().filter_map(|login| places::entry_of(manifest, login)).collect();
        keys.extend(manifest.hosts.keys().filter(|k| !claimed.contains(k)));
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        println!("Not logged in. Run: ssai login <portal-url>");
        return unread.map_or(Ok(()), Err);
    }

    let selected_key = match selector {
        None => None,
        Some(s) => Some(match hosts.select(Some(s)) {
            Ok((k, _)) => k,
            Err(e) => {
                // A gateway provisioned here but not logged in to — only when
                // exactly one matches and no login does (an ambiguous selector
                // keeps its error, never a guess).
                let matches = |k: &&String| k.as_str() == s || k.split('#').next() == Some(s);
                let in_manifest: std::collections::BTreeSet<&HostKey> =
                    read.iter().flat_map(|(_, manifest)| manifest.hosts.keys()).filter(matches).collect();
                let logged_in = hosts.hosts.keys().any(|k| matches(&k));
                match in_manifest.first() {
                    Some(only) if in_manifest.len() == 1 && !logged_in => (*only).clone(),
                    _ => return Err(e),
                }
            }
        }),
    };

    for key in keys {
        if let Some(sel) = &selected_key
            && sel != key
        {
            continue;
        }
        match hosts.hosts.get(key) {
            Some(entry) => {
                let who = entry.user_email.as_deref().unwrap_or("(unknown user)");
                let expiry = entry.access_expires_at - chrono::Utc::now();
                let token_state = if expiry > chrono::Duration::zero() {
                    format!("access token valid {}m", expiry.num_minutes().max(0))
                } else {
                    "access token expired (auto-refreshes on next use)".to_string()
                };
                println!("{} (organization {})", entry.origin, entry.tenant_slug);
                println!("  logged in as {who} — {token_state}");
            }
            None => {
                println!("{key}");
                println!("  not logged in — sync needs: ssai login <portal-url>");
            }
        }

        let logged_in = hosts.hosts.contains_key(key);
        let mut any = false;
        for (place, manifest) in &read {
            let entry = if logged_in { places::entry_of(manifest, key) } else { Some(key) };
            let Some(ws) = entry.and_then(|k| manifest.hosts.get(k)).filter(|ws| !ws.clients.is_empty()) else {
                continue;
            };
            any = true;
            println!("  {}:", place.label());
            print_tools(entry.map_or(key.as_str(), String::as_str), ws, place.paths.project_root())?;
        }
        if !any {
            println!("  nothing provisioned yet — run: ssai provision");
        }
        println!();
    }
    unread.map_or(Ok(()), Err)
}

/// One gateway's keys and tools in one place, each tool's files checked.
/// `project` is the place's root when it is a project's.
fn print_tools(host: &str, ws: &WorkspaceManifest, project: Option<&std::path::Path>) -> Result<()> {
    for k in ws.keys.values() {
        let kind = if k.forward_auth { "BYOK vk-" } else { "gateway sk-" };
        println!("    {kind} key: {} ({})", k.name, k.id);
    }
    for client in &ws.clients {
        let mode = if client.mode == "byok" { "BYOK" } else { "gateway" };
        // By name where the gateway said it, else by id.
        let workspace = client.workspace_id.map(|id| {
            let name = crate::state::recorded_access(host, id).map(|r| r.access.workspace_name).filter(|n| !n.is_empty());
            format!(" in the workspace {}", name.map_or_else(|| id.to_string(), |n| crate::sandbox::trust::plain(&n)))
        });
        println!(
            "    {} [{mode}]{} (provisioned {})",
            client.client_id,
            workspace.unwrap_or_default(),
            client.last_provisioned.format("%Y-%m-%d %H:%M UTC")
        );
        // A config the client's own rules or pins override is not `ok`,
        // however intact the file is. The warnings are about the client's
        // main config (its first file).
        let warnings = crate::opencode_global::for_managed(client, project);
        for (i, file) in client.files.iter().enumerate() {
            let path = expand_tilde(&file.path)?;
            let overridden = i == 0 && warnings.iter().any(|w| w.overrides);
            let marker = match std::fs::read(&path) {
                Err(_) => "MISSING — re-run: ssai provision",
                Ok(bytes) if sha256_hex(&bytes) == file.file_hash => {
                    if overridden { "not in full effect — see below" } else { "ok" }
                }
                Ok(_) if overridden => "edited since provisioning, and not in full effect — see below",
                Ok(_) => "edited since provisioning (your edits are kept on re-runs)",
            };
            println!("      {} — {marker}", file.path);
        }
        for warning in &warnings {
            crate::ui::warn_out("      ", &warning.text);
        }
        if let (Some(root), Some(main)) = (project, client.files.first())
            && let Some(note) =
                crate::sandbox::profiles::config_dir_secrets_note(&client.client_id, &expand_tilde(&main.path)?, root)
        {
            crate::ui::warn_out("      ", &note);
        }
    }
    Ok(())
}
