//! `ssai forget <client>...` — stop managing one or more clients for a
//! gateway: drop them from the local manifest so `sync` no longer rewrites
//! their config. The config files are left exactly as they are — you take them
//! over by hand. A client is found in the project of the current folder first,
//! then in the global setup. Pure-local: no network, no server-side change.

use std::collections::BTreeSet;

use anyhow::{bail, Result};

use crate::commands::provision::prune_unused_keys;
use crate::places::{self, Place};
use crate::state::{HostKey, Manifest};

/// A place's manifest, and its gateway to forget tools for: `None` when the
/// place has none the command asks for.
type Readable = Result<Option<(Manifest, HostKey)>>;

pub async fn run(clients: &[String], selector: Option<&str>) -> Result<()> {
    if clients.is_empty() {
        bail!("name at least one client to forget, e.g.: ssai forget claude-code");
    }
    let places: Vec<(Place, Readable)> = places::here()?
        .into_iter()
        .map(|place| {
            let read = Manifest::load(&place.paths)
                .and_then(|m| Ok(select_manifest_key(&m, selector)?.map(|key| (m, key))));
            (place, read)
        })
        .collect();
    let in_project = places.len() > 1;

    // Every tool is found before any is forgotten. A tool set up in both
    // places is forgotten in the project, the nearer one, alone.
    let mut chosen: Vec<Vec<String>> = vec![Vec::new(); places.len()];
    let mut elsewhere: Vec<&String> = Vec::new();
    for client in clients {
        let mut at: Option<usize> = None;
        for (i, (_, read)) in places.iter().enumerate() {
            let managed = match read {
                Ok(Some((manifest, key))) => provisioned(manifest, key).any(|id| id == client),
                Ok(None) => false,
                // It may be the tool's place: never pass over it to another's.
                Err(e) if at.is_none() => bail!("{e:#}"),
                Err(_) => false,
            };
            match at {
                None if managed => at = Some(i),
                Some(_) if managed => elsewhere.push(client),
                _ => {}
            }
        }
        match at {
            Some(i) if !chosen[i].contains(client) => chosen[i].push(client.clone()),
            Some(_) => {}
            None => bail!("{}", not_provisioned(client, &places, selector)),
        }
    }
    for ((place, read), clients) in places.into_iter().zip(&chosen) {
        if !clients.is_empty()
            && let Ok(Some((manifest, key))) = read
        {
            forget(&place, in_project, manifest, &key, clients)?;
        }
    }
    super::installed_skills::release();
    crate::sandbox::claude_run::forget_files();
    elsewhere.sort();
    elsewhere.dedup();
    for client in elsewhere {
        crate::ui::note("", format_args!(
            "{client} is also set up globally, and `ssai sync` still updates it there — to forget that one too, run \
             the command again"
        ));
    }
    Ok(())
}

/// The tools `manifest` records for the gateway `key`.
fn provisioned<'a>(manifest: &'a Manifest, key: &str) -> impl Iterator<Item = &'a String> + use<'a> {
    manifest.hosts.get(key).into_iter().flat_map(|ws| ws.clients.iter().map(|c| &c.client_id))
}

/// Why `client` cannot be forgotten: no place records it.
fn not_provisioned(client: &str, places: &[(Place, Readable)], selector: Option<&str>) -> String {
    let read: Vec<&(Manifest, HostKey)> = places.iter().filter_map(|(_, read)| read.as_ref().ok()?.as_ref()).collect();
    if read.is_empty() {
        return match selector {
            Some(sel) => format!("no provisioned gateway matches {sel:?} — `ssai status` lists them"),
            None => "nothing provisioned yet — run: ssai provision".to_string(),
        };
    }
    let tools: BTreeSet<&str> = read.iter().flat_map(|(m, key)| provisioned(m, key)).map(String::as_str).collect();
    let at = match read.as_slice() {
        [(_, key)] => format!("for {key}"),
        _ => "here".to_string(),
    };
    format!(
        "{client:?} isn't provisioned {at} — provisioned: {}",
        if tools.is_empty() { "(none)".to_string() } else { tools.into_iter().collect::<Vec<_>>().join(", ") }
    )
}

/// Forget `clients`, each recorded in `manifest` for the gateway `key`, in
/// `place`; `named` says the place.
fn forget(place: &Place, named: bool, mut manifest: Manifest, key: &str, clients: &[String]) -> Result<()> {
    let Some(ws) = manifest.hosts.get_mut(key) else {
        return Ok(());
    };
    // The keys the forgotten clients embed, named before their records go:
    // `forget` revokes nothing (a tool's key may serve it in other projects,
    // and the files kept here still hold it), so the user is told which keys
    // stay live and where to revoke them.
    let mut kept_keys: Vec<String> = ws
        .clients
        .iter()
        .filter(|c| clients.contains(&c.client_id))
        .filter_map(|c| c.key_id)
        .filter_map(|id| ws.keys.get(&id).map(|k| format!("\"{}\"", k.name)))
        .collect();
    kept_keys.sort();
    kept_keys.dedup();
    let asking: Vec<String> = ws
        .clients
        .iter()
        .filter(|c| clients.contains(&c.client_id))
        .filter(|c| {
            c.files.iter().filter_map(|f| crate::state::expand_tilde(&f.path).ok()).any(|p| {
                std::fs::read_to_string(p).is_ok_and(|text| text.contains("run-key"))
            })
        })
        .map(|c| c.client_id.clone())
        .collect();
    ws.clients.retain(|c| !clients.contains(&c.client_id));
    // The stored group etags no longer describe the managed set; clear them so
    // the next sync re-evaluates from scratch rather than short-circuiting, and
    // drop keys no remaining client references.
    ws.group_etags.clear();
    prune_unused_keys(ws);
    manifest.save(&place.paths)?;

    let its = if clients.len() == 1 { "its" } else { "their" };
    crate::ui::success_out(
        "",
        format_args!(
            "Forgot {} ({key}{}): {its} config files are left as they are, and `ssai sync` no longer changes them.",
            clients.join(", "),
            if named { format!(", {}", place.label()) } else { String::new() }
        ),
    );
    // Such a file holds no key: it asks ssai for one, by a record now gone.
    for client in clients.iter().filter(|c| asking.contains(c)) {
        crate::ui::warn("", format_args!(
            "{client} asks `ssai run-key` for its key, and ssai no longer has it: the tool stops working until you \
             put a key in its config yourself (`ssai provision --print --client {client}` prints one) or provision it again"
        ));
    }
    if !kept_keys.is_empty() {
        println!(
            "  The gateway key {} still works (those files hold it, and other projects may use it) — \
             revoke it on the portal's API keys page once nothing uses it.",
            kept_keys.join(", ")
        );
    }
    Ok(())
}

/// Resolve which provisioned gateway to act on, by the same grammar as the
/// other commands but reading the local manifest only (no login required).
/// `None` when the manifest has no such gateway; an error when several match.
fn select_manifest_key(manifest: &Manifest, selector: Option<&str>) -> Result<Option<HostKey>> {
    let selector = match selector {
        Some(s) => Some(s.to_string()),
        None => std::env::var("STREAMSCOPE_URL").ok().filter(|s| !s.is_empty()),
    };
    let all = || manifest.hosts.keys().cloned().collect::<Vec<_>>().join(", ");
    match selector {
        None => match manifest.hosts.len() {
            0 | 1 => Ok(manifest.hosts.keys().next().cloned()),
            _ => bail!("several gateways provisioned — pick one with --host: {}", all()),
        },
        Some(sel) => {
            if manifest.hosts.contains_key(&sel) {
                return Ok(Some(sel));
            }
            if let Ok((origin, Some(slug))) = crate::oauth::parse_portal_url(&sel) {
                let k = crate::state::host_key(&origin, &slug);
                if manifest.hosts.contains_key(&k) {
                    return Ok(Some(k));
                }
            }
            let origin = crate::oauth::parse_portal_url(&sel)
                .map(|(o, _)| o)
                .unwrap_or_else(|_| sel.clone());
            let matches: Vec<HostKey> = manifest
                .hosts
                .keys()
                .filter(|k| k.split('#').next() == Some(origin.as_str()))
                .cloned()
                .collect();
            match matches.len() {
                0 | 1 => Ok(matches.into_iter().next()),
                _ => bail!("selector {sel:?} matches several gateways — use origin#slug"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(gateways: &[&str]) -> Manifest {
        let hosts: serde_json::Map<String, serde_json::Value> = gateways
            .iter()
            .map(|g| (g.to_string(), serde_json::json!({ "clients": [], "keys": {}, "group_etags": {}, "proxy_origins": [] })))
            .collect();
        serde_json::from_value(serde_json::json!({ "hosts": hosts })).unwrap()
    }

    /// A gateway one place lacks is no error there — the other place may have
    /// it; one that several entries match is never guessed.
    #[test]
    fn a_gateway_the_place_lacks_is_none_and_an_ambiguous_one_an_error() {
        let two = manifest(&["https://gw#acme", "https://gw#other"]);
        assert_eq!(select_manifest_key(&two, Some("https://gw#acme")).unwrap().as_deref(), Some("https://gw#acme"));
        assert_eq!(select_manifest_key(&two, Some("https://else")).unwrap(), None);
        assert!(select_manifest_key(&two, Some("https://gw")).is_err());
        assert_eq!(select_manifest_key(&manifest(&["https://gw#acme"]), Some("https://gw")).unwrap().as_deref(), Some("https://gw#acme"));
        assert_eq!(select_manifest_key(&manifest(&[]), Some("https://gw")).unwrap(), None);
    }
}
