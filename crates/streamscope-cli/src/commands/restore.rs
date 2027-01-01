//! `ssai restore` — roll provisioned tool configs back to a pre-write
//! backup. Every provision/sync run snapshots each file it is about to
//! overwrite under `~/.config/streamscopeai/backups/<run>/` (a project's under
//! its `.streamscopeai/backups/<run>/`); restore copies a run's snapshots back
//! over the live files, first snapshotting the current state so the restore is
//! itself undoable. A run that wrote both the project and the global configs
//! has one name in both places, and is restored whole.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;

use super::session::confirm;
use crate::places::{self, Place};
use crate::state::{self, BackupRun, ManagedClient, Manifest, ManifestScope};

#[derive(Args)]
pub struct RestoreArgs {
    /// Restore a specific run by its timestamp (see --list). Defaults to the
    /// most recent run.
    #[arg(long)]
    pub run: Option<String>,
    /// List the available backup runs and exit.
    #[arg(long)]
    pub list: bool,
    /// Don't ask for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Inside a provisioned project, restore only what a run changed in your
    /// home folder. Without it, the project's files are restored too.
    #[arg(long)]
    pub global: bool,
}

/// What a run changed in one place, read from its backup.
struct Part {
    place: Place,
    /// The tool configs as they were before the run; `None` for a file it
    /// created.
    snapshot: Vec<(PathBuf, Option<Vec<u8>>)>,
    /// The manifest as the run found it, when the backup holds one.
    before: Option<Manifest>,
    /// The manifest as it is now.
    live: Manifest,
}

pub async fn run(args: RestoreArgs) -> Result<()> {
    let here = places::here()?;
    let mut places: Vec<(Place, Vec<BackupRun>)> = Vec::new();
    for place in here.iter().filter(|p| !args.global || matches!(p.scope, ManifestScope::Global)) {
        places.push((place.clone(), state::list_backup_runs(place.paths.base())?));
    }
    if args.list {
        print_runs(&places);
        return Ok(());
    }
    let Some(latest) = places.iter().flat_map(|(_, runs)| runs.iter().map(|r| r.stamp.clone())).max() else {
        println!("No backups yet — provision and sync each save one before changing a file.");
        return Ok(());
    };
    let stamp = args.run.clone().unwrap_or(latest);

    // Read the snapshot fully into memory before touching anything — taking a
    // pre-restore backup below can evict the oldest run (possibly this one).
    // The manifest is not a file to copy back: the clients whose files this
    // run restores take their record from it, every other client is left as
    // it is now (a later run's clients stay managed).
    let mut parts: Vec<Part> = Vec::new();
    let mut found = false;
    for (place, runs) in places {
        let Some(run) = runs.into_iter().find(|r| r.stamp == stamp) else { continue };
        found = true;
        let manifest_path = place.paths.manifest();
        let contents = state::load_backup_run_contents(&run)?;
        if !state::backup_is_ours(&place.paths, &run.stamp, &contents)? {
            bail!(
                "backup {} is not used: it is not as this ssai made it (an earlier ssai made it, its run was cut short, or \
                 something changed it since) — look at the files in {} and copy back by hand what you want",
                run.stamp,
                run.dir.display()
            );
        }
        let (manifest_snapshot, snapshot): (Vec<_>, Vec<_>) = contents
            .into_iter()
            .partition(|(p, _)| state::same_file(p, &manifest_path));
        let before: Option<Manifest> = manifest_snapshot
            .first()
            .map(|(_, bytes)| bytes.as_deref().map(serde_json::from_slice).transpose())
            .transpose()
            .with_context(|| format!("backup {} holds an unreadable manifest", run.stamp))?
            .map(Option::unwrap_or_default);
        if !snapshot.is_empty() {
            let live = Manifest::load(&place.paths)?;
            parts.push(Part { place, snapshot, before, live });
        }
    }
    if !found {
        bail!("no backup run {stamp:?} — list them with: ssai restore --list");
    }
    if parts.is_empty() {
        bail!("backup {stamp} holds no tool config to restore");
    }
    let snapshot: Vec<(PathBuf, Option<Vec<u8>>)> = parts.iter().flat_map(|p| p.snapshot.iter().cloned()).collect();

    println!("Restoring {} file(s) from backup {stamp}:", snapshot.len());
    for (path, contents) in &snapshot {
        match contents {
            Some(_) => println!("  {}", path.display()),
            None => println!("  {} (created by that run — removed)", path.display()),
        }
    }
    if !args.yes && !confirm("Put these files back as they were before that run?")? {
        bail!("aborted");
    }

    // A file is put back as it was, a gateway key included — and one the
    // repository has started tracking since would carry that key into its next
    // commit. Checked before any file is written or backed up.
    // The keys the CLI recorded: every manifest that applies here, now and
    // then, and the device's key store.
    let mut others: Vec<Manifest> = Vec::new();
    for place in here.iter().filter(|h| !parts.iter().any(|p| p.place.paths.base() == h.paths.base())) {
        match Manifest::load(&place.paths) {
            Ok(manifest) => others.push(manifest),
            Err(e) => crate::ui::warn(
                "  ",
                format_args!("{}: what ssai manages there could not be read ({e:#}) — its keys are not looked for", place.label()),
            ),
        }
    }
    let mut keys: std::collections::BTreeSet<String> = parts
        .iter()
        .flat_map(|p| std::iter::once(&p.live).chain(&p.before))
        .chain(&others)
        .flat_map(|m| m.hosts.values())
        .flat_map(|ws| ws.keys.values().map(|k| k.plaintext.clone()))
        .collect();
    match state::ToolKeys::load() {
        Ok(device) => keys.extend(device.hosts.into_values().flatten().map(|k| k.key.plaintext)),
        Err(e) => crate::ui::warn(
            "  ",
            format_args!("the device's key store could not be read ({e:#}) — only the manifests' keys are looked for"),
        ),
    }
    keep_restored_keys_out_of_git(&snapshot, &keys.into_iter().collect::<Vec<_>>())?;

    // Snapshot the current state first so this restore can itself be undone.
    let undo_stamp = state::new_run_stamp("-pre-restore");
    for part in &parts {
        for (path, _) in &part.snapshot {
            state::backup_file(part.place.paths.base(), &undo_stamp, path)?;
        }
        state::backup_manifest_into_run(&part.place.paths, &undo_stamp, &part.live)?;
    }

    for part in &parts {
        put_back(part)?;
    }
    super::installed_skills::release();
    crate::sandbox::claude_run::forget_files();
    crate::ui::success_out(
        "",
        format_args!(
            "Restored {} file(s). What they held before is saved as backup {undo_stamp}.",
            snapshot.len()
        ),
    );
    Ok(())
}

/// Write `part`'s files as they were before the run, and its place's record of
/// the clients they belong to.
fn put_back(part: &Part) -> Result<()> {
    for (path, contents) in &part.snapshot {
        match contents {
            Some(bytes) => state::restore_file(path, bytes)?,
            None => {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
                }
                // The directory the run made for it, when nothing else is in it.
                if let Some(dir) = path.parent() {
                    let _ = std::fs::remove_dir(dir);
                }
            }
        }
    }
    let restored: Vec<&Path> = part.snapshot.iter().map(|(p, _)| p.as_path()).collect();
    match &part.before {
        Some(before) => {
            let mut manifest = Manifest::load(&part.place.paths)?;
            for line in reconcile_manifest(&mut manifest, before, &restored) {
                println!("  {line}");
            }
            manifest.save(&part.place.paths)?;
        }
        None => println!(
            "  This backup holds no record of what was managed then — run `ssai status` \
             and re-provision a tool whose file no longer matches."
        ),
    }
    Ok(())
}

/// Keep each file of `snapshot` whose restored bytes hold one of `keys` out
/// of every commit: refuse one git tracks or cannot answer for, exclude an
/// exposed one locally. Every file is judged before any is excluded, so such
/// a refusal changes nothing; an exclusion that fails (a `.gitignore` rule
/// re-including the file) refuses after the files before it were excluded.
fn keep_restored_keys_out_of_git(snapshot: &[(PathBuf, Option<Vec<u8>>)], keys: &[String]) -> Result<()> {
    let holds_a_key = |bytes: &[u8]| {
        keys.iter().filter(|k| !k.is_empty()).any(|k| bytes.windows(k.len()).any(|w| w == k.as_bytes()))
    };
    let holding: Vec<&PathBuf> =
        snapshot.iter().filter(|(_, c)| c.as_deref().is_some_and(holds_a_key)).map(|(p, _)| p).collect();
    let check = |path: &PathBuf| {
        state::keep_out_of_git(
            state::GitTarget::File(path),
            "the gateway key it held then",
            "take it out of git first (`git rm --cached`), or restore another run",
            false,
            false,
        )
    };
    let mut exposed = Vec::new();
    for path in holding {
        match state::git_exposure(state::GitTarget::File(path)) {
            state::GitExposure::Outside | state::GitExposure::Ignored => {}
            state::GitExposure::Exposed => exposed.push(path),
            // Refused, naming why.
            _ => check(path)?,
        }
    }
    for path in exposed {
        check(path)?;
    }
    Ok(())
}

/// Bring `live`'s record of every client owning a `restored` file (now, or in
/// `before`) back to its
/// record in `before` (the manifest as that backup run found it): its files'
/// hashes, its template, its key and its group's etag. A client `before` does
/// not know was provisioned by that run, so restoring the run's files stops
/// managing it. Clients owning no restored file are not touched. Returns a
/// line per client changed.
fn reconcile_manifest(live: &mut Manifest, before: &Manifest, restored: &[&Path]) -> Vec<String> {
    let owns = |c: &ManagedClient| {
        c.files
            .iter()
            .any(|f| state::expand_tilde(&f.path).is_ok_and(|p| restored.iter().any(|r| state::same_file(r, &p))))
    };
    let mut lines = Vec::new();
    for (host, ws) in &mut live.hosts {
        let then = before.hosts.get(host);
        // A client is affected by a restored file it owns now OR owned then —
        // a run that moved a client's file (retiring the old one) is undone
        // through the old record.
        let owned_then = |id: &str| {
            then.and_then(|t| t.clients.iter().find(|c| c.client_id == id)).is_some_and(owns)
        };
        let mut affected: Vec<String> = ws
            .clients
            .iter()
            .filter(|c| owns(c) || owned_then(&c.client_id))
            .map(|c| c.client_id.clone())
            .collect();
        // A client the run knew whose file comes back, though this gateway's
        // live entry no longer has it (forgotten since): managed again.
        if let Some(t) = then {
            for c in t.clients.iter().filter(|c| owns(c)) {
                if !affected.contains(&c.client_id) {
                    affected.push(c.client_id.clone());
                }
            }
        }
        let touched = !affected.is_empty();
        for client_id in affected {
            let suffix = format!(":client={client_id}");
            ws.clients.retain(|c| c.client_id != client_id);
            ws.group_etags.retain(|sig, _| !sig.ends_with(&suffix));
            match then.and_then(|t| t.clients.iter().find(|c| c.client_id == client_id)) {
                Some(prev) => {
                    let then = then.expect("found in it");
                    if let Some(id) = prev.key_id
                        && let Some(k) = then.keys.get(&id)
                    {
                        ws.keys.insert(id, k.clone());
                    }
                    for (sig, etag) in then.group_etags.iter().filter(|(s, _)| s.ends_with(&suffix)) {
                        ws.group_etags.insert(sig.clone(), etag.clone());
                    }
                    ws.clients.push(prev.clone());
                    lines.push(format!("{client_id}: managed as it was then"));
                }
                None => lines.push(format!(
                    "{client_id}: no longer managed (that run provisioned it) — provision it again to manage it"
                )),
            }
        }
        // Only a gateway this restore touched: another may hold a key a failed
        // run kept unpruned on purpose.
        if touched {
            super::provision::note_unused_keys(&super::provision::prune_unused_keys(ws));
        }
    }
    // A gateway the run knew but the live manifest has lost: its clients whose
    // files come back are managed again, as they were then.
    for (host, then) in &before.hosts {
        if live.hosts.contains_key(host) {
            continue;
        }
        let mut ws = then.clone();
        ws.clients.retain(|c| owns(c));
        if ws.clients.is_empty() {
            continue;
        }
        let names: Vec<String> = ws.clients.iter().map(|c| c.client_id.clone()).collect();
        let used: Vec<uuid::Uuid> = ws.clients.iter().filter_map(|c| c.key_id).collect();
        ws.keys.retain(|id, _| used.contains(id));
        lines.push(format!("{}: managed again for {host}, as it was then", names.join(", ")));
        live.hosts.insert(host.clone(), ws);
    }
    lines
}

/// Each place's runs and the tool configs each puts back — not the manifest,
/// which a restore reconciles rather than copies.
fn print_runs(places: &[(Place, Vec<BackupRun>)]) {
    if places.iter().all(|(_, runs)| runs.is_empty()) {
        println!("No backups yet — provision and sync each save one before changing a file.");
        return;
    }
    println!("Available backups (newest first):");
    for (place, runs) in places.iter().filter(|(_, runs)| !runs.is_empty()) {
        if places.len() > 1 {
            println!("{}:", place.label());
        }
        let manifest = place.paths.manifest();
        for r in runs {
            let files: Vec<_> =
                r.files.iter().filter(|f| !state::same_file(Path::new(&f.original), &manifest)).collect();
            println!("  {} — {} file(s)", r.stamp, files.len());
            for f in files {
                match f.stored {
                    Some(_) => println!("      {}", f.original),
                    None => println!("      {} (created by that run)", f.original),
                }
            }
        }
    }
    println!();
    println!("Restore the latest with:   ssai restore");
    println!("Or a specific one with:    ssai restore --run <timestamp>");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(id: &str, path: &str, key: Option<&str>, hash: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": id, "template_index": 0, "last_provisioned": "2026-10-09T12:00:00Z",
            "mode": "gateway", "provider_id": null, "key_id": key, "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {},
            "launch_command": null,
            "files": [{ "path": path, "format": "json", "owned": [], "file_hash": hash }]
        })
    }

    fn manifest(clients: Vec<serde_json::Value>, keys: &[&str]) -> Manifest {
        let keys: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|k| {
                (k.to_string(), serde_json::json!({
                    "id": k, "name": format!("key-{}", &k[..4]), "plaintext": "sk-x", "forward_auth": false
                }))
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "hosts": { "https://gw#t": {
                "clients": clients, "keys": keys, "group_etags": {}, "proxy_origins": []
            } }
        }))
        .unwrap()
    }

    const K1: &str = "11111111-1111-1111-1111-111111111111";
    const K2: &str = "22222222-2222-2222-2222-222222222222";

    #[test]
    fn restoring_a_run_that_moved_a_file_brings_back_the_old_record() {
        // That run moved opencode from `opencode.json` to `.opencode/opencode.json`;
        // the restore puts the old file back (and removes the new one), so the
        // record must be the old one even though no live file matches it.
        let before = manifest(vec![client("opencode", "/p/opencode.json", Some(K1), "old")], &[K1]);
        let mut live = manifest(vec![client("opencode", "/p/.opencode/opencode.json", Some(K1), "new")], &[K1]);
        reconcile_manifest(&mut live, &before, &[Path::new("/p/opencode.json")]);
        let ws = &live.hosts["https://gw#t"];
        assert_eq!(ws.clients.len(), 1);
        assert_eq!(ws.clients[0].files[0].path, "/p/opencode.json");
    }

    #[test]
    fn a_client_forgotten_since_is_managed_again_when_its_file_comes_back() {
        let before = manifest(
            vec![
                client("codex", "/h/.codex/config.toml", Some(K1), "old"),
                client("claude-code", "/h/.claude/settings.json", Some(K2), "c"),
            ],
            &[K1, K2],
        );
        let mut live = manifest(vec![client("claude-code", "/h/.claude/settings.json", Some(K2), "c")], &[K2]);
        reconcile_manifest(&mut live, &before, &[Path::new("/h/.codex/config.toml")]);
        let ws = &live.hosts["https://gw#t"];
        assert!(ws.clients.iter().any(|c| c.client_id == "codex"), "codex is managed again");
        assert!(ws.keys.contains_key(&K1.parse().unwrap()));
    }

    #[test]
    fn a_gateway_the_live_manifest_lost_is_put_back_for_its_restored_files() {
        let before = manifest(vec![client("codex", "/h/.codex/config.toml", Some(K1), "old")], &[K1]);
        let mut live = Manifest::default();
        reconcile_manifest(&mut live, &before, &[Path::new("/h/.codex/config.toml")]);
        let ws = &live.hosts["https://gw#t"];
        assert_eq!(ws.clients.len(), 1);
        assert!(ws.keys.contains_key(&K1.parse().unwrap()));
    }

    #[test]
    fn restoring_the_first_provisioning_stops_managing_its_client() {
        let mut live = manifest(vec![client("gemini-cli", "/h/.gemini/settings.json", Some(K1), "new")], &[K1]);
        let before = Manifest::default();
        let lines = reconcile_manifest(&mut live, &before, &[Path::new("/h/.gemini/settings.json")]);
        let ws = &live.hosts["https://gw#t"];
        assert!(ws.clients.is_empty(), "{lines:?}");
        assert!(ws.keys.is_empty(), "its key is no longer recorded");
    }

    #[test]
    fn restoring_an_older_run_keeps_a_later_runs_client() {
        // R1 provisioned claude (key K1); R2 later provisioned codex (key K2).
        // Restoring R1's backup of an earlier claude file brings claude's record
        // back to R1's and leaves codex alone.
        let before = manifest(vec![client("claude-code", "/h/.claude/settings.json", Some(K1), "old")], &[K1]);
        let mut live = manifest(
            vec![
                client("claude-code", "/h/.claude/settings.json", Some(K1), "new"),
                client("codex", "/h/.codex/config.toml", Some(K2), "c"),
            ],
            &[K1, K2],
        );
        reconcile_manifest(&mut live, &before, &[Path::new("/h/.claude/settings.json")]);
        let ws = &live.hosts["https://gw#t"];
        let claude = ws.clients.iter().find(|c| c.client_id == "claude-code").expect("still managed");
        assert_eq!(claude.files[0].file_hash, "old");
        assert!(ws.clients.iter().any(|c| c.client_id == "codex"), "a later run's client survives");
        assert!(ws.keys.contains_key(&K2.parse().unwrap()), "and so does its key");
    }

    /// A restored file that holds a key is kept out of git like a provisioned
    /// one: refused while tracked, excluded while exposed; a file without a
    /// key, or one being removed, is never asked about.
    #[test]
    fn a_restored_file_holding_a_key_is_kept_out_of_git() {
        let dir = std::env::temp_dir().join(format!("ss-restore-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dunce::canonicalize(&dir).unwrap();
        let git = |args: &[&str]| {
            let mut cmd = std::process::Command::new("git");
            for var in crate::state::GIT_REPOSITORY_VARS {
                cmd.env_remove(var);
            }
            assert!(cmd.args(args).current_dir(&dir).status().unwrap().success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("tracked.json"), "{}").unwrap();
        git(&["add", "tracked.json"]);
        let keys = vec![String::new(), "sk-then".to_string()];
        let with_key = Some(b"{\"key\": \"sk-then\"}".to_vec());
        let tracked = (dir.join("tracked.json"), with_key.clone());
        let e = keep_restored_keys_out_of_git(std::slice::from_ref(&tracked), &keys).unwrap_err();
        assert!(format!("{e:#}").contains("tracked by git"), "{e:#}");
        // The positive controls: the same tracked file restored without a key,
        // or removed, and an untracked one holding it (excluded locally).
        keep_restored_keys_out_of_git(&[(dir.join("tracked.json"), Some(b"{}".to_vec()))], &keys).unwrap();
        keep_restored_keys_out_of_git(&[(dir.join("tracked.json"), None)], &keys).unwrap();
        // A run whose tracked file is refused excludes none of its other files.
        let both = [(dir.join("new.json"), with_key.clone()), tracked.clone()];
        assert!(keep_restored_keys_out_of_git(&both, &keys).is_err());
        let exclude = std::fs::read_to_string(dir.join(".git/info/exclude")).unwrap_or_default();
        assert!(!exclude.contains("/new.json"), "{exclude}");
        keep_restored_keys_out_of_git(&[(dir.join("new.json"), with_key)], &keys).unwrap();
        let exclude = std::fs::read_to_string(dir.join(".git/info/exclude")).unwrap();
        assert!(exclude.lines().any(|l| l == "/new.json"), "{exclude}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
