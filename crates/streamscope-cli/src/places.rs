//! Where this command's tools are set up: the provisioned project the current
//! folder is in, and the whole account (global). A tool with no project
//! configuration is only ever set up globally, so a command about "your tools"
//! reads both places, always the project first — through [`here`], never one
//! scope alone. Also the one rule on what may be a project: never the home
//! folder or the CLI's own, nor a folder above either ([`check`]).

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::state::{HostKey, Manifest, ManifestScope, Paths};

/// One place tools are set up in.
#[derive(Debug, Clone)]
pub struct Place {
    pub scope: ManifestScope,
    pub paths: Paths,
}

impl Place {
    pub fn of(scope: ManifestScope) -> Result<Self> {
        Ok(Self { paths: Paths::for_scope(&scope)?, scope })
    }

    /// How a line names the place.
    pub fn label(&self) -> String {
        match &self.scope {
            ManifestScope::Project(root) => format!("this project ({})", root.display()),
            ManifestScope::Global => "global".to_string(),
        }
    }
}

/// `scope`, then the global one when it is a project's.
fn with_global(scope: ManifestScope) -> Vec<ManifestScope> {
    match scope {
        ManifestScope::Global => vec![ManifestScope::Global],
        project @ ManifestScope::Project(_) => vec![project, ManifestScope::Global],
    }
}

/// The places that apply in the current folder: its project, then the global
/// one; the global one alone outside a project. In a project, an account with
/// no home (a CI runner) has no global place.
pub fn here() -> Result<Vec<Place>> {
    warn_of_tools_left_in_home();
    let mut places = Vec::new();
    for scope in with_global(crate::state::resolve_scope(None, false, false)?) {
        match Place::of(scope) {
            Ok(place) => places.push(place),
            Err(_) if !places.is_empty() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(places)
}

/// The gateway of `manifest` that `login` (`origin#slug`, or a bare origin)
/// is signed in to: the exact key, else the one entry of the same origin —
/// only where one side names no organization. Two different slugs are two
/// tenants, never one another's entry.
pub fn entry_of<'a>(manifest: &'a Manifest, login: &str) -> Option<&'a HostKey> {
    if let Some((key, _)) = manifest.hosts.get_key_value(login) {
        return Some(key);
    }
    let origin = login.split('#').next().unwrap_or(login);
    let bare = !login.contains('#');
    let mut same = manifest
        .hosts
        .keys()
        .filter(|k| k.split('#').next() == Some(origin) && (bare || !k.contains('#')));
    match (same.next(), same.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// Whether `manifest` records a tool for the gateway `key`.
pub fn has_tools(manifest: &Manifest, key: &str) -> bool {
    manifest.hosts.get(key).is_some_and(|ws| !ws.clients.is_empty())
}

/// Which of `logins` a place's tools belong to, when the command names no
/// gateway: that login, and its gateway as `manifest` spells it. An error when
/// none does, or when several do.
pub fn login_of(manifest: &Manifest, logins: &[HostKey]) -> Result<(HostKey, HostKey)> {
    let ours: Vec<(&HostKey, &HostKey)> =
        logins.iter().filter_map(|l| Some((l, entry_of(manifest, l).filter(|k| has_tools(manifest, k))?))).collect();
    match ours.as_slice() {
        [(login, entry)] => Ok(((*login).clone(), (*entry).clone())),
        [] => {
            let gateways: Vec<&str> =
                manifest.hosts.keys().filter(|k| has_tools(manifest, k)).map(String::as_str).collect();
            let login = match gateways.first().and_then(|k| k.split_once('#')) {
                Some((origin, slug)) if gateways.len() == 1 => format!("{origin}/portal/t/{slug}"),
                _ => "<portal-url>".to_string(),
            };
            bail!(crate::AuthRequired(format!(
                "not logged in to {} — run: ssai login {login} (or `ssai forget` the tools set up for it)",
                gateways.join(", ")
            )))
        }
        several => bail!(
            "tools are set up here for several gateways you are logged in to — pick one with --host: {}",
            several.iter().map(|(login, _)| login.as_str()).collect::<Vec<_>>().join(", ")
        ),
    }
}

/// The error of a command that worked on `total` places, from the ones that
/// failed; every failure is said. One place's own error is returned as it is,
/// so its exit code stands. Where another place was done, or this one in part,
/// it is a partial write.
pub fn conclude(total: usize, mut failed: Vec<(String, anyhow::Error)>) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    if total == 1 {
        return Err(failed.remove(0).1);
    }
    let some_written = failed.len() < total || failed.iter().any(|(_, e)| e.is::<crate::PartialWrite>());
    if some_written {
        say(&failed);
        let labels: Vec<&str> = failed.iter().map(|(label, _)| label.as_str()).collect();
        bail!(crate::PartialWrite(format!("not everything was synced: {}", labels.join(", "))));
    }
    // A sign-in to renew is the first thing to do, and has an exit code of its own.
    let first = failed.iter().position(|(_, e)| e.is::<crate::AuthRequired>()).unwrap_or(0);
    let (label, e) = failed.remove(first);
    say(&failed);
    Err(e.context(label))
}

/// The failures of one pass of a watch as it goes on: a sign-in to renew, or a
/// gateway that refuses this CLI, ends it only for `lead`, its first place.
/// Another place's is an error like any other, said at each pass; only that it
/// was done in part is kept.
pub fn of_a_watch(lead: Option<&str>, failed: Vec<(String, anyhow::Error)>) -> Vec<(String, anyhow::Error)> {
    failed
        .into_iter()
        .map(|(label, e)| match Some(label.as_str()) != lead && !e.is::<crate::PartialWrite>() {
            true => (label, anyhow::anyhow!("{e:#}")),
            false => (label, e),
        })
        .collect()
}

/// Say each place's failure.
pub fn say(failed: &[(String, anyhow::Error)]) {
    for (label, e) in failed {
        crate::ui::error("", format_args!("{label}: {e:#}"));
    }
}

/// The record of tools set up with the home folder, or one above it, as their
/// project, where the current folder is under it. No command manages them:
/// that folder is no project.
fn left_in_home(from: &Path, home: Option<&Path>) -> Option<PathBuf> {
    from.ancestors()
        .filter(|dir| dir.join(".streamscopeai").is_dir() && holds(dir, home))
        .find(|dir| {
            Place::of(ManifestScope::Project(dir.to_path_buf()))
                .and_then(|place| Manifest::load_whoever_wrote(&place.paths))
                .map_or(true, |m| m.hosts.values().any(|ws| !ws.clients.is_empty()))
        })
        .map(|dir| dir.join(".streamscopeai"))
}

/// The home folder's own place, where tools were set up with it as their
/// project ([`left_in_home`]). Only for the key their configuration still asks
/// for: they work until they are set up again.
pub fn still_keyed_in_home() -> Option<Place> {
    let record = left_in_home(&std::env::current_dir().ok()?, home().as_deref())?;
    Place::of(ManifestScope::Project(record.parent()?.to_path_buf())).ok()
}

/// Say once that such tools are left alone, and the way out.
fn warn_of_tools_left_in_home() {
    static SAID: std::sync::Once = std::sync::Once::new();
    let Ok(from) = std::env::current_dir() else { return };
    SAID.call_once(|| {
        if let Some(record) = left_in_home(&from, home().as_deref()) {
            crate::ui::warn(
                "",
                format_args!(
                    "tools were set up with your home folder as their project, and ssai no longer updates them. Set them \
                     up again with `ssai provision --global`, then remove the folder {} — keep the tools' own files, \
                     which may be the global ones",
                    record.display()
                ),
            );
        }
    });
}

/// The provisioned project `from` is in: the nearest folder at or above it
/// with a `.streamscopeai/`. One in the home folder, or above it, is no
/// project: every folder of the account would be in it.
pub fn project_at_or_above(from: &Path) -> Option<PathBuf> {
    project_in(from, home().as_deref())
}

fn project_in(from: &Path, home: Option<&Path>) -> Option<PathBuf> {
    from.ancestors()
        .find(|dir| dir.join(".streamscopeai").is_dir() && !holds(dir, home))
        .map(Path::to_path_buf)
}

/// Refuse `folder` as a tool's project when it is the home folder or the CLI's
/// own, or a folder above either. The project is what a tool may read and
/// change: every file of the account would be in it, or the sign-in, the keys
/// and the record of what the workspace and the developer trust. The rule holds
/// for every sandbox, and without one; nothing turns it off.
pub fn check(folder: &Path) -> Result<()> {
    let own = crate::state::config_dir().ok();
    match refusal_in(folder, home().as_deref()).or_else(|| refusal_of_own(folder, own.as_deref())) {
        Some(why) => bail!("{why}. Use a folder of its own for the project: `cd` into it, then run the command again"),
        None => Ok(()),
    }
}

/// Why `folder` cannot be a project of the account whose home is `home`.
fn refusal_in(folder: &Path, home: Option<&Path>) -> Option<String> {
    if !holds(folder, home) {
        return None;
    }
    let what = match home {
        Some(home) if same_folder(folder, home) => "is your home folder",
        _ => "holds your home folder",
    };
    Some(format!(
        "{} {what}, so it cannot be a project: a tool started here could read and change every file in it",
        folder.display()
    ))
}

/// Why `folder` cannot be a project where the CLI keeps its own files in `own`.
fn refusal_of_own(folder: &Path, own: Option<&Path>) -> Option<String> {
    let own = own?;
    holds(folder, Some(own)).then(|| {
        format!(
            "{} holds the folder where ssai keeps your sign-in and what you trust ({}), so it cannot be a project: a \
             tool started here could read and change them",
            folder.display(),
            own.display()
        )
    })
}

/// The user's home: the variable the CLI reads, else the account's own.
fn home() -> Option<PathBuf> {
    crate::state::home_dir().ok().or_else(std::env::home_dir).filter(|h| !h.as_os_str().is_empty())
}

/// Whether `folder` is `home` or above it — above it as spelled, or as it
/// really is (`/home` a link to `/usr/home`). The root of the file system is
/// above every home, known or not.
fn holds(folder: &Path, home: Option<&Path>) -> bool {
    if folder == Path::new("/") {
        return true;
    }
    let Some(home) = home else { return false };
    let real = dunce::canonicalize(home).ok();
    std::iter::once(home)
        .chain(real.as_deref())
        .flat_map(Path::ancestors)
        .filter(|above| !above.as_os_str().is_empty())
        .any(|above| same_folder(above, folder))
}

/// Whether `a` and `b` are one folder, however each is spelled: a link, a bind
/// mount or another case of the name is the same folder.
#[cfg(unix)]
fn same_folder(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => a == b,
    }
}

/// Whether `a` and `b` are one folder: by real path, compared without case, as
/// Windows compares paths.
#[cfg(not(unix))]
fn same_folder(a: &Path, b: &Path) -> bool {
    let real = |p: &Path| dunce::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().to_lowercase();
    real(a) == real(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of the test's own, real, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ssai-places-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dunce::canonicalize(&dir).unwrap())
        }

        fn make(&self, rel: &str) -> PathBuf {
            let dir = self.0.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A manifest with a tool on each of `gateways`, and none on each of `empty`.
    fn manifest(gateways: &[&str], empty: &[&str]) -> Manifest {
        let entry = |clients: serde_json::Value| {
            serde_json::json!({ "clients": clients, "keys": {}, "group_etags": {}, "proxy_origins": [] })
        };
        let tool = serde_json::json!([{
            "client_id": "opencode", "template_index": 0, "last_provisioned": "2026-10-09T12:00:00Z",
            "mode": "gateway", "provider_id": null, "key_id": null, "mcp_server_ids": [], "mcp_local_servers": [],
            "mcp_local_commands": {}, "files": [], "launch_command": null
        }]);
        let hosts: serde_json::Map<String, serde_json::Value> = gateways
            .iter()
            .map(|g| (g.to_string(), entry(tool.clone())))
            .chain(empty.iter().map(|g| (g.to_string(), entry(serde_json::json!([])))))
            .collect();
        serde_json::from_value(serde_json::json!({ "hosts": hosts })).unwrap()
    }

    fn logins(keys: &[&str]) -> Vec<HostKey> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn a_project_comes_first_and_the_global_place_always_applies() {
        let kinds = |scope| {
            with_global(scope).iter().map(|s| matches!(s, ManifestScope::Project(_))).collect::<Vec<_>>()
        };
        assert_eq!(kinds(ManifestScope::Project("/p".into())), [true, false]);
        assert_eq!(kinds(ManifestScope::Global), [false]);
    }

    #[test]
    fn the_home_folder_and_every_folder_above_it_are_refused_and_a_project_below_is_not() {
        let dir = Dir::new("home");
        let home = dir.make("users/dana");
        let project = dir.make("users/dana/work/app");
        let beside = dir.make("srv/app");
        let refused = |folder: &Path| refusal_in(folder, Some(&home));
        assert!(refused(&home).unwrap().contains("is your home folder"));
        for above in [dir.0.join("users"), dir.0.clone(), dir.0.join("users/dana/work/..")] {
            assert!(refused(&above).unwrap().contains("home folder"), "{}", above.display());
        }
        for allowed in [&project, &home.join("work"), &beside, &dir.make("users/dana2")] {
            assert_eq!(refused(allowed), None, "{}", allowed.display());
        }
        // A folder gone from disk is judged by its name.
        assert_eq!(refused(&home.join("gone")), None);
        #[cfg(unix)]
        {
            assert!(refused(Path::new("/")).is_some());
            assert!(refusal_in(Path::new("/"), None).is_some(), "with no home known");
        }
        assert_eq!(refusal_in(&project, None), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_home_folder_is_the_home_folder() {
        let dir = Dir::new("link");
        let real = dir.make("data/dana");
        let project = dir.make("data/dana/app");
        dir.make("homes");
        let named = dir.0.join("homes/dana");
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let elsewhere = dir.0.join("shortcut");
        std::os::unix::fs::symlink(&real, &elsewhere).unwrap();
        // The home is named by its link: the real folder, the folder that
        // holds each spelling, and any other link to it are refused.
        for folder in [&named, &real, &elsewhere, &dir.0.join("homes"), &dir.0.join("data")] {
            assert!(refusal_in(folder, Some(&named)).is_some(), "{}", folder.display());
        }
        assert_eq!(refusal_in(&project, Some(&named)), None);
        assert_eq!(refusal_in(&named.join("app"), Some(&named)), None);
    }

    #[test]
    fn a_folder_that_holds_the_clis_own_is_refused_and_one_beside_it_is_not() {
        let dir = Dir::new("own");
        let own = dir.make("dana/.config/streamscopeai");
        let refused = |folder: &Path| refusal_of_own(folder, Some(&own));
        for folder in [&own, &dir.0.join("dana/.config")] {
            assert!(refused(folder).unwrap().contains("where ssai keeps your sign-in"), "{}", folder.display());
        }
        for allowed in [&dir.make("dana/.config/nvim"), &dir.make("dana/work/app"), &dir.make("dana/.config/streamscopeai-notes")] {
            assert_eq!(refused(allowed), None, "{}", allowed.display());
        }
        assert_eq!(refusal_of_own(&dir.make("dana/work"), None), None);
        // Kept in a repository of settings, and reached by a link.
        #[cfg(unix)]
        {
            let real = dir.make("dana/dotfiles/ssai");
            let named = dir.make("other").join("streamscopeai");
            std::os::unix::fs::symlink(&real, &named).unwrap();
            assert!(refusal_of_own(&dir.0.join("dana/dotfiles"), Some(&named)).is_some());
        }
    }

    #[test]
    fn a_record_in_the_home_folder_makes_no_project_of_the_folders_below() {
        let dir = Dir::new("walk");
        let home = dir.make("dana");
        dir.make("dana/.streamscopeai");
        let plain = dir.make("dana/notes/today");
        let inside = dir.make("dana/work/app/src");
        dir.make("dana/work/app/.streamscopeai");
        assert_eq!(project_in(&plain, Some(&home)), None);
        assert_eq!(project_in(&home, Some(&home)), None);
        assert_eq!(project_in(&inside, Some(&home)), Some(home.join("work/app")));
        // The positive control: the same record under another account's home.
        assert_eq!(project_in(&plain, Some(&dir.make("other"))), Some(home));
    }

    #[test]
    fn tools_left_in_the_home_folder_are_told_of() {
        let dir = Dir::new("left");
        let home = dir.make("dana");
        let below = dir.make("dana/work/app");
        let record = dir.make("dana/.streamscopeai");
        let write = |m: &Manifest| std::fs::write(record.join("manifest.json"), serde_json::to_vec(m).unwrap()).unwrap();
        write(&manifest(&[], &["https://gw#acme"]));
        assert_eq!(left_in_home(&below, Some(&home)), None, "a record with no tool");
        write(&manifest(&["https://gw#acme"], &[]));
        assert_eq!(left_in_home(&below, Some(&home)), Some(record.clone()));
        assert_eq!(left_in_home(&dir.make("srv/app"), Some(&home)), None, "not under it");
        assert_eq!(left_in_home(&below, Some(&dir.make("other"))), None, "a project like any other");
    }

    /// A watch in a project goes on while only the global tools' sign-in has
    /// expired, or only their gateway refuses this CLI, whatever else fails in
    /// the same pass.
    #[test]
    fn a_watch_ends_only_for_its_first_place() {
        let auth = |label: &str| (label.to_string(), anyhow::Error::new(crate::AuthRequired("log in".into())));
        let down = || ("this project".to_string(), anyhow::anyhow!("503"));
        let e = conclude(2, of_a_watch(Some("this project"), vec![down(), auth("global")])).unwrap_err();
        assert!(!e.is::<crate::AuthRequired>());
        assert_eq!(format!("{e:#}"), "this project: 503");
        let refusal = |label: &str| {
            let e = crate::UpgradeRequired { origin: "https://gw".into(), portal: "https://gw".into(), message: "too old".into() };
            (label.to_string(), anyhow::Error::new(e).context("bundle"))
        };
        let refused = |e: &anyhow::Error| e.chain().any(|c| c.is::<crate::UpgradeRequired>());
        let e = conclude(2, of_a_watch(Some("this project"), vec![refusal("global"), down()])).unwrap_err();
        assert!(!refused(&e), "{e:#}");
        assert!(refused(&conclude(1, of_a_watch(Some("global"), vec![refusal("global")])).unwrap_err()));
        // One done in part is still that.
        let part = ("global".to_string(), anyhow::Error::new(crate::PartialWrite("1 of 2".into())));
        assert!(conclude(2, of_a_watch(Some("this project"), vec![down(), part])).unwrap_err().is::<crate::PartialWrite>());
        assert!(conclude(1, of_a_watch(Some("global"), vec![auth("global")])).unwrap_err().is::<crate::AuthRequired>());
    }

    #[test]
    fn a_login_matches_its_own_organization_only() {
        let m = manifest(&["https://gw#acme"], &[]);
        assert_eq!(entry_of(&m, "https://gw#acme").map(String::as_str), Some("https://gw#acme"));
        assert_eq!(entry_of(&m, "https://gw").map(String::as_str), Some("https://gw#acme"));
        assert_eq!(entry_of(&m, "https://gw#other"), None, "two slugs are two tenants");
        assert_eq!(entry_of(&m, "https://else#acme"), None);
        assert_eq!(entry_of(&manifest(&["https://gw#a", "https://gw#b"], &[]), "https://gw"), None, "never a guess");
        assert_eq!(entry_of(&manifest(&["https://gw"], &[]), "https://gw#acme").map(String::as_str), Some("https://gw"));
    }

    /// Each place is synced with its own gateway's sign-in, whatever others
    /// this computer is logged in to.
    #[test]
    fn a_place_uses_the_login_of_its_own_gateway() {
        let both = logins(&["https://a#t", "https://b#t"]);
        assert_eq!(login_of(&manifest(&["https://a#t"], &[]), &both).unwrap().0, "https://a#t");
        assert_eq!(login_of(&manifest(&["https://b#t"], &["https://a#t"]), &both).unwrap().0, "https://b#t");
        let several = login_of(&manifest(&["https://a#t", "https://b#t"], &[]), &both).unwrap_err();
        assert!(several.to_string().contains("--host") && !several.is::<crate::AuthRequired>(), "{several}");
        // One of the two is not logged in to: the other is the answer.
        assert_eq!(login_of(&manifest(&["https://a#t", "https://b#t"], &[]), &both[..1]).unwrap().0, "https://a#t");
        // The gateway as the place's own record spells it.
        let bare = login_of(&manifest(&["https://a"], &[]), &both).unwrap();
        assert_eq!(bare, ("https://a#t".to_string(), "https://a".to_string()));
        let none = login_of(&manifest(&["https://c#acme"], &[]), &both).unwrap_err();
        assert!(none.is::<crate::AuthRequired>(), "{none}");
        assert!(none.to_string().contains("ssai login https://c/portal/t/acme"), "{none}");
    }

    #[test]
    fn a_failed_place_keeps_its_own_error_alone_and_is_a_partial_write_beside_one_that_was_done() {
        let fail = |label: &str, e: anyhow::Error| (label.to_string(), e);
        let auth = || anyhow::Error::new(crate::AuthRequired("log in".into()));
        assert!(conclude(2, Vec::new()).is_ok());
        assert!(conclude(1, vec![fail("global", auth())]).unwrap_err().is::<crate::AuthRequired>());
        assert!(conclude(2, vec![fail("global", auth())]).unwrap_err().is::<crate::PartialWrite>());
        // Nothing done anywhere: the sign-in to renew decides, named by its place.
        let e = conclude(2, vec![fail("this project", anyhow::anyhow!("x")), fail("global", auth())]).unwrap_err();
        assert!(e.downcast_ref::<crate::AuthRequired>().is_some());
        assert_eq!(format!("{e:#}"), "global: log in");
        // One done in part is not nothing.
        let part = anyhow::Error::new(crate::PartialWrite("1 of 2".into()));
        let e = conclude(2, vec![fail("this project", anyhow::anyhow!("x")), fail("global", part)]).unwrap_err();
        assert!(e.is::<crate::PartialWrite>());
    }
}
