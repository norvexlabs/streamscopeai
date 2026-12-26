//! The client's own state directories, shared by both native backends: which
//! profile entries are a client's to create before it is confined, and the
//! `SECRET_DENY` overlap test every grant is filtered by.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{profiles, LaunchSpec};
use crate::state::home_dir;

/// Before a client is launched confined: create what its own state
/// directories need to exist (see [`create_state_dirs`]). Kept out of policy
/// building, which reads HOME and never changes it.
pub(super) fn prepare_state_dirs(spec: &LaunchSpec) -> Result<()> {
    if let Ok(home) = home_dir() {
        let path = spec.env.iter().rev().find(|(k, _)| k == "PATH").map(|(_, v)| std::ffi::OsStr::new(v.as_str()));
        let on_path = |tool: &str| crate::program::find_on(tool, path, None).is_some();
        let caches = package_caches(&home, &secret_deny(&home));
        for cache in profiles::PACKAGE_CACHES {
            if !caches.iter().any(|(_, c)| std::ptr::eq(*c, cache)) {
                crate::say!(warn, "{} is behind a link (or touches a secret), so it is not given to the sandbox", cache.dir);
            }
        }
        create_package_caches(&caches, &on_path);
    }
    let Some(agent) = profiles::agent_for(&spec.command) else {
        return Ok(());
    };
    let home = home_dir().context(
        "the native sandbox needs HOME to create the client's state directories — \
         set HOME, or pass `--sandbox off` to launch unconfined",
    )?;
    // A client the agent may run as a tool is granted its state as well.
    for profile in std::iter::once(agent).chain(spec.tool_clients.iter().map(|t| t.profile)) {
        create_state_dirs(&home, profile.state_dirs, profile.home_folders, &secret_deny(&home), BACKEND_CREATES);
    }
    Ok(())
}

/// What this platform's backend needs created: Landlock grants only a path
/// that exists, so Linux creates the client's directory itself; Seatbelt
/// grants a missing path, so macOS creates only the XDG base above it and
/// leaves the client's own directory to the client.
const BACKEND_CREATES: Create = if cfg!(target_os = "linux") { Create::Dir } else { Create::Base };

/// Each [`profiles::PACKAGE_CACHES`] folder under `home`, kept only where it
/// really is: its deepest existing folder (itself, once it exists) must be,
/// resolved, exactly that path under the resolved home. A grant follows a
/// symlink, so a cache — or a folder above it — that is a link anywhere
/// inside the home is neither created nor granted, wherever it leads. Never
/// one touching `deny` ([`secret_deny`]).
pub(super) fn package_caches(home: &Path, deny: &[PathBuf]) -> Vec<(PathBuf, &'static profiles::PackageCache)> {
    let Ok(real_home) = std::fs::canonicalize(home) else { return Vec::new() };
    profiles::PACKAGE_CACHES
        .iter()
        .filter_map(|cache| {
            let dir = home.join(cache.dir.strip_prefix("~/")?);
            (is_real_in_home(home, &real_home, &dir) && !dir_touches_secret(&dir, deny)).then_some((dir, cache))
        })
        .collect()
}

/// Is `dir` (under `home`) where it says it is: its deepest existing folder,
/// resolved, exactly that path under the resolved home — no link anywhere
/// between the home and it? A grant follows a link, so one that is not real
/// could reach anything.
pub(super) fn is_real_in_home(home: &Path, real_home: &Path, dir: &Path) -> bool {
    let Some(existing) = dir.ancestors().find(|a| a.exists()) else { return false };
    let Ok(rel) = existing.strip_prefix(home) else { return false };
    std::fs::canonicalize(existing).is_ok_and(|real| real == real_home.join(rel))
}

/// Create each cache folder of `caches` ([`package_caches`]) that is missing
/// and whose tool `on_path` finds, so the grant every client gets has a folder
/// to reach. Best effort, like [`create_state_dirs`]: one that cannot be
/// created is simply not granted.
pub(super) fn create_package_caches(caches: &[(PathBuf, &profiles::PackageCache)], on_path: &dyn Fn(&str) -> bool) {
    for (dir, cache) in caches {
        if !dir.exists() && cache.tools.iter().any(|t| on_path(t)) {
            let _ = std::fs::create_dir_all(dir);
        }
    }
}

/// How much of a state-directory entry [`create_state_dirs`] creates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Create {
    /// The client's directory itself (`~/.local/share/<x>`).
    Dir,
    /// Only the XDG base above it (`~/.local/share`).
    Base,
}

/// Would allow-listing `dir` (a grant covers its whole subtree) touch a secret?
/// True when the grant's subtree and the paths a `SECRET_DENY` entry names
/// overlap: `dir` sits under the entry, or the entry sits under `dir`.
///
/// The two directions are asked differently, because an entry is a FILENAME
/// prefix (`~/.ssh/id_` names `id_rsa`, `id_ed25519`, …):
/// - `dir` under the entry is a **string** prefix — `~/.ssh/id_rsa.d` is under
///   `~/.ssh/id_` although no path component equals it. Conservative: it also
///   refuses a directory that merely extends a secret's name (`~/.aws-cli`).
/// - the entry under `dir` is a **component** prefix — every path the entry
///   names lies under `dir` exactly when the entry itself does, so `~/.ssh` and
///   `$HOME` are refused while `~/.npm` (npm's cache, beside `~/.npmrc`) is not.
///   A string test here would refuse every directory whose name a secret's
///   name begins with.
pub(super) fn dir_touches_secret(dir: &Path, deny: &[PathBuf]) -> bool {
    let d = dir.to_string_lossy();
    deny.iter().any(|s| d.starts_with(&*s.to_string_lossy()) || s.starts_with(dir))
}

/// A profile entry resolved against `home` — `~/`-relative ones under it,
/// absolute ones as they are — with each `*` component matching every
/// directory present at that level, so a per-version layout is granted as the
/// versions installed when the policy is built. An entry naming nothing that
/// exists resolves to nothing.
pub(super) fn resolve_in(home: &Path, entry: &str) -> Vec<PathBuf> {
    let base = match entry.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(entry),
    };
    let mut out = vec![PathBuf::new()];
    for component in base.components() {
        if component.as_os_str() == "*" {
            out = out
                .iter()
                .filter_map(|dir| std::fs::read_dir(dir).ok())
                .flat_map(|entries| entries.flatten().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect();
        } else {
            for p in &mut out {
                p.push(component);
            }
        }
    }
    out
}

/// `SECRET_DENY` resolved against `home` — the one list every grant is
/// filtered by.
pub(super) fn secret_deny(home: &Path) -> Vec<PathBuf> {
    profiles::SECRET_DENY.iter().flat_map(|s| resolve_in(home, s)).collect()
}

/// `path` where a read really reaches it, when that differs: its longest
/// existing ancestor with every link resolved, the rest appended as written
/// (a name prefix such as `~/.ssh/id_`, or a `*` level, is never resolved).
/// `None` when nothing on the way is a link, or nothing of it exists.
pub(super) fn real_path(path: &Path) -> Option<PathBuf> {
    let mut base = path;
    let mut rest = Vec::new();
    loop {
        if !base.to_string_lossy().contains('*')
            && let Ok(real) = std::fs::canonicalize(base)
        {
            let real = rest.iter().rev().fold(real, |acc: PathBuf, c: &&std::ffi::OsStr| acc.join(c));
            return (real != path).then_some(real);
        }
        rest.push(base.file_name()?);
        base = base.parent()?;
    }
}

/// Every other path a read of `path` may reach it by: where it really is
/// ([`real_path`]), and its own name in its folder's real path — `path` itself
/// a link, the names beside it that a prefix entry covers
/// (`insecure_private_key` → the `insecure_private_keys/` next to it) are there.
pub(super) fn real_paths(path: &Path) -> Vec<PathBuf> {
    let beside = path.parent().and_then(real_path).zip(path.file_name()).map(|(dir, name)| dir.join(name));
    let mut out: Vec<PathBuf> = real_path(path).into_iter().chain(beside).collect();
    out.dedup();
    out
}

/// The [`profiles::BASE_READ`] entries a run may read: none whose link leads to
/// a secret — a grant follows a link, so `~/.ssh/known_hosts` → `deploy_key`
/// would hand over the key. All of `~/.ssh` counts as secret here but the
/// entries themselves, wherever that folder really is.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(super) fn base_read(home: &Path, deny: &[PathBuf]) -> Vec<PathBuf> {
    let really = |p: &Path| real_path(p).unwrap_or_else(|| p.to_path_buf());
    let entries: Vec<PathBuf> = profiles::BASE_READ.iter().flat_map(|e| resolve_in(home, e)).collect();
    // An entry at its own name in its folder's real path: no link of its own.
    let own: Vec<PathBuf> =
        entries.iter().filter_map(|e| Some(really(e.parent()?).join(e.file_name()?))).collect();
    let mut secret: Vec<PathBuf> = deny.to_vec();
    secret.extend(deny.iter().flat_map(|d| real_paths(d)));
    let ssh = really(&home.join(".ssh"));
    entries
        .into_iter()
        .filter(|e| {
            let real = really(e);
            !dir_touches_secret(e, &secret)
                && !dir_touches_secret(&real, &secret)
                && (!real.starts_with(&ssh) || own.contains(&real))
        })
        .collect()
}

/// Create what the client's own state directories need and lack. On a
/// client's first run in a fresh HOME (no `~/.local` at all) a grant alone does
/// not let it create one: Landlock grants only a path that exists, and Seatbelt,
/// which can grant a path that does not, still refuses the `mkdir` of the
/// ungranted parent (`~/.local`). `upto` says which of the two is created.
/// Only an entry one level under an
/// XDG base directory (`~/.config/<x>`, `~/.cache/<x>`, `~/.local/share/<x>`,
/// `~/.local/state/<x>`) — a directory by that convention, never a file the
/// client creates itself — or one of `home_folders`
/// ([`profiles::AgentProfile::home_folders`]), and never a wildcard entry or one
/// touching SECRET_DENY. Best effort: a directory that cannot be created is not granted.
pub(super) fn create_state_dirs(home: &Path, entries: &[&str], home_folders: &[&str], deny: &[PathBuf], upto: Create) {
    const XDG_BASES: [&str; 4] = [".config/", ".cache/", ".local/share/", ".local/state/"];
    for entry in entries {
        let Some(rel) = entry.strip_prefix("~/") else { continue };
        let under_base = XDG_BASES
            .iter()
            .any(|b| rel.strip_prefix(b).is_some_and(|name| !name.is_empty() && !name.contains('/')));
        if !(under_base || home_folders.contains(entry)) || rel.contains('*') {
            continue;
        }
        let dir = home.join(rel);
        if dir.exists() || dir_touches_secret(&dir, deny) {
            continue;
        }
        let target = match upto {
            Create::Dir => dir.as_path(),
            Create::Base => dir.parent().unwrap_or(&dir),
        };
        let _ = std::fs::create_dir_all(target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("ss-state-dirs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    /// A link at a shared entry's name is granted only where it leads to
    /// nothing secret, `~/.ssh` a link itself or not.
    #[test]
    fn a_shared_file_that_links_to_a_key_is_not_granted() {
        use std::os::unix::fs::symlink;
        for linked in [false, true] {
            let home = std::fs::canonicalize(fresh_home(if linked { "shared-linked" } else { "shared" })).unwrap();
            let ssh = if linked { home.join("dot/ssh") } else { home.join(".ssh") };
            std::fs::create_dir_all(&ssh).unwrap();
            std::fs::create_dir_all(home.join(".aws")).unwrap();
            std::fs::create_dir_all(home.join("dot/git")).unwrap();
            if linked {
                symlink("dot/ssh", home.join(".ssh")).unwrap();
            }
            for f in ["config", "known_hosts", "deploy_key"] {
                std::fs::write(ssh.join(f), "x").unwrap();
            }
            std::fs::write(home.join(".aws/credentials"), "x").unwrap();
            std::fs::write(home.join("dot/git/gitconfig"), "x").unwrap();
            let granted = |name: &str| base_read(&home, &secret_deny(&home)).contains(&home.join(name));
            // The control: plain files, and a link to a file that is no secret.
            symlink("dot/git/gitconfig", home.join(".gitconfig")).unwrap();
            assert!(granted(".ssh/config") && granted(".ssh/known_hosts") && granted(".gitconfig"), "{linked}");
            std::fs::remove_file(ssh.join("known_hosts")).unwrap();
            symlink("deploy_key", ssh.join("known_hosts")).unwrap();
            assert!(!granted(".ssh/known_hosts"), "a key in ~/.ssh ({linked})");
            assert!(granted(".ssh/config"), "the one beside it stays ({linked})");
            // One entry that leads to another is that one's content.
            std::fs::remove_file(ssh.join("known_hosts")).unwrap();
            symlink("config", ssh.join("known_hosts")).unwrap();
            assert!(granted(".ssh/known_hosts"), "{linked}");
            symlink(".aws/credentials", home.join("AGENTS.md")).unwrap();
            assert!(!granted("AGENTS.md"), "a denied path ({linked})");
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    /// A link at a prefix entry's exact name: where it leads, and the names
    /// beside it in the folder's real path.
    #[test]
    fn a_link_at_a_prefix_entrys_name_keeps_its_siblings_covered() {
        use std::os::unix::fs::symlink;
        let home = std::fs::canonicalize(fresh_home("prefix")).unwrap();
        std::fs::create_dir_all(home.join("real/insecure_private_keys")).unwrap();
        std::fs::write(home.join("key"), "x").unwrap();
        symlink("real", home.join(".vagrant.d")).unwrap();
        symlink("../key", home.join("real/insecure_private_key")).unwrap();
        let entry = home.join(".vagrant.d/insecure_private_key");
        assert_eq!(real_paths(&entry), [home.join("key"), home.join("real/insecure_private_key")]);
        // Nothing on the way a link: nothing else to deny.
        assert!(real_paths(&home.join("real/absent")).is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    const ENTRIES: &[&str] = &["~/.local/share/opencode", "~/.config/opencode", "~/.opencode", "~/.opencode.json", "~/.tool/agent"];
    const HOME_FOLDERS: &[&str] = &["~/.tool/agent"];

    /// A named folder that the profile does not grant, or that is a file's
    /// place, would be made for nothing.
    #[test]
    fn every_home_folder_of_a_client_is_one_of_its_state_entries() {
        for agent in profiles::AGENTS {
            for folder in agent.home_folders {
                assert!(agent.state_dirs.contains(folder), "{:?}: {folder} is not granted", agent.names);
                assert!(!folder.ends_with(".json") && !folder.ends_with(".yml"), "{:?}: {folder} is a file", agent.names);
            }
        }
        assert!(profiles::agent_for("claude").unwrap().home_folders.contains(&"~/.claude"));
    }

    /// A secret below or above a named folder keeps it from being made, as it
    /// keeps it from being granted.
    #[test]
    fn a_home_folder_that_touches_a_secret_is_not_made() {
        let home = fresh_home("secret");
        create_state_dirs(&home, &["~/.ssh", "~/.tool"], &["~/.ssh", "~/.tool"], &secret_deny(&home), Create::Dir);
        assert!(!home.join(".ssh").exists());
        assert!(home.join(".tool").is_dir());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Linux: the client's directories themselves, so Landlock can grant them.
    #[test]
    fn dir_mode_creates_the_clients_own_xdg_directories() {
        let home = fresh_home("dir");
        create_state_dirs(&home, ENTRIES, HOME_FOLDERS, &secret_deny(&home), Create::Dir);
        assert!(home.join(".tool/agent").is_dir());
        assert!(home.join(".local/share/opencode").is_dir());
        assert!(home.join(".config/opencode").is_dir());
        // Outside the XDG bases, only what the profile names as a folder.
        assert!(!home.join(".opencode").exists() && !home.join(".opencode.json").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// macOS: only the missing XDG base, never a directory named for the
    /// client — Seatbelt lets the client make that one itself.
    #[test]
    fn base_mode_creates_only_the_missing_xdg_base() {
        let home = fresh_home("base");
        create_state_dirs(&home, ENTRIES, HOME_FOLDERS, &secret_deny(&home), Create::Base);
        assert!(home.join(".tool").is_dir() && !home.join(".tool/agent").exists());
        assert!(home.join(".local/share").is_dir());
        assert!(home.join(".config").is_dir());
        assert!(!home.join(".local/share/opencode").exists());
        assert!(!home.join(".config/opencode").exists());
        assert!(!home.join(".opencode").exists() && !home.join(".opencode.json").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Each backend is handed the mode its grant needs.
    #[test]
    fn each_backend_creates_what_its_grant_needs() {
        #[cfg(target_os = "linux")]
        assert!(BACKEND_CREATES == Create::Dir);
        #[cfg(target_os = "macos")]
        assert!(BACKEND_CREATES == Create::Base);
    }
}
