//! The copy of a configuration folder a Windows run hands the sandbox
//! account in place of the developer's own ([`profiles::ConfigCopy`]): what
//! the client needs, without the files of the developer's other programs
//! kept there. A run alone refreshes it from the developer's folder (a
//! file whose size, time or — up to 1 MiB — content differs); nothing is
//! ever copied back. Plain file operations, so it is tested on every host,
//! but for what an agent closed to the developer ([`reopen`]).

// Off Windows this module is compiled for its tests only.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::sandbox::profiles;

/// One copy a run grants: the developer's folder `source`, its copy `copy`.
/// Whether it is filled is read when the run decides, under the run lock
/// ([`filled`]), never when it is planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copied {
    pub source: PathBuf,
    pub copy: PathBuf,
    pub table: &'static profiles::ConfigCopy,
    /// The copy is a tool client's, not the launched client's: one not
    /// filled leaves the tool without its configuration, never the run.
    pub tool: bool,
}

/// The mark a completed refresh leaves BESIDE the copy, in the folder the
/// account is never granted: inside the copy the account could write it.
fn marker(copy: &Path) -> PathBuf {
    let mut name = copy.file_name().map(OsString::from).unwrap_or_default();
    name.push(".filled");
    copy.with_file_name(name)
}

/// Whether a refresh completed into `copy` since it was made.
pub fn filled(copy: &Path) -> bool {
    std::fs::symlink_metadata(copy).is_ok_and(|m| m.is_dir()) && marker(copy).is_file()
}

/// Record that a refresh completed into `copy`.
pub fn mark_filled(copy: &Path) -> io::Result<()> {
    std::fs::write(marker(copy), b"")
}

/// Before `copy` is made: a copy that does not exist is not filled, whatever
/// mark an earlier one left.
pub fn forget_if_absent(copy: &Path) {
    if std::fs::symlink_metadata(copy).is_err() {
        let _ = std::fs::remove_file(marker(copy));
    }
}

/// What a refresh left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Refreshed {
    /// Links in the developer's folder (a symbolic link, a junction, any
    /// reparse point), relative to it: never followed, never copied.
    pub links: Vec<PathBuf>,
    /// Entries that could not be copied (a file another program holds
    /// open), relative to the folder, with why: the copy keeps what it had.
    pub failed: Vec<(PathBuf, String)>,
}

/// Make `copy` hold what `source` holds — every folder and file but the
/// links and the files named by `without` (at any depth) — copying a file
/// whose size or change time differs, and removing from `copy` whatever
/// `source` no longer holds (a file named by `without`, a link included).
/// A `source` that does not exist leaves `copy` empty. A top-level name of
/// `generated` — what the client writes there itself — is kept when
/// `source` lacks it. Nothing is read through a link in either folder, and
/// nothing is written to `source`.
///
/// Run only while no process of the account runs: the copy is the
/// account's to write during a run.
pub fn refresh(source: &Path, copy: &Path, without: &[&str], generated: &[&str]) -> io::Result<Refreshed> {
    let meta = std::fs::symlink_metadata(copy)?;
    if is_link(&meta) || !meta.is_dir() {
        return Err(io::Error::other(format!("{} is not a folder", copy.display())));
    }
    let mut out = Refreshed::default();
    let source_dir = match std::fs::symlink_metadata(source) {
        // The developer's folder itself may be a link they made (a dotfiles
        // checkout): followed for the folder alone, as the client follows it.
        // One that exists but does not lead to a folder (a broken link, a
        // target out of reach) is an error, never an empty folder: the copy
        // keeps what it holds.
        Ok(_) => match dunce::canonicalize(source) {
            Ok(real) if real.is_dir() => Some(real),
            Ok(real) => return Err(io::Error::other(format!("{} is not a folder", real.display()))),
            Err(e) => return Err(io::Error::new(e.kind(), format!("{} does not resolve: {e}", source.display()))),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    sync(source_dir.as_deref(), copy, Path::new(""), without, generated, &mut out)?;
    // What an agent closed to the developer kept its content: once more, with
    // it opened.
    if !out.failed.is_empty() && reopen(copy) {
        out = Refreshed::default();
        sync(source_dir.as_deref(), copy, Path::new(""), without, generated, &mut out)?;
    }
    Ok(out)
}

/// Remove the folder `dir` the copies are kept in, with all it holds; whether
/// there was one. Called while the account still exists: what an agent closed
/// to the developer is opened as the account ([`reopen`]).
pub fn remove_all(dir: &Path) -> io::Result<bool> {
    let removed = std::fs::remove_dir_all(dir).or_else(|e| if reopen(dir) { std::fs::remove_dir_all(dir) } else { Err(e) });
    match removed {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Give the developer back what is below `dir` and not open to them
/// ([`super::acl::open_to`]): the account's own, moved or linked in with the
/// access list it had elsewhere (what it makes there inherits `OWNER RIGHTS`,
/// which keeps it from changing the list). The account, their owner, makes
/// each inherit again; whether any was tried. What is found below a folder
/// just opened is opened in turn, each once. Until then a grant or a revoke
/// that rewrites what the copy holds is refused there.
#[cfg(windows)]
pub fn reopen(dir: &Path) -> bool {
    let Ok(me) = crate::win_acl::current_user_sid() else { return false };
    let mut tried = BTreeSet::new();
    let mut account = None;
    loop {
        let closed: Vec<PathBuf> = closed_below(dir, &me).into_iter().filter(|p| tried.insert(p.clone())).collect();
        if closed.is_empty() {
            return !tried.is_empty();
        }
        if account.is_none() {
            account = super::setup::account().ok();
        }
        let Some(account) = &account else { return false };
        for item in closed {
            // One left closed is named by the refresh or removal that follows.
            let _ = super::launch::reset_access(account, &item);
        }
    }
}

/// Nothing is closed to the developer by another account here.
#[cfg(not(windows))]
fn reopen(_: &Path) -> bool {
    false
}

/// The items below `dir` that are not open to the user `me`, no link followed.
/// What is below one is looked at once it is open. The packages a client
/// installs are left as they are: a package's file is often one with the
/// account's own cache by a hard link, and its list is the cache's too.
#[cfg(windows)]
fn closed_below(dir: &Path, me: &str) -> Vec<PathBuf> {
    let mut closed = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for path in std::fs::read_dir(&at).into_iter().flatten().flatten().map(|e| e.path()) {
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if is_link(&meta) || path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("node_modules")) {
                continue;
            }
            if !super::acl::open_to(&path, me).unwrap_or(false) {
                closed.push(path);
            } else if meta.is_dir() {
                todo.push(path);
            }
        }
    }
    closed
}

/// A name as the file system compares it: without case on Windows.
fn key(name: &std::ffi::OsStr) -> OsString {
    if cfg!(windows) { name.to_string_lossy().to_lowercase().into() } else { name.to_os_string() }
}

fn sync(
    source: Option<&Path>,
    copy: &Path,
    rel: &Path,
    without: &[&str],
    generated: &[&str],
    out: &mut Refreshed,
) -> io::Result<()> {
    // The client's own top-level files, kept unless the source holds them.
    let mut kept: BTreeSet<OsString> = if rel.as_os_str().is_empty() {
        generated.iter().map(|g| key(std::ffi::OsStr::new(g))).collect()
    } else {
        BTreeSet::new()
    };
    if let Some(source) = source {
        for entry in std::fs::read_dir(source)? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            if withheld(&name, without) {
                continue;
            }
            match sync_entry(&entry.path(), &copy.join(&name), &rel.join(&name), without, out) {
                // Gone since the listing: nothing to copy, and the copy's
                // entry goes with the deletion pass.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    out.failed.push((rel.join(&name), e.to_string()));
                    kept.insert(key(&name));
                }
                Ok(true) => {
                    kept.insert(key(&name));
                }
                Ok(false) => {}
            }
        }
    }
    for entry in std::fs::read_dir(copy)? {
        let Ok(entry) = entry else { continue };
        if !kept.contains(&key(&entry.file_name()))
            && let Err(e) = remove(&entry.path())
        {
            // Named, never stopping the entries after it.
            out.failed.push((rel.join(entry.file_name()), format!("not removed: {e}")));
        }
    }
    Ok(())
}

/// One entry of the developer's folder into the copy; whether the copy
/// keeps it (a link and what is neither a folder nor a file are not kept).
fn sync_entry(from: &Path, to: &Path, rel: &Path, without: &[&str], out: &mut Refreshed) -> io::Result<bool> {
    let meta = std::fs::symlink_metadata(from)?;
    if is_link(&meta) {
        out.links.push(rel.to_path_buf());
        return Ok(false);
    }
    if meta.is_dir() {
        match std::fs::symlink_metadata(to) {
            Ok(m) if m.is_dir() && !is_link(&m) => {}
            Ok(_) => {
                remove(to)?;
                std::fs::create_dir(to)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::create_dir(to)?,
            Err(e) => return Err(e),
        }
        sync(Some(from), to, rel, without, &[], out)?;
        return Ok(true);
    }
    if !meta.is_file() {
        // Neither a folder nor a file: nothing a client reads.
        return Ok(false);
    }
    let same = std::fs::symlink_metadata(to).is_ok_and(|m| {
        m.is_file()
            && !is_link(&m)
            && m.len() == meta.len()
            && m.modified().ok() == meta.modified().ok()
            && same_content(from, to, meta.len())
    });
    if !same {
        copy_file(from, to, &meta)?;
    }
    Ok(true)
}

/// Files up to this size are compared by content too: the account may
/// rewrite a file of the copy and put its old change time back, which size
/// and time alone would take for unchanged.
const COMPARED: u64 = 1 << 20;

/// Whether `from` and `to` hold the same bytes, for a file of `len` up to
/// [`COMPARED`]; a larger one is taken as the same (its size and time
/// matched).
fn same_content(from: &Path, to: &Path, len: u64) -> bool {
    same_content_within(from, to, len, COMPARED)
}

fn same_content_within(from: &Path, to: &Path, len: u64, compared: u64) -> bool {
    if len > compared {
        return true;
    }
    matches!((std::fs::read(from), std::fs::read(to)), (Ok(a), Ok(b)) if a == b)
}

/// Copy the file `from` over `to`, with `from`'s change time: written beside
/// `to` under a temporary name, then renamed over it, so a copy that fails
/// (a file another program holds open) leaves `to` as it was. A link or a
/// folder at `to` is removed first — a link itself, never written through.
fn copy_file(from: &Path, to: &Path, meta: &std::fs::Metadata) -> io::Result<()> {
    let mut name = to.file_name().map(OsString::from).unwrap_or_default();
    name.push(".ssai-new");
    let staged = to.with_file_name(name);
    if std::fs::symlink_metadata(&staged).is_ok() {
        remove(&staged)?;
    }
    let done = stage(from, &staged, meta).and_then(|()| {
        // A link or a folder in the file's place is no version of it; a
        // read-only file is one, so only its mark is lifted — and put back
        // when the rename fails, the earlier version kept.
        let mut lifted = false;
        match std::fs::symlink_metadata(to) {
            Ok(m) if is_link(&m) || m.is_dir() => remove(to)?,
            Ok(m) if m.permissions().readonly() => {
                set_readonly(to, false)?;
                lifted = true;
            }
            _ => {}
        }
        std::fs::rename(&staged, to).inspect_err(|_| {
            if lifted {
                let _ = set_readonly(to, true);
            }
        })
    });
    if done.is_err() {
        let _ = remove(&staged);
    }
    done
}

/// `from` copied to `staged`, with its change time and read-only mark.
fn stage(from: &Path, staged: &Path, meta: &std::fs::Metadata) -> io::Result<()> {
    std::fs::copy(from, staged)?;
    if let Ok(when) = meta.modified() {
        // The copy carries the file's read-only mark: lifted to set the
        // time through a handle that writes, then put back.
        let readonly = meta.permissions().readonly();
        if readonly {
            set_readonly(staged, false)?;
        }
        std::fs::OpenOptions::new().write(true).open(staged)?.set_modified(when)?;
        if readonly {
            set_readonly(staged, true)?;
        }
    }
    Ok(())
}

fn set_readonly(path: &Path, on: bool) -> io::Result<()> {
    let mut perms = std::fs::symlink_metadata(path)?.permissions();
    #[allow(clippy::permissions_set_readonly_false, reason = "a file of the copy, its mark put back at once")]
    perms.set_readonly(on);
    std::fs::set_permissions(path, perms)
}

/// Remove `path` from the copy: a link itself (never what it points at), a
/// folder with what it holds, a file even when marked read-only.
fn remove(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_link(&meta) {
        // A link to a folder is removed as a folder on Windows.
        return std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path));
    }
    if meta.is_dir() {
        // `remove_dir_all` removes a link below without following it.
        return std::fs::remove_dir_all(path);
    }
    if meta.permissions().readonly() {
        set_readonly(path, false)?;
    }
    std::fs::remove_file(path)
}

/// Whether `meta` is a link of any kind: on Windows every reparse point (a
/// symbolic link, a junction, a mount point, a placeholder of a cloud
/// folder), which a walk never follows.
fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Whether `name` matches one of `patterns`, compared without case: `*`
/// stands for any run of characters.
fn withheld(name: &std::ffi::OsStr, patterns: &[&str]) -> bool {
    let name = name.to_string_lossy().to_lowercase();
    patterns.iter().any(|p| glob(&p.to_lowercase(), &name))
}

fn glob(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else { return false };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else { return rest.is_empty() };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// What the copy holds, to tell whether a run changed it: each item's kind,
/// size and change time, by its path in the copy. Links are named, never
/// followed. `None` when the copy is deeper or larger than the walk reads
/// ([`MAX_DEPTH`], [`MAX_ENTRIES`]) — the account writes it, so the walk is
/// bounded; [`changed`] counts that as a change.
pub type Fingerprint = BTreeMap<PathBuf, (char, u64, Option<SystemTime>)>;

const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 100_000;

/// `generated`: top-level names the client writes itself, left out.
pub fn fingerprint(copy: &Path, generated: &[&str]) -> Option<Fingerprint> {
    fingerprint_within(copy, generated, MAX_DEPTH, MAX_ENTRIES)
}

fn fingerprint_within(copy: &Path, generated: &[&str], max_depth: usize, max_entries: usize) -> Option<Fingerprint> {
    let mut out = Fingerprint::new();
    let mut todo = vec![(copy.to_path_buf(), PathBuf::new(), 0usize)];
    let own: BTreeSet<OsString> = generated.iter().map(|g| key(std::ffi::OsStr::new(g))).collect();
    while let Some((dir, rel, depth)) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if depth == 0 && own.contains(&key(&entry.file_name())) {
                continue;
            }
            if out.len() >= max_entries {
                return None;
            }
            let rel = rel.join(entry.file_name());
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            let kind = if is_link(&meta) {
                'l'
            } else if meta.is_dir() {
                'd'
            } else {
                'f'
            };
            out.insert(rel.clone(), (kind, meta.len(), meta.modified().ok()));
            if kind == 'd' {
                if depth + 1 >= max_depth {
                    return None;
                }
                todo.push((entry.path(), rel, depth + 1));
            }
        }
    }
    Some(out)
}

/// Whether the copy changed between two fingerprints: a copy too large to
/// read is taken as changed.
pub fn changed(before: &Option<Fingerprint>, after: &Option<Fingerprint>) -> bool {
    match (before, after) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ssai-config-copy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("source")).unwrap();
        std::fs::create_dir_all(dir.join("copy")).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        fingerprint(dir, &[]).unwrap().into_keys().map(|p| p.to_string_lossy().replace('\\', "/")).collect()
    }

    const WITHOUT: &[&str] = &["*service*.json*"];

    #[test]
    fn a_pattern_matches_whole_names_without_case() {
        assert!(glob("service*.json", "service.json"));
        assert!(glob("service*.json", "service-abc.json"));
        assert!(withheld(std::ffi::OsStr::new("Service-1.JSON"), WITHOUT));
        // Positive control above; a prefix, a suffix or the middle alone is
        // not the name.
        assert!(!glob("service*.json", "my-service.json"));
        assert!(!glob("service*.json", "service.json.bak"));
        assert!(!glob("service*.json", "service.jso"));
        assert!(glob("a*b*c", "abc") && glob("a*b*c", "axxbyyc") && !glob("a*b*c", "acb"));
        assert!(glob("exact", "exact") && !glob("exact", "exact2"));
    }

    /// OpenCode's pattern withholds the service file's backups, editor swap
    /// files and temporary copies too, whatever their case.
    #[test]
    fn the_service_files_variants_are_withheld() {
        for name in ["service.json", "service-2.json", "Service.JSON", "service.json~", "service.json.bak", ".service.json.swp", "service.json.tmp123"] {
            assert!(withheld(std::ffi::OsStr::new(name), WITHOUT), "{name}");
        }
        // Positive control: the client's own files are not.
        for name in ["opencode.json", "opencode.jsonc", "services.yaml", "agent"] {
            assert!(!withheld(std::ffi::OsStr::new(name), WITHOUT), "{name}");
        }
    }

    #[test]
    fn the_copy_holds_the_folder_but_the_withheld_files_at_any_depth() {
        let dir = scratch("withheld");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        std::fs::write(src.join("opencode.json"), "{}").unwrap();
        std::fs::write(src.join("service.json"), "secret").unwrap();
        std::fs::write(src.join("service-2.json"), "secret").unwrap();
        std::fs::create_dir_all(src.join("agent").join("deep")).unwrap();
        std::fs::write(src.join("agent").join("review.md"), "x").unwrap();
        std::fs::write(src.join("agent").join("deep").join("SERVICE.json"), "secret").unwrap();
        let out = refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert!(out.links.is_empty());
        assert_eq!(names(&copy), ["agent", "agent/deep", "agent/review.md", "opencode.json"]);
        // Positive control: with nothing withheld, the same refresh copies them.
        refresh(&src, &copy, &[], &[]).unwrap();
        assert!(names(&copy).contains(&"service.json".to_string()));
        assert!(names(&copy).contains(&"agent/deep/SERVICE.json".to_string()));
        // And a refresh withholding them again removes them from the copy.
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(names(&copy), ["agent", "agent/deep", "agent/review.md", "opencode.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The folder of the copies goes with all it holds; one that is not there
    /// is no error.
    #[test]
    fn the_copies_are_removed_whole() {
        let dir = scratch("removed");
        std::fs::write(dir.join("copy").join("opencode.json"), "{}").unwrap();
        assert!(remove_all(&dir).unwrap());
        assert!(!dir.exists());
        assert!(!remove_all(&dir).unwrap());
    }

    #[test]
    fn a_refresh_copies_what_differs_and_removes_what_the_folder_no_longer_holds() {
        let dir = scratch("differs");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        std::fs::write(src.join("opencode.json"), "{\"a\":1}").unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(copy.join("opencode.json")).unwrap(), "{\"a\":1}");
        let before = fingerprint(&copy, &[]).unwrap();
        // Unchanged: nothing is rewritten.
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(fingerprint(&copy, &[]).unwrap(), before);
        // What a run wrote into the copy is replaced or removed.
        std::fs::write(copy.join("opencode.json"), "{\"mcp\":{}}").unwrap();
        std::fs::create_dir_all(copy.join("plugin")).unwrap();
        std::fs::write(copy.join("plugin").join("x.js"), "x").unwrap();
        std::fs::write(copy.join("service.json"), "planted").unwrap();
        let mut ro = std::fs::metadata(copy.join("service.json")).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(copy.join("service.json"), ro).unwrap();
        assert_ne!(fingerprint(&copy, &[]).unwrap(), before, "a change in the copy is seen");
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(copy.join("opencode.json")).unwrap(), "{\"a\":1}");
        assert_eq!(names(&copy), ["opencode.json"]);
        // A file rewritten to its old length with its old time put back is
        // replaced too: its content differs.
        let when = std::fs::metadata(copy.join("opencode.json")).unwrap().modified().unwrap();
        std::fs::write(copy.join("opencode.json"), "{\"b\":2}").unwrap();
        std::fs::OpenOptions::new().write(true).open(copy.join("opencode.json")).unwrap().set_modified(when).unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(copy.join("opencode.json")).unwrap(), "{\"a\":1}");
        // A folder the developer emptied leaves the copy empty; one that is
        // gone too.
        std::fs::remove_file(src.join("opencode.json")).unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert!(names(&copy).is_empty());
        std::fs::write(copy.join("left.json"), "x").unwrap();
        refresh(&dir.join("absent"), &copy, WITHOUT, &[]).unwrap();
        assert!(names(&copy).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read-only file is copied, keeps its mark and its time, and the
    /// refresh goes on past it.
    #[test]
    fn a_read_only_file_does_not_stop_the_refresh() {
        let dir = scratch("readonly");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        std::fs::write(src.join("a-locked.md"), "x").unwrap();
        std::fs::write(src.join("z-opencode.json"), "{}").unwrap();
        let mut ro = std::fs::metadata(src.join("a-locked.md")).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(src.join("a-locked.md"), ro).unwrap();
        let out = refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        assert_eq!(names(&copy), ["a-locked.md", "z-opencode.json"]);
        let copied = std::fs::metadata(copy.join("a-locked.md")).unwrap();
        assert!(copied.permissions().readonly());
        assert_eq!(copied.modified().unwrap(), std::fs::metadata(src.join("a-locked.md")).unwrap().modified().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy is filled only once a refresh into it completed; the mark is
    /// beside the copy, never in it.
    #[test]
    fn a_copy_is_fresh_until_a_refresh_completes() {
        let dir = scratch("filled");
        let copy = dir.join("copy");
        assert!(!filled(&copy));
        mark_filled(&copy).unwrap();
        assert!(filled(&copy));
        assert!(names(&copy).is_empty(), "the mark is not in the copy");
        // A copy removed since is not filled, its mark left behind.
        std::fs::remove_dir_all(&copy).unwrap();
        assert!(!filled(&copy));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that cannot be read is named, and the copy keeps its earlier
    /// version of it; the refresh goes on past it.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_copied_keeps_its_earlier_version() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("unreadable");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        std::fs::write(src.join("a.json"), "old").unwrap();
        std::fs::write(src.join("b.json"), "b").unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        std::fs::write(src.join("a.json"), "new, longer").unwrap();
        std::fs::set_permissions(src.join("a.json"), std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(src.join("a.json")).is_ok() {
            // Root reads it anyway: nothing to prove here.
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let out = refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(out.failed.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), [PathBuf::from("a.json")]);
        assert_eq!(std::fs::read_to_string(copy.join("a.json")).unwrap(), "old");
        assert_eq!(names(&copy), ["a.json", "b.json"], "no temporary file is left");
        // Positive control: readable again, it is taken.
        std::fs::set_permissions(src.join("a.json"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(refresh(&src, &copy, WITHOUT, &[]).unwrap().failed.is_empty());
        assert_eq!(std::fs::read_to_string(copy.join("a.json")).unwrap(), "new, longer");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the client installs into its folder itself is kept by a refresh
    /// and is no change of the run's — at the top level only.
    #[test]
    fn the_clients_own_files_are_kept_and_not_a_change() {
        let dir = scratch("generated");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        const OWN: &[&str] = &["node_modules", "package.json"];
        std::fs::write(src.join("opencode.json"), "{}").unwrap();
        refresh(&src, &copy, WITHOUT, OWN).unwrap();
        let before = fingerprint(&copy, OWN);
        std::fs::create_dir_all(copy.join("node_modules").join("x")).unwrap();
        std::fs::write(copy.join("package.json"), "{}").unwrap();
        assert!(!changed(&before, &fingerprint(&copy, OWN)), "the client's own files are no change");
        // Positive control: counted, the same files are a change, and so is another file.
        assert!(changed(&fingerprint(&copy, &[]), &fingerprint(&copy, OWN)));
        std::fs::write(copy.join("other.json"), "{}").unwrap();
        assert!(changed(&before, &fingerprint(&copy, OWN)));
        refresh(&src, &copy, WITHOUT, OWN).unwrap();
        assert_eq!(names(&copy), ["node_modules", "node_modules/x", "opencode.json", "package.json"]);
        // Kept at the top only: below it the folder mirrors the source.
        std::fs::create_dir_all(src.join("agent")).unwrap();
        std::fs::create_dir_all(copy.join("agent")).unwrap();
        std::fs::write(copy.join("agent").join("package.json"), "{}").unwrap();
        refresh(&src, &copy, WITHOUT, OWN).unwrap();
        assert!(!copy.join("agent").join("package.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy that is gone forgets the mark an earlier one left.
    #[test]
    fn a_copy_made_again_is_fresh() {
        let dir = scratch("again");
        let copy = dir.join("copy");
        mark_filled(&copy).unwrap();
        forget_if_absent(&copy);
        assert!(filled(&copy), "positive control: an existing copy keeps its mark");
        std::fs::remove_dir_all(&copy).unwrap();
        forget_if_absent(&copy);
        std::fs::create_dir_all(&copy).unwrap();
        assert!(!filled(&copy));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The content comparison's size bound, on both sides of it: at the
    /// bound a same-size, same-time rewrite is seen; past it, size and time
    /// decide.
    #[test]
    fn content_is_compared_up_to_the_bound_and_not_past_it() {
        let dir = scratch("compared");
        let (a, b) = (dir.join("source").join("a"), dir.join("copy").join("a"));
        std::fs::write(&a, "1234").unwrap();
        std::fs::write(&b, "abcd").unwrap();
        assert!(!same_content_within(&a, &b, 4, 4), "at the bound: compared, and different");
        assert!(same_content_within(&a, &b, 4, 3), "past the bound: taken as the same");
        std::fs::write(&b, "1234").unwrap();
        assert!(same_content_within(&a, &b, 4, 4), "positive control: the same bytes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The walk's entry and depth bounds, on both sides of each.
    #[test]
    fn the_walk_reads_up_to_its_bounds_and_counts_past_them_as_changed() {
        let dir = scratch("bounds");
        let copy = dir.join("copy");
        for n in 0..3 {
            std::fs::write(copy.join(format!("f{n}")), "x").unwrap();
        }
        assert_eq!(fingerprint_within(&copy, &[], 8, 3).map(|f| f.len()), Some(3), "three entries, bound three");
        assert!(fingerprint_within(&copy, &[], 8, 2).is_none(), "three entries, bound two");
        let deep = dir.join("deep");
        std::fs::create_dir_all(deep.join("a").join("b")).unwrap();
        assert!(fingerprint_within(&deep, &[], 3, 100).is_some(), "depth two below the bound three");
        assert!(fingerprint_within(&deep, &[], 2, 100).is_none(), "depth two at the bound two");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read-only file in the copy is replaced in place, and a failed copy
    /// keeps it, mark included.
    #[test]
    fn a_read_only_copy_of_a_file_is_replaced_and_kept_on_failure() {
        let dir = scratch("ro-to");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        std::fs::write(src.join("a.json"), "old").unwrap();
        let mut ro = std::fs::metadata(src.join("a.json")).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(src.join("a.json"), ro.clone()).unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert!(std::fs::metadata(copy.join("a.json")).unwrap().permissions().readonly());
        // Changed in the source: replaced over the read-only copy.
        let mut rw = ro.clone();
        #[allow(clippy::permissions_set_readonly_false, reason = "the test's own file")]
        rw.set_readonly(false);
        std::fs::set_permissions(src.join("a.json"), rw).unwrap();
        std::fs::write(src.join("a.json"), "new!").unwrap();
        std::fs::set_permissions(src.join("a.json"), ro).unwrap();
        assert!(refresh(&src, &copy, WITHOUT, &[]).unwrap().failed.is_empty());
        assert_eq!(std::fs::read_to_string(copy.join("a.json")).unwrap(), "new!");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The walk over the copy is bounded: a copy deeper than it reads is a
    /// change.
    #[test]
    fn a_copy_too_deep_to_read_counts_as_changed() {
        let dir = scratch("deep");
        let copy = dir.join("copy");
        let shallow = fingerprint(&copy, &[]);
        assert!(shallow.is_some());
        assert!(!changed(&shallow, &fingerprint(&copy, &[])), "positive control: the same copy is unchanged");
        let mut at = copy.clone();
        for _ in 0..MAX_DEPTH {
            at = at.join("d");
        }
        std::fs::create_dir_all(&at).unwrap();
        let deep = fingerprint(&copy, &[]);
        assert!(deep.is_none());
        assert!(changed(&deep, &deep), "a copy too deep to read is always a change");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A developer's folder that exists but leads nowhere is an error, and
    /// the copy keeps what it holds.
    #[cfg(unix)]
    #[test]
    fn a_source_that_does_not_resolve_leaves_the_copy_as_it_is() {
        let dir = scratch("dangling");
        let copy = dir.join("copy");
        std::fs::write(copy.join("opencode.json"), "{}").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("gone"), &link).unwrap();
        assert!(refresh(&link, &copy, WITHOUT, &[]).is_err());
        assert_eq!(names(&copy), ["opencode.json"]);
        std::fs::write(dir.join("file"), "x").unwrap();
        assert!(refresh(&dir.join("file"), &copy, WITHOUT, &[]).is_err(), "a file is no folder");
        // Positive control: a source that is absent empties the copy.
        refresh(&dir.join("absent"), &copy, WITHOUT, &[]).unwrap();
        assert!(names(&copy).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_that_is_no_folder_is_refused() {
        let dir = scratch("nofolder");
        assert!(refresh(&dir.join("source"), &dir.join("absent"), WITHOUT, &[]).is_err());
        std::fs::write(dir.join("file"), "x").unwrap();
        assert!(refresh(&dir.join("source"), &dir.join("file"), WITHOUT, &[]).is_err());
        assert!(refresh(&dir.join("source"), &dir.join("copy"), WITHOUT, &[]).is_ok(), "positive control");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link in the developer's folder is named and never followed; one the
    /// run left in the copy is removed, never what it points at.
    #[cfg(unix)]
    #[test]
    fn links_are_never_followed() {
        let dir = scratch("links");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        let secret = dir.join("secret");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("service.txt"), "secret").unwrap();
        std::fs::write(src.join("opencode.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&secret, src.join("linked")).unwrap();
        std::os::unix::fs::symlink(secret.join("service.txt"), src.join("file-link")).unwrap();
        let mut links = refresh(&src, &copy, WITHOUT, &[]).unwrap().links;
        links.sort();
        assert_eq!(links, [PathBuf::from("file-link"), PathBuf::from("linked")]);
        assert_eq!(names(&copy), ["opencode.json"]);
        std::os::unix::fs::symlink(&secret, copy.join("planted")).unwrap();
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(names(&copy), ["opencode.json"]);
        assert!(secret.join("service.txt").exists(), "the link's target is left alone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [`links_are_never_followed`] with a junction, which needs no
    /// privilege to make.
    #[cfg(windows)]
    #[test]
    fn junctions_are_never_followed() {
        let dir = scratch("junctions");
        let (src, copy) = (dir.join("source"), dir.join("copy"));
        let secret = dir.join("secret");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(secret.join("service.txt"), "secret").unwrap();
        std::fs::write(src.join("opencode.json"), "{}").unwrap();
        let junction = |at: &Path| {
            let ok = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(at)
                .arg(&secret)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "mklink /J {}", at.display());
        };
        junction(&src.join("linked"));
        let out = refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(out.links, [PathBuf::from("linked")]);
        assert_eq!(names(&copy), ["opencode.json"]);
        junction(&copy.join("planted"));
        refresh(&src, &copy, WITHOUT, &[]).unwrap();
        assert_eq!(names(&copy), ["opencode.json"]);
        assert!(secret.join("service.txt").exists(), "the junction's target is left alone");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
