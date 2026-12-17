//! A project's own network choice: the profile its `sandbox.json` names
//! (`network`), the profiles its `.streamscopeai/network.json` defines
//! (addressed as `project:<name>`), and the developer's approvals of them.
//!
//! A project's files are the repository's — a cloned one ships them, and the
//! agent may edit them — so a choice they make that is wider than the gateway
//! alone is applied only once the developer has approved it (`ssai network
//! trust`, or `ssai run --trust-network`). An approval is kept in
//! `network-trust.json`, in the CLI's config directory, which no run is
//! granted:
//!
//! ```json
//! { "https://gw.example#acme": {
//!     "/home/dev/src/app": {
//!       "project:dev": { "digest": "sha256:…", "allow": ["…"], "block": ["…"] } } } }
//! ```
//!
//! keyed by gateway (`origin#slug`, the groups and presets a profile names
//! are that gateway's), then by the project — its main worktree joined with
//! the folder's path inside it, so every linked worktree of one repository
//! shares it, two folders of one repository do not, and another clone asks
//! again; a folder outside git by its own path — then by the profile's name.
//! What is approved is the RESOLVED policy, its allowed and blocked entries,
//! never the file's text. A run is refused, showing what changed, when the
//! policy now allows an entry the approved one did not, or drops a block it
//! had — the project's file edited, a preset or a group the administrator
//! changed; a policy only narrower runs, said, the approval kept as it was.
//! Entries are compared as their canonical forms, as sets: an entry not
//! spelled exactly as an approved one counts as new.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use streamscope_client_templates::network_profile::{ProfileDocument, Resolved};

/// The project's profile file, relative to its root.
pub const FILE: &str = ".streamscopeai/network.json";
/// The approvals' file, in the config directory.
pub const TRUST_FILE: &str = "network-trust.json";
/// The largest project file read.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// `.streamscopeai/network.json`: the project's profiles, by name.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectFile {
    #[serde(default)]
    profiles: BTreeMap<String, ProfileDocument>,
}

/// One approval: the digest of the policy approved, and that policy's
/// entries, which decide what is wider since.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub digest: String,
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl Approval {
    /// The approval `resolved`'s policy would get: its entries in their
    /// canonical forms, sorted, and their digest.
    pub fn of(resolved: &Resolved) -> Approval {
        let policy = resolved.policy();
        Approval::from_entries(policy.allow.canonical(), policy.block.canonical())
    }

    fn from_entries(mut allow: Vec<String>, mut block: Vec<String>) -> Approval {
        for v in [&mut allow, &mut block] {
            v.sort();
            v.dedup();
        }
        Approval { digest: digest_of(&allow, &block), allow, block }
    }

    /// True when the digest is the one of its entries: a record edited or
    /// cut short counts as no approval.
    pub fn holds(&self) -> bool {
        self.digest == digest_of(&self.allow, &self.block)
    }
}

fn digest_of(allow: &[String], block: &[String]) -> String {
    let mut hash = Sha256::new();
    for (field, entries) in [("allow", allow), ("block", block)] {
        hash.update(field.as_bytes());
        hash.update([0]);
        for e in entries {
            hash.update(e.as_bytes());
            hash.update([0]);
        }
        hash.update([1]);
    }
    format!("sha256:{}", hex::encode(hash.finalize()))
}

/// How the policy a choice resolves to now stands against its approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Never approved here (or the record does not hold): everything it
    /// allows is new.
    Never,
    /// The approved policy, entry for entry.
    Same,
    /// Narrower only: entries allowed before and no longer, blocks added.
    Narrower,
    /// Wider: an entry allowed that was not, or a block dropped.
    Wider,
}

/// How `now` stands against `before`, compared as sets of canonical entries.
pub fn standing(before: Option<&Approval>, now: &Approval) -> Standing {
    let Some(before) = before.filter(|b| b.holds()) else { return Standing::Never };
    let set = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>();
    let (old_allow, new_allow, old_block, new_block) = (set(&before.allow), set(&now.allow), set(&before.block), set(&now.block));
    if !new_allow.is_subset(&old_allow) || !old_block.is_subset(&new_block) {
        Standing::Wider
    } else if new_allow == old_allow && new_block == old_block {
        Standing::Same
    } else {
        Standing::Narrower
    }
}

/// Approvals by gateway, project, then profile name.
type TrustFile = BTreeMap<String, BTreeMap<String, BTreeMap<String, Approval>>>;

/// What a project says about its network, read for one gateway.
#[derive(Debug, Clone)]
pub struct Project {
    /// The project's key in the approvals ([`project_key`]).
    pub key: String,
    /// The profile its `sandbox.json` names.
    pub named: Option<String>,
    /// Its own profiles (by name, without `project:`); the reason when its
    /// file does not read, which refuses only a choice naming one of them.
    pub profiles: Result<BTreeMap<String, ProfileDocument>, String>,
    /// The developer's approvals for it on this gateway, by profile name; the
    /// reason when their file does not read, which refuses only a choice
    /// needing one.
    pub approvals: Result<BTreeMap<String, Approval>, String>,
}

impl Default for Project {
    /// A project naming nothing and holding no profile.
    fn default() -> Project {
        Project { key: String::new(), named: None, profiles: Ok(BTreeMap::new()), approvals: Ok(BTreeMap::new()) }
    }
}

impl Project {
    /// Read the project at `root` for the gateway `host_key`: `sandbox.json`'s
    /// `network` when `choice` (a file that does not read is an error, as a
    /// run reads it; a run naming its profile with `--network` does not read
    /// it), the project's profiles and the developer's approvals.
    pub fn load(root: &Path, host_key: &str, choice: bool) -> Result<Project> {
        Project::load_with(root, host_key, &trust_path()?, choice)
    }

    /// [`Project::load`], the approvals read from `trust`.
    pub(super) fn load_with(root: &Path, host_key: &str, trust: &Path, choice: bool) -> Result<Project> {
        let key = project_key(root);
        let approvals = read_trust_at(trust)
            .map(|mut t| t.remove(host_key).and_then(|mut p| p.remove(&key)).unwrap_or_default())
            .map_err(|e| format!("{e:#}"));
        Ok(Project {
            named: if choice { sandbox_network(root)? } else { None },
            profiles: read_profiles(root).map_err(|e| format!("{e:#}")),
            approvals,
            key,
        })
    }

    /// The approval recorded for `resolved`'s name, if any.
    pub fn approval_of(&self, resolved: &Resolved) -> Option<&Approval> {
        self.approvals.as_ref().ok()?.get(&resolved.address())
    }

    /// Refuse `resolved`, which `source` names, when it is wider than you
    /// approved it for this project — never approved, an entry allowed or a
    /// block dropped since — saying what is new and how to approve it. A
    /// policy only narrower is applied: its note is returned, the approval
    /// left as it was.
    pub fn require_approval(&self, resolved: &Resolved, source: &str) -> Result<Option<String>> {
        let name = resolved.address();
        let approvals = self.approvals.as_ref().map_err(|e| anyhow::anyhow!("{e} — the approval of '{name}' cannot be read"))?;
        let now = Approval::of(resolved);
        let before = approvals.get(&name);
        let approve = format!(
            "Read it (`ssai network show {name}`), then approve it with `ssai network trust {name} --digest {}` or run \
             with `--trust-network` — or pick another with `--network`",
            now.digest
        );
        match standing(before, &now) {
            Standing::Same => Ok(None),
            Standing::Narrower => Ok(Some(format!(
                "the network profile '{name}' is narrower than you approved it for {}:\n{}",
                self.key,
                diff(before.unwrap_or(&now), &now).trim_end()
            ))),
            Standing::Wider => bail!(
                "{source} names the network profile '{name}', which allows more than you approved for {}:\n{}{approve}",
                self.key,
                diff(before.unwrap_or(&now), &now)
            ),
            Standing::Never => bail!(
                "{source} names the network profile '{name}', which you have not approved for {}:\n{}{approve}",
                self.key,
                listing(&now)
            ),
        }
    }
}

/// What `approval` allows and blocks, one line per entry.
pub fn listing(approval: &Approval) -> String {
    let mut out = String::new();
    for (what, entries) in [("allows", &approval.allow), ("blocks", &approval.block)] {
        for e in entries {
            out.push_str(&format!("  {what} {e}\n"));
        }
    }
    if approval.allow.is_empty() {
        out.push_str("  allows nothing but the gateway\n");
    }
    out
}

/// What changed from `before` to `after`, one `+`/`-` line per entry.
pub fn diff(before: &Approval, after: &Approval) -> String {
    let mut out = String::new();
    for (what, old, new) in [("allows", &before.allow, &after.allow), ("blocks", &before.block, &after.block)] {
        for e in new.iter().filter(|e| !old.contains(e)) {
            out.push_str(&format!("  + {what} {e}\n"));
        }
        for e in old.iter().filter(|e| !new.contains(e)) {
            out.push_str(&format!("  - {what} {e}\n"));
        }
    }
    if out.is_empty() {
        out.push_str("  (the same entries)\n");
    }
    out
}

/// The key a folder's approvals are kept under: its repository's main
/// worktree (`git rev-parse --git-common-dir`, without its `.git`) joined
/// with the folder's path inside its worktree (`--show-prefix`), so a linked
/// worktree's same folder shares it and two folders of one repository (a
/// monorepo's projects) do not; the folder, spelled real, outside git or when
/// git cannot say.
pub fn project_key(root: &Path) -> String {
    let real = dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    in_repository(&real).unwrap_or(real).display().to_string()
}

fn in_repository(root: &Path) -> Option<PathBuf> {
    // No `.git` above: no git is started (a stub git would offer to install
    // itself).
    if !root.ancestors().any(|d| d.join(".git").exists()) {
        return None;
    }
    let out = crate::state::git_in(root).args(["rev-parse", "--git-common-dir", "--show-prefix"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let said = String::from_utf8_lossy(&out.stdout);
    let mut lines = said.lines();
    let common = dunce::canonicalize(root.join(lines.next()?)).ok()?;
    let prefix = lines.next().unwrap_or("").trim_end_matches('/');
    let main = match common.file_name() {
        Some(n) if n == ".git" => common.parent()?.to_path_buf(),
        _ => common,
    };
    Some(if prefix.is_empty() { main } else { prefix.split('/').fold(main, |p, c| p.join(c)) })
}

/// The network profile the project's `sandbox.json` names, if any; none
/// without the file.
pub fn sandbox_network(root: &Path) -> Result<Option<String>> {
    Ok(project_sandbox(root)?.network)
}

/// The keys of the project's `sandbox.json` that every tier reads; all
/// unset without the file. The container sandbox reads the rest.
#[derive(Debug, Default, PartialEq)]
pub struct ProjectSandbox {
    /// `network`: the profile the project names.
    pub network: Option<String>,
    /// `forward`: the ports the project's servers are opened on.
    pub forward: Vec<u16>,
    /// `image` or `devcontainer` is set: the project declares a container.
    pub declares_container: bool,
}

/// Read [`ProjectSandbox`] from the project at `root`. A file that does not
/// read, or a `forward` port 0, refuses — as the run that reads it does.
pub fn project_sandbox(root: &Path) -> Result<ProjectSandbox> {
    #[derive(Deserialize)]
    struct File {
        sandboxes: Sandboxes,
    }
    #[derive(Deserialize)]
    struct Sandboxes {
        default: Sandbox,
    }
    #[derive(Deserialize)]
    struct Sandbox {
        network: Option<String>,
        #[serde(default)]
        forward: Vec<u16>,
        image: Option<serde::de::IgnoredAny>,
        devcontainer: Option<serde::de::IgnoredAny>,
    }
    let path = root.join(crate::sandbox::DOCKER_SANDBOX_FILE);
    match read_capped(&path)? {
        Some(text) => {
            let file: File = serde_json::from_str(&text).map_err(|e| {
                let e = anyhow::Error::new(e).context(format!("read {}", path.display()));
                match crate::sandbox::flat_sandbox_hint(&text) {
                    Some(hint) => e.context(hint),
                    None => e,
                }
            })?;
            let s = file.sandboxes.default;
            for &port in &s.forward {
                crate::sandbox::forward::check_port(port, &format!("{}: `forward`", path.display()))?;
            }
            Ok(ProjectSandbox {
                network: s.network,
                forward: s.forward,
                declares_container: s.image.is_some() || s.devcontainer.is_some(),
            })
        }
        None => Ok(ProjectSandbox::default()),
    }
}

/// The project's own profiles; none without the file.
fn read_profiles(root: &Path) -> Result<BTreeMap<String, ProfileDocument>> {
    let path = root.join(FILE);
    match read_capped(&path)? {
        Some(text) => Ok(serde_json::from_str::<ProjectFile>(&text).with_context(|| format!("read {}", path.display()))?.profiles),
        None => Ok(BTreeMap::new()),
    }
}

/// A project file's text, at most [`MAX_FILE_BYTES`]; none when absent. A
/// symlink is followed, and what it reaches must be a regular file: a FIFO
/// or a device is refused, opened without blocking and never read.
fn read_capped(path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | libc::O_NOCTTY);
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    if !file.metadata().with_context(|| format!("read {}", path.display()))?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text).with_context(|| format!("read {}", path.display()))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        bail!("{} is larger than {} bytes", path.display(), MAX_FILE_BYTES);
    }
    Ok(Some(text))
}

/// `network-trust.json`'s path.
pub fn trust_path() -> Result<PathBuf> {
    Ok(crate::state::config_dir()?.join(TRUST_FILE))
}

fn read_trust_at(path: &Path) -> Result<TrustFile> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).with_context(|| format!("read {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TrustFile::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Record `approval` of the profile `name` for `project` on the gateway
/// `host_key` in the approvals' file `path` ([`trust_path`]), replacing an
/// earlier one. A file that does not parse is said and replaced by one
/// holding this approval alone (its other approvals are asked again); one
/// that cannot be read at all refuses.
pub fn record(path: &Path, host_key: &str, project: &str, name: &str, approval: Approval) -> Result<()> {
    // Held across the read and the write, so two approvals recorded at once
    // both stay; released when dropped.
    let lock_path = path.with_extension("json.lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("open {} (an approval is recorded only outside a sandboxed run)", lock_path.display()))?;
    lock.lock().with_context(|| format!("lock {}", lock_path.display()))?;
    let mut file = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<TrustFile>(&text).unwrap_or_else(|e| {
            crate::ui::warn("", format_args!("{} does not read ({e}) — it is rewritten with this approval alone", path.display()));
            TrustFile::new()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TrustFile::new(),
        Err(e) => return Err(e).with_context(|| format!("read {} (an approval is recorded only outside a sandboxed run)", path.display())),
    };
    file.entry(host_key.to_string()).or_default().entry(project.to_string()).or_default().insert(name.to_string(), approval);
    let text = serde_json::to_vec_pretty(&file).context("serialise the approvals")?;
    crate::state::write_private(path, &text)
        .with_context(|| format!("write {} (an approval is recorded only outside a sandboxed run)", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ss-project-net-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn linked_worktrees_share_the_key_and_folders_and_clones_do_not() {
        if std::process::Command::new("git").arg("--version").output().is_err() {
            eprintln!("no git: skipped");
            return;
        }
        let d = tmp("wt");
        let main = d.join("app");
        for sub in ["svc-a", "svc-b"] {
            std::fs::create_dir_all(main.join(sub)).unwrap();
            std::fs::write(main.join(sub).join("f"), "x").unwrap();
        }
        git(&main, &["init", "-q"]);
        git(&main, &["add", "."]);
        git(&main, &["commit", "-q", "-m", "a"]);
        git(&main, &["worktree", "add", "-q", "../app-wt"]);
        git(&d, &["clone", "-q", "app", "app-clone"]);
        let real = |p: &Path| dunce::canonicalize(p).unwrap().display().to_string();
        assert_eq!(project_key(&main), real(&main));
        assert_eq!(project_key(&d.join("app-wt")), real(&main), "a linked worktree is keyed by the main one");
        // A monorepo: each folder its own key, the same in every worktree.
        let a = project_key(&main.join("svc-a"));
        assert_eq!(a, real(&main.join("svc-a")));
        assert_ne!(a, project_key(&main.join("svc-b")), "two folders of one repository do not share");
        assert_eq!(project_key(&d.join("app-wt").join("svc-a")), a, "the same folder of a linked worktree does");
        assert_eq!(project_key(&d.join("app-clone")), real(&d.join("app-clone")), "another clone asks again");
        let plain = d.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        // Outside git (the temp dir has no `.git` above it), its root.
        if !plain.ancestors().skip(1).any(|a| a.join(".git").exists()) {
            assert_eq!(project_key(&plain), real(&plain));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_keys_every_tier_reads_forward_ports_and_whether_a_container_is_declared() {
        let d = tmp("keys");
        std::fs::create_dir_all(d.join(".streamscopeai")).unwrap();
        assert_eq!(project_sandbox(&d).unwrap(), ProjectSandbox::default(), "no file");
        let write = |entry: &str| std::fs::write(d.join(".streamscopeai/sandbox.json"), format!(r#"{{"sandboxes": {{"default": {entry}}}}}"#)).unwrap();
        write(r#"{"forward": [5173, 8000]}"#);
        let p = project_sandbox(&d).unwrap();
        assert_eq!((p.forward, p.declares_container), (vec![5173, 8000], false), "forward alone declares no container");
        write(r#"{"image": "a"}"#);
        assert!(project_sandbox(&d).unwrap().declares_container);
        write(r#"{"devcontainer": ".devcontainer/devcontainer.json", "network": "gateway"}"#);
        let p = project_sandbox(&d).unwrap();
        assert!(p.declares_container && p.forward.is_empty() && p.network.as_deref() == Some("gateway"));
        for bad in [r#"{"forward": [0]}"#, r#"{"forward": [65536]}"#, r#"{"forward": ["5173"]}"#, r#"{"forward": 5173}"#] {
            write(bad);
            assert!(project_sandbox(&d).is_err(), "{bad}");
        }
        write(r#"{"forward": [1, 65535]}"#);
        assert_eq!(project_sandbox(&d).unwrap().forward, vec![1, 65535], "both ends of the range are ports");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_project_reads_its_sandbox_choice_and_profiles_and_a_bad_file_is_kept_as_its_reason() {
        let d = tmp("files");
        std::fs::create_dir_all(d.join(".streamscopeai")).unwrap();
        assert_eq!(sandbox_network(&d).unwrap(), None, "no file");
        std::fs::write(d.join(".streamscopeai/sandbox.json"), r#"{"sandboxes": {"default": {"image": "a", "network": "project:dev"}}}"#).unwrap();
        assert_eq!(sandbox_network(&d).unwrap().as_deref(), Some("project:dev"));
        std::fs::write(d.join(FILE), r#"{"profiles": {"dev": {"extends": "workspace", "allow": ["a.example.org"]}}}"#).unwrap();
        assert_eq!(read_profiles(&d).unwrap().keys().collect::<Vec<_>>(), vec!["dev"]);
        std::fs::write(d.join(FILE), r#"{"profile": {}}"#).unwrap();
        assert!(read_profiles(&d).is_err(), "an unknown field");
        std::fs::write(d.join(FILE), vec![b' '; (MAX_FILE_BYTES + 1) as usize]).unwrap();
        assert!(format!("{:#}", read_profiles(&d).unwrap_err()).contains("larger than"));
        std::fs::write(d.join(".streamscopeai/sandbox.json"), "{").unwrap();
        assert!(sandbox_network(&d).is_err(), "a sandbox.json that does not read refuses, as a run reads it");
        // The flat form is told the form that holds it.
        std::fs::write(d.join(".streamscopeai/sandbox.json"), r#"{"image": "node"}"#).unwrap();
        let err = format!("{:#}", sandbox_network(&d).unwrap_err());
        assert!(err.contains(r#"holds named sandboxes: {"sandboxes": {"default": {"image": "node"}}}"#), "{err}");
        // A run naming its profile (`--network`) does not read it: the rest still reads.
        assert!(Project::load_with(&d, "h", &d.join("trust.json"), true).is_err(), "the positive control");
        let p = Project::load_with(&d, "h", &d.join("trust.json"), false).unwrap();
        assert_eq!(p.named, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_approval_is_recorded_per_gateway_project_and_profile() {
        let d = tmp("trust");
        let path = d.join(TRUST_FILE);
        let a = Approval { digest: "sha256:1".into(), allow: vec!["a".into()], block: vec![] };
        let b = Approval { digest: "sha256:2".into(), allow: vec![], block: vec!["b".into()] };
        record(&path, "https://gw#x", "/p", "project:dev", a.clone()).unwrap();
        record(&path, "https://gw#x", "/p", "workspace", b.clone()).unwrap();
        record(&path, "https://gw#y", "/p", "project:dev", b.clone()).unwrap();
        let file = read_trust_at(&path).unwrap();
        assert_eq!(file["https://gw#x"]["/p"]["project:dev"], a, "another gateway's approval leaves it");
        assert_eq!(file["https://gw#x"]["/p"]["workspace"], b);
        assert_eq!(file["https://gw#y"]["/p"]["project:dev"], b);
        record(&path, "https://gw#x", "/p", "project:dev", b.clone()).unwrap();
        assert_eq!(read_trust_at(&path).unwrap()["https://gw#x"]["/p"]["project:dev"], b, "replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_an_entry_allowed_anew_or_a_block_dropped_is_wider() {
        let at = |allow: &[&str], block: &[&str]| {
            Approval::from_entries(allow.iter().map(|s| s.to_string()).collect(), block.iter().map(|s| s.to_string()).collect())
        };
        let approved = at(&["a", "b"], &["x"]);
        assert_eq!(standing(None, &approved), Standing::Never);
        assert_eq!(standing(Some(&approved), &at(&["b", "a", "a"], &["x"])), Standing::Same, "order and duplicates aside");
        assert_eq!(standing(Some(&approved), &at(&["a"], &["x"])), Standing::Narrower, "an allow removed");
        assert_eq!(standing(Some(&approved), &at(&["a", "b"], &["x", "y"])), Standing::Narrower, "a block added");
        assert_eq!(standing(Some(&approved), &at(&["a", "b", "c"], &["x"])), Standing::Wider, "an allow added");
        assert_eq!(standing(Some(&approved), &at(&["a", "b"], &[])), Standing::Wider, "a block dropped");
        assert_eq!(standing(Some(&approved), &at(&["a", "c"], &["x", "y"])), Standing::Wider, "one swapped for another");
        // A record whose digest is not its entries' is no approval.
        let mut edited = approved.clone();
        edited.allow.push("c".into());
        assert_eq!(standing(Some(&edited), &at(&["a", "b", "c"], &["x"])), Standing::Never);
    }

    #[test]
    fn a_record_a_later_ssai_wrote_reads_and_a_corrupt_file_is_rewritten_by_the_next_approval() {
        let d = tmp("compat");
        let path = d.join(TRUST_FILE);
        let a = Approval::from_entries(vec!["a".into()], vec![]);
        let later = serde_json::json!({"https://gw": {"/p": {"project:dev": {
            "digest": a.digest, "allow": ["a"], "block": [], "approved_at": "2027-01-01"}}}});
        std::fs::write(&path, later.to_string()).unwrap();
        assert_eq!(read_trust_at(&path).unwrap()["https://gw"]["/p"]["project:dev"], a, "an unknown field is left aside");
        std::fs::write(&path, "{ not json").unwrap();
        assert!(read_trust_at(&path).is_err(), "a run refuses on it");
        record(&path, "https://gw", "/p", "project:dev", a.clone()).unwrap();
        assert_eq!(read_trust_at(&path).unwrap()["https://gw"]["/p"]["project:dev"], a, "rewritten with the new record");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_project_file_that_is_not_a_regular_file_is_refused_and_a_symlink_to_one_is_read() {
        let d = tmp("fifo");
        std::fs::create_dir_all(d.join(".streamscopeai")).unwrap();
        let fifo = d.join(FILE);
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = format!("{:#}", read_profiles(&d).unwrap_err());
        assert!(err.contains("not a regular file"), "{err}");
        std::fs::remove_file(&fifo).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &fifo).unwrap();
        assert!(format!("{:#}", read_profiles(&d).unwrap_err()).contains("not a regular file"), "a device, through a symlink");
        std::fs::remove_file(&fifo).unwrap();
        // The positive control: a symlink to a regular file is read.
        std::fs::write(d.join("real.json"), r#"{"profiles": {"dev": {}}}"#).unwrap();
        std::os::unix::fs::symlink(d.join("real.json"), &fifo).unwrap();
        assert_eq!(read_profiles(&d).unwrap().keys().collect::<Vec<_>>(), vec!["dev"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_diff_names_each_entry_added_and_removed() {
        let before = Approval { digest: String::new(), allow: vec!["a".into(), "b".into()], block: vec!["x".into()] };
        let after = Approval { digest: String::new(), allow: vec!["b".into(), "c".into()], block: vec![] };
        assert_eq!(diff(&before, &after), "  + allows c\n  - allows a\n  - blocks x\n");
        assert_eq!(diff(&before, &before), "  (the same entries)\n");
    }
}
