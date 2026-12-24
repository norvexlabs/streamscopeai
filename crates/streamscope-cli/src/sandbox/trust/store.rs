//! What the developer themselves trusts: skills by name and hash, local MCP
//! servers by the launch they looked at (`ssai skills trust`, `ssai mcp
//! trust`). Kept in `launch-trust.json` in the CLI's configuration folder,
//! beside `network-trust.json`, which no sandboxed run is granted:
//!
//! ```json
//! { "skills": { "pdf": ["sha256:…"] },
//!   "servers": { "": { "docs": ["sha256:…"] },
//!                "/home/dev/src/app": { "db": ["sha256:…"] } } }
//! ```
//!
//! A skill is its content, the same everywhere. A server is trusted where its
//! entry is: `""` for the developer's own configuration, else the project
//! whose file holds it ([`crate::commands::project_network::project_key`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The file, in the configuration folder.
pub const FILE: &str = "launch-trust.json";

/// The scope of a server of the developer's own configuration.
const OWN: &str = "";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnTrust {
    /// Name → the hashes trusted.
    #[serde(default)]
    skills: BTreeMap<String, BTreeSet<String>>,
    /// Scope → name → the launches trusted.
    #[serde(default)]
    servers: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

/// How a thing found stands with the developer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Trusted,
    /// Trusted under this name with another content.
    Changed,
    Never,
}

fn standing(trusted: Option<&BTreeSet<String>>, now: &str) -> Standing {
    match trusted {
        Some(known) if known.contains(now) => Standing::Trusted,
        Some(_) => Standing::Changed,
        None => Standing::Never,
    }
}

impl OwnTrust {
    pub fn skill(&self, name: &str, hash: &str) -> Standing {
        standing(self.skills.get(name), hash)
    }

    /// `project`: the key of the project whose file holds the entry.
    pub fn server(&self, project: Option<&str>, name: &str, fingerprint: &str) -> Standing {
        standing(self.servers.get(project.unwrap_or(OWN)).and_then(|s| s.get(name)), fingerprint)
    }

    pub fn trust_skill(&mut self, name: &str, hash: &str) {
        self.skills.entry(name.to_string()).or_default().insert(hash.to_string());
    }

    pub fn trust_server(&mut self, project: Option<&str>, name: &str, fingerprint: &str) {
        let scope = self.servers.entry(project.unwrap_or(OWN).to_string()).or_default();
        scope.entry(name.to_string()).or_default().insert(fingerprint.to_string());
    }

    /// What a run of the project `key` needs of it: a container is given no
    /// other project's.
    pub fn for_project(&self, key: &str) -> OwnTrust {
        let servers = self.servers.iter().filter(|(scope, _)| *scope == OWN || *scope == key);
        OwnTrust { skills: self.skills.clone(), servers: servers.map(|(k, v)| (k.clone(), v.clone())).collect() }
    }
}

/// `launch-trust.json`'s path.
pub fn path() -> Result<PathBuf> {
    Ok(crate::state::config_dir()?.join(FILE))
}

/// The developer's trust recorded in `path` ([`path`]); none without the file.
pub fn read(path: &Path) -> Result<OwnTrust> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("read {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(OwnTrust::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Add to the trust recorded in `path`. A file that does not parse is said and
/// replaced by one holding this alone (the rest is asked again); one that
/// cannot be read at all refuses.
pub fn record(path: &Path, add: impl FnOnce(&mut OwnTrust)) -> Result<()> {
    // Held across the read and the write, so two trusts recorded at once
    // both stay.
    let _held = crate::state::lock_beside(path).context("trust is recorded only outside a sandboxed run")?;
    let mut trust = match read(path) {
        Err(e) if e.is::<serde_json::Error>() => {
            crate::ui::warn("", format_args!("{} does not read ({:#}) — it is rewritten with this alone", path.display(), e.root_cause()));
            OwnTrust::default()
        }
        other => other?,
    };
    add(&mut trust);
    crate::state::write_private(path, &serde_json::to_vec_pretty(&trust)?)
        .with_context(|| format!("write {} (trust is recorded only outside a sandboxed run)", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ss-launch-trust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join(FILE)
    }

    #[test]
    fn what_is_trusted_is_read_back_for_its_name_content_and_project_alone() {
        let path = file("round");
        assert_eq!(read(&path).unwrap(), OwnTrust::default());
        record(&path, |t| t.trust_skill("pdf", "h1")).unwrap();
        record(&path, |t| t.trust_server(None, "docs", "f1")).unwrap();
        record(&path, |t| t.trust_server(Some("/p"), "db", "f2")).unwrap();
        let t = read(&path).unwrap();
        assert_eq!(t.skill("pdf", "h1"), Standing::Trusted);
        assert_eq!(t.skill("pdf", "h2"), Standing::Changed);
        assert_eq!(t.skill("other", "h1"), Standing::Never);
        assert_eq!(t.server(None, "docs", "f1"), Standing::Trusted);
        assert_eq!(t.server(None, "docs", "f2"), Standing::Changed);
        assert_eq!(t.server(Some("/p"), "docs", "f1"), Standing::Never, "a project's entry is another one");
        assert_eq!(t.server(Some("/p"), "db", "f2"), Standing::Trusted);
        assert_eq!(t.server(Some("/q"), "db", "f2"), Standing::Never);
        let of_q = t.for_project("/q");
        assert_eq!(of_q.server(None, "docs", "f1"), Standing::Trusted);
        assert_eq!(of_q.server(Some("/p"), "db", "f2"), Standing::Never);
        assert_eq!(of_q.skill("pdf", "h1"), Standing::Trusted);
    }

    #[test]
    fn a_damaged_file_is_an_error_to_read_and_is_replaced_by_the_next_trust() {
        let path = file("damaged");
        record(&path, |t| t.trust_skill("pdf", "h1")).unwrap();
        std::fs::write(&path, "{ not json").unwrap();
        assert!(read(&path).is_err());
        record(&path, |t| t.trust_skill("b", "h2")).unwrap();
        let t = read(&path).unwrap();
        assert_eq!((t.skill("b", "h2"), t.skill("pdf", "h1")), (Standing::Trusted, Standing::Never));
        // One that cannot be read at all is left alone.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(record(&path, |t| t.trust_skill("c", "h3")).is_err());
        assert!(path.is_dir());
    }

    #[test]
    fn trusts_recorded_at_once_all_stay() {
        let path = file("race");
        std::thread::scope(|s| {
            for i in 0..8 {
                let path = &path;
                s.spawn(move || record(path, |t| t.trust_skill(&format!("s{i}"), "h")).unwrap());
            }
        });
        let t = read(&path).unwrap();
        assert!((0..8).all(|i| t.skill(&format!("s{i}"), "h") == Standing::Trusted));
    }

    #[test]
    fn it_is_beside_the_network_approvals() {
        assert_eq!(super::path().unwrap().parent(), crate::commands::project_network::trust_path().unwrap().parent());
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_the_developers_alone() {
        use std::os::unix::fs::PermissionsExt;
        let path = file("mode");
        record(&path, |t| t.trust_skill("a", "h")).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
