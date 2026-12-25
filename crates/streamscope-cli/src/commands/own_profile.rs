//! What `ssai run` says to the administrator about a network profile of the
//! developer's own: its name and what it opens beyond the workspace's, once,
//! and again when that changes. The developer is told each time, before the
//! tool starts, and the run waits for no answer.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::api::ApiClient;
use crate::sandbox::trust::plain;
use streamscope_client_templates::network_profile::MAX_REPORTED;

const TIMEOUT: Duration = Duration::from_secs(10);

/// The most destinations named to the developer in one line.
const NAMED: usize = 5;

/// A profile to report.
#[derive(Debug, Clone, PartialEq)]
pub struct OwnProfile {
    pub host_key: String,
    pub workspace_id: uuid::Uuid,
    pub name: String,
    /// What it opens and the workspace's does not, in canonical form.
    pub opens: Vec<String>,
}

/// What was reported: by gateway and workspace, then by name.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Reported(BTreeMap<String, BTreeMap<String, Vec<String>>>);

impl Reported {
    fn path() -> Result<PathBuf> {
        Ok(crate::state::config_dir()?.join("reported-network-profiles.json"))
    }

    /// A file that is absent or does not read holds nothing: a report too many
    /// is better than one missed.
    fn load(path: &std::path::Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn key(p: &OwnProfile) -> String {
        format!("{} {}", p.host_key, p.workspace_id)
    }

    fn holds(&self, p: &OwnProfile) -> bool {
        self.0.get(&Self::key(p)).and_then(|w| w.get(&p.name)) == Some(&p.opens)
    }

    fn add(&mut self, p: &OwnProfile) {
        self.0.entry(Self::key(p)).or_default().insert(p.name.clone(), p.opens.clone());
    }
}

/// `profile` when the gateway was not told of it as it is now.
pub fn changed(profile: OwnProfile) -> Option<OwnProfile> {
    let path = Reported::path().ok()?;
    (!profile.opens.is_empty() && !Reported::load(&path).holds(&profile)).then_some(profile)
}

/// What the developer reads before the tool starts.
pub fn told(p: &OwnProfile) -> String {
    let shown: Vec<String> = p.opens.iter().take(NAMED).map(|d| plain(d)).collect();
    let more = p.opens.len() - shown.len();
    let more = if more == 0 { String::new() } else { format!(" and {more} more") };
    format!(
        "your administrator is told that you use your network profile '{}', which opens more than the workspace's: {}{more}",
        plain(&p.name),
        shown.join(", ")
    )
}

/// Report it, and remember that it was. One that fails is sent again by the
/// next run.
pub async fn report(api: &ApiClient, p: &OwnProfile) -> Result<()> {
    let (named, more) = p.opens.split_at(p.opens.len().min(MAX_REPORTED));
    tokio::time::timeout(TIMEOUT, api.report_network_profile(p.workspace_id, &p.name, named, more.len()))
        .await
        .context("the gateway did not answer")??;
    let path = Reported::path()?;
    let _lock = crate::state::lock_beside(&path)?;
    let mut all = Reported::load(&path);
    all.add(p);
    crate::state::write_private(&path, &serde_json::to_vec_pretty(&all)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, opens: &[&str]) -> OwnProfile {
        OwnProfile {
            host_key: "https://ai.example.com#acme".into(),
            workspace_id: uuid::Uuid::nil(),
            name: name.into(),
            opens: opens.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_profile_is_new_again_when_what_it_opens_changes() {
        let mut all = Reported::default();
        let dev = profile("dev", &["a.example"]);
        assert!(!all.holds(&dev));
        all.add(&dev);
        assert!(all.holds(&dev));
        assert!(!all.holds(&profile("dev", &["a.example", "b.example"])));
        assert!(!all.holds(&profile("other", &["a.example"])));
        assert!(!all.holds(&OwnProfile { workspace_id: uuid::Uuid::max(), ..dev.clone() }));
        // Another profile beside it does not make the first one new.
        all.add(&profile("other", &["c.example"]));
        assert!(all.holds(&dev));
    }

    #[test]
    fn the_developer_reads_the_name_and_what_it_opens() {
        let said = told(&profile("dev\u{1b}[2J", &["a", "b", "c", "d", "e", "f"]));
        assert!(said.contains("'dev\\u{1b}[2J'") && said.ends_with("a, b, c, d, e and 1 more"), "{said}");
    }
}
