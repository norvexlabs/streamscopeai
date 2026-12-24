//! The skills `ssai` itself writes on this computer: those the workspace
//! installs for everyone (`ssai sync`), and the approved ones the developer
//! adds (`ssai skills add`).
//!
//! Each is written to the shared skills folder, and copied to Claude Code's
//! own, which does not read the shared one. What was written is recorded in
//! `installed-skills.json` in the CLI's configuration folder, which no
//! sandboxed run can write. A folder that was there first is never touched:
//! only what the record names is replaced or removed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use streamscope_client_templates::skill::{self, SkillFiles};
use streamscope_client_templates::trust::{skill_hash, ApprovedSkill, BlockedSkill, SkillTrust};

use crate::api::ApiClient;
use crate::sandbox::trust::{folder_files, folder_hash, plain};

const FILE: &str = "installed-skills.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// What the developer added, by [`source`].
    #[serde(default)]
    added: BTreeMap<String, BTreeSet<String>>,
    /// What was written, by the skill's name.
    #[serde(default)]
    written: BTreeMap<String, Written>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Written {
    hash: String,
    /// The workspaces that want it, by [`source`], and the records of set-up
    /// tools ([`crate::state::Paths::manifest`]) that name each: the last
    /// workspace to give it up removes it, and one no record names any more
    /// has given it up.
    by: BTreeMap<String, BTreeSet<PathBuf>>,
    places: BTreeSet<PathBuf>,
}

/// The workspace a set-up is of.
pub struct SetUp<'a> {
    pub gateway: &'a str,
    pub workspace: uuid::Uuid,
    /// The records of set-up tools that name it, or may.
    pub manifests: Vec<PathBuf>,
}

/// Whether the record `manifest` still has a tool set up for `source`. One
/// that cannot be read is taken to: nothing is removed on a guess.
fn still_set_up(manifest: &Path, wanted: &str) -> bool {
    match std::fs::read(manifest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
        Ok(bytes) => serde_json::from_slice::<crate::state::Manifest>(&bytes).map_or(true, |m| {
            m.hosts.iter().any(|(gateway, ws)| !ws.clients.is_empty() && ws.workspace_id.is_some_and(|w| source(gateway, w) == wanted))
        }),
    }
}

/// Give up, in the name of each workspace no tool is set up for any more,
/// what it installed here. Returns what to say.
fn release_gone(record: &mut Record) -> Result<Vec<String>> {
    let gone: BTreeSet<String> = record
        .written
        .values()
        .flat_map(|w| &w.by)
        .filter(|(source, records)| !records.iter().any(|m| still_set_up(m, source)))
        .map(|(source, _)| source.clone())
        .collect();
    let mut said = Vec::new();
    for source in gone {
        let names: Vec<String> = record.written.iter().filter(|(_, w)| w.by.contains_key(&source)).map(|(n, _)| n.clone()).collect();
        for name in names {
            give_up(record, &source, &name, "no tool is set up here for the workspace that gave it", &mut said)?;
        }
        record.added.remove(&source);
    }
    Ok(said)
}

/// [`release_gone`], after a command that forgets or puts back a set-up.
pub fn release() {
    let done = (|| -> Result<Vec<String>> {
        let path = crate::state::config_dir()?.join(FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let _held = crate::state::lock_beside(&path)?;
        let mut record = read(&path)?;
        let said = release_gone(&mut record);
        save(&path, &record)?;
        said
    })();
    match done {
        Ok(said) => said.iter().for_each(|line| println!("{line}")),
        Err(e) => crate::ui::warn("", format_args!("the skills ssai installed could not all be brought up to date ({e:#}) — run ssai sync")),
    }
}

/// The skills other workspaces of the same organisation installed on this
/// computer: its administrators approved them, and every tool here reads the
/// folder they are in, whichever workspace it runs for.
pub fn approved_elsewhere(gateway: &str, workspace: uuid::Uuid) -> Vec<ApprovedSkill> {
    let record = crate::state::config_dir().and_then(|dir| read(&dir.join(FILE))).unwrap_or_default();
    of_others(&record, gateway, &source(gateway, workspace))
}

fn of_others(record: &Record, gateway: &str, own: &str) -> Vec<ApprovedSkill> {
    let same_gateway = |s: &String| s != own && s.rsplit_once(' ').is_some_and(|(g, _)| g == gateway);
    let given = |w: &Written| w.by.iter().any(|(s, records)| same_gateway(s) && records.iter().any(|m| still_set_up(m, s)));
    record.written.iter().filter(|(_, w)| given(w)).map(|(name, w)| ApprovedSkill { name: name.clone(), hash: w.hash.clone(), installed: false }).collect()
}

/// A workspace of a gateway, as the record names it.
fn source(gateway: &str, workspace: uuid::Uuid) -> String {
    format!("{gateway} {workspace}")
}

fn read(path: &Path) -> Result<Record> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("read {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn save(path: &Path, record: &Record) -> Result<()> {
    crate::state::write_private(path, &serde_json::to_vec_pretty(record)?).with_context(|| format!("write {}", path.display()))
}

/// The folders skills are written to: the shared one, and Claude Code's where
/// it is used.
fn folders() -> Result<Vec<PathBuf>> {
    let home = crate::state::home_dir().context("find the home folder")?;
    let claude = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()).map_or_else(|| home.join(".claude"), PathBuf::from);
    let mut all = vec![home.join(".agents").join("skills")];
    all.extend(claude.is_dir().then(|| claude.join("skills")));
    Ok(all)
}

/// What stands at a skill's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum There {
    Nothing,
    /// The very files wanted.
    Same,
    /// Written by `ssai`: another version, or edited since.
    Ours,
    /// Somebody else's.
    Foreign,
}

fn there(place: &Path, hash: &str, ours: bool) -> There {
    match std::fs::symlink_metadata(place) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => There::Nothing,
        Ok(m) if m.is_dir() && folder_hash(place).as_deref() == Ok(hash) => There::Same,
        // A link in its place is not what was written.
        Ok(m) if m.is_dir() && ours => There::Ours,
        _ => There::Foreign,
    }
}

fn is_blocked(trust: &SkillTrust, a: &ApprovedSkill) -> bool {
    trust.blocked.iter().any(|b| match b {
        BlockedSkill::Name(name) => a.name.eq_ignore_ascii_case(name),
        BlockedSkill::Hash(hash) => a.hash == *hash,
    })
}

/// The approved skills to have here, but those blocked.
fn wanted<'a>(record: &Record, source: &str, trust: &'a SkillTrust) -> Vec<&'a ApprovedSkill> {
    let added = record.added.get(source);
    trust
        .approved
        .iter()
        // The name becomes a folder's: checked here too, whatever the gateway says.
        .filter(|a| skill::is_skill_name(&a.name) && !is_blocked(trust, a))
        .filter(|a| a.installed || added.is_some_and(|names| names.contains(&a.name)))
        .collect()
}

/// Bring the skills of `workspace` up to date: write what is missing or
/// changed, remove what it no longer gives.
pub async fn deliver(api: &ApiClient, setup: &SetUp<'_>) -> Result<()> {
    let trust = api.client_access(setup.workspace).await?.skills;
    deliver_trusted(api, setup, &trust).await
}

/// [`deliver`], where the workspace just answered `trust`.
pub async fn deliver_trusted(api: &ApiClient, setup: &SetUp<'_>, trust: &SkillTrust) -> Result<()> {
    let SetUp { gateway, workspace, manifests } = setup;
    let (gateway, workspace) = (*gateway, *workspace);
    let path = crate::state::config_dir()?.join(FILE);
    let source = source(gateway, workspace);
    let before = read(&path)?;
    if wanted(&before, &source, trust).is_empty() && before.written.is_empty() {
        return Ok(());
    }
    let folders = folders()?;
    // Fetched before the lock is taken, and only what has to be written.
    let mut files = BTreeMap::new();
    for a in wanted(&before, &source, trust) {
        let ours = |place: &PathBuf| before.written.get(&a.name).is_some_and(|w| w.places.contains(place));
        let missing = folders.iter().map(|f| f.join(&a.name)).any(|p| matches!(there(&p, &a.hash, ours(&p)), There::Nothing | There::Ours));
        if missing {
            let got = skill::unpack(&api.approved_skill(workspace, &a.hash).await?).map_err(|e| anyhow::anyhow!("the skill {}: {e}", a.name))?;
            if skill_hash(&got).ok().as_deref() != Some(a.hash.as_str()) {
                bail!("the gateway sent other files for the skill {} than the approved ones: nothing was written", a.name);
            }
            files.insert(a.hash.clone(), got);
        }
    }
    let _held = crate::state::lock_beside(&path)?;
    let mut record = read(&path)?;
    // Another set-up of the same workspace may be the only one left to name it.
    record.written.values_mut().filter_map(|w| w.by.get_mut(&source)).for_each(|records| records.extend(manifests.iter().cloned()));
    // Wanted here before the gone ones give up theirs: what both have stays.
    claim(&mut record, &source, manifests, trust);
    let lines = release_gone(&mut record).and_then(|mut said| {
        said.extend(apply(&mut record, &source, manifests, trust, &folders, &files)?);
        Ok(said)
    });
    // Saved whatever failed: it says what is on the disk.
    save(&path, &record)?;
    for line in lines? {
        println!("{line}");
    }
    Ok(())
}

/// Name `source` for each skill it wants that is written already.
fn claim(record: &mut Record, source: &str, manifests: &[PathBuf], trust: &SkillTrust) {
    for a in wanted(record, source, trust) {
        if let Some(w) = record.written.get_mut(&a.name).filter(|w| w.hash == a.hash) {
            w.by.entry(source.to_string()).or_default().extend(manifests.iter().cloned());
        }
    }
}

/// Make the disk match, one skill after the other, and keep `record` true at
/// every step. Returns what to say.
fn apply(
    record: &mut Record,
    source: &str,
    manifests: &[PathBuf],
    trust: &SkillTrust,
    folders: &[PathBuf],
    files: &BTreeMap<String, SkillFiles>,
) -> Result<Vec<String>> {
    let mut said = Vec::new();
    let want: BTreeMap<&str, &ApprovedSkill> = wanted(record, source, trust).into_iter().map(|a| (a.name.as_str(), a)).collect();

    let given_up: Vec<String> =
        record.written.iter().filter(|(name, w)| w.by.contains_key(source) && !want.contains_key(name.as_str())).map(|(n, _)| n.clone()).collect();
    for name in given_up {
        give_up(record, source, &name, "no longer installed for this workspace", &mut said)?;
    }
    // What the workspace stopped approving is not added again by itself.
    if let Some(added) = record.added.get_mut(source) {
        added.retain(|name| trust.approved.iter().any(|a| a.name == *name));
    }

    for (name, a) in want {
        if let Some(w) = record.written.get_mut(name)
            && w.hash != a.hash
            && w.by.keys().any(|b| b != source)
        {
            // It wants that version no longer: the last workspace that does is
            // then free to replace it, and this one follows at its next sync.
            w.by.remove(source);
            said.push(format!("skill {name}: another of your workspaces installed another version: that one is kept"));
            continue;
        }
        let was = record.written.get(name).map(|w| w.hash.clone());
        for folder in folders {
            let place = folder.join(name);
            let ours = record.written.get(name).is_some_and(|w| w.places.contains(&place));
            let state = there(&place, &a.hash, ours);
            match state {
                There::Same if !ours => continue,
                There::Foreign => {
                    said.push(format!(
                        "skill {name}: {} was there first and is another version: it is kept. Delete it and run ssai sync to get the approved one",
                        place.display()
                    ));
                    continue;
                }
                There::Same => {}
                There::Nothing | There::Ours => {
                    // Approved since the files were fetched: the next sync has it.
                    let Some(files) = files.get(&a.hash) else { continue };
                    write(&place, files)?;
                    said.push(match state {
                        There::Ours if was.as_deref() == Some(&a.hash) => {
                            format!("skill {name}: {} had been changed: the approved files are back", place.display())
                        }
                        There::Ours => format!("skill {name}: updated in {}", place.display()),
                        _ => format!("skill {name}: installed in {}", place.display()),
                    });
                }
            }
            let w = record.written.entry(name.to_string()).or_insert_with(|| Written {
                hash: a.hash.clone(),
                by: BTreeMap::new(),
                places: BTreeSet::new(),
            });
            w.by.entry(source.to_string()).or_default().extend(manifests.iter().cloned());
            w.places.insert(place);
        }
        if let Some(w) = record.written.get_mut(name)
            && w.by.contains_key(source)
        {
            w.hash = a.hash.clone();
        }
    }
    Ok(said)
}

/// `source` no longer wants the skill `name`: the last one to want it removes
/// it. It is let go only once its folders are gone, so a removal that failed
/// is tried again.
fn give_up(record: &mut Record, source: &str, name: &str, why: &str, said: &mut Vec<String>) -> Result<()> {
    let Some(w) = record.written.get_mut(name) else { return Ok(()) };
    if w.by.keys().any(|b| b != source) {
        w.by.remove(source);
        return Ok(());
    }
    for place in w.places.clone() {
        match there(&place, &w.hash, true) {
            There::Same => {
                // Moved aside first: a removal cut short leaves no half skill.
                let aside = place.with_file_name(format!(".ssai-old-{name}"));
                if aside.exists() {
                    std::fs::remove_dir_all(&aside).with_context(|| format!("remove {}", aside.display()))?;
                }
                std::fs::rename(&place, &aside).with_context(|| format!("remove {}", place.display()))?;
                if let Err(e) = std::fs::remove_dir_all(&aside) {
                    crate::ui::warn("", format_args!("{} is left over and can be deleted ({e})", aside.display()));
                }
                said.push(format!("skill {name}: removed from {} ({why})", place.display()));
            }
            There::Nothing => {}
            There::Ours | There::Foreign => said.push(format!("skill {name}: {why}, but {} was changed: it is kept", place.display())),
        }
        w.places.remove(&place);
    }
    record.written.remove(name);
    Ok(())
}

/// Put `files` at `place`, whole or not at all.
fn write(place: &Path, files: &SkillFiles) -> Result<()> {
    let folder = place.parent().context("a skill's folder has a parent")?;
    let name = place.file_name().context("a skill's folder has a name")?.to_string_lossy();
    std::fs::create_dir_all(folder).with_context(|| format!("create {}", folder.display()))?;
    let beside = |what: &str| folder.join(format!(".ssai-{what}-{name}"));
    let (new, old) = (beside("new"), beside("old"));
    for left in [&new, &old] {
        if left.exists() {
            std::fs::remove_dir_all(left).with_context(|| format!("remove {}", left.display()))?;
        }
    }
    let written = (|| -> Result<()> {
        for (rel, bytes) in files {
            let path = rel.split('/').fold(new.clone(), |p, part| p.join(part));
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, bytes)?;
            #[cfg(unix)]
            if bytes.starts_with(b"#!") {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        if place.exists() {
            std::fs::rename(place, &old)?;
        }
        if let Err(e) = std::fs::rename(&new, place) {
            // What was there comes back.
            let _ = std::fs::rename(&old, place);
            return Err(e.into());
        }
        Ok(())
    })();
    for left in [&new, &old] {
        let _ = std::fs::remove_dir_all(left);
    }
    written.with_context(|| format!("write {}", place.display()))
}

/// The skills `ssai` wrote on this computer for `workspace` or another one of
/// its organisation ([`approved_elsewhere`]), as a run outside a container
/// reads them, each copied into `into` as it is now: a sandbox whose home is
/// not this one's is given them. Best effort: the clients run without one that
/// cannot be read, which is said.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn copies(gateway: &str, workspace: uuid::Uuid, into: &Path) -> Vec<(String, PathBuf)> {
    let record = crate::state::config_dir().and_then(|dir| read(&dir.join(FILE)));
    let record = record.unwrap_or_else(|e| {
        crate::ui::warn("", format_args!("the skills ssai installed are not given to the sandbox ({e:#})"));
        Record::default()
    });
    copies_of(&record, gateway, &source(gateway, workspace), into)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn copies_of(record: &Record, gateway: &str, source: &str, into: &Path) -> Vec<(String, PathBuf)> {
    let others: BTreeSet<String> = of_others(record, gateway, source).into_iter().map(|a| a.name).collect();
    let mut all = Vec::new();
    for (name, w) in record.written.iter().filter(|(name, w)| w.by.contains_key(source) || others.contains(*name)) {
        let Some(from) = w.places.iter().find(|p| p.is_dir()) else { continue };
        let to = into.join(name);
        match folder_files(from).map_err(anyhow::Error::msg).and_then(|files| write(&to, &files)) {
            Ok(()) => all.push((name.clone(), to)),
            Err(e) => crate::ui::warn("", format_args!("the skill {name} is not given to the sandbox ({e:#})")),
        }
    }
    all
}

/// Have the approved skill `name` here, or stop having it.
pub async fn choose(api: &ApiClient, setup: &SetUp<'_>, name: &str, have: bool) -> Result<()> {
    let SetUp { gateway, workspace, .. } = *setup;
    let trust = api.client_access(workspace).await?.skills;
    let Some(approved) = trust.approved.iter().find(|a| a.name == name) else {
        bail!("your workspace approves no skill called {:?}: `ssai skills` lists them, `ssai request skill` asks for one", plain(name));
    };
    if !skill::is_skill_name(name) {
        bail!("{name} is one file of a project, not a folder ssai can install: it is approved where it is");
    }
    if approved.installed {
        bail!("{name} is installed for everyone in your workspace: ssai sync {}", if have { "writes it" } else { "would write it again" });
    }
    if have && is_blocked(&trust, approved) {
        bail!("{name} is blocked by your administrator");
    }
    let path = crate::state::config_dir()?.join(FILE);
    {
        let _held = crate::state::lock_beside(&path)?;
        let mut record = read(&path)?;
        let added = record.added.entry(source(gateway, workspace)).or_default();
        let changed = if have { added.insert(name.to_string()) } else { added.remove(name) };
        if !changed && have {
            println!("{name} was added already: ssai sync keeps it up to date");
        }
        if !changed && !have {
            bail!("{name} was not added with ssai skills add: delete its folder yourself");
        }
        save(&path, &record)?;
    }
    deliver(api, setup).await
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk {
        dir: PathBuf,
        folders: Vec<PathBuf>,
        record: Record,
    }

    fn version(body: &str) -> (String, SkillFiles) {
        let files: SkillFiles = [
            ("SKILL.md".to_string(), format!("---\nname: pdf\ndescription: d\n---\n{body}\n").into_bytes()),
            ("scripts/run.sh".to_string(), b"#!/bin/sh\n".to_vec()),
        ]
        .into();
        (skill_hash(&files).unwrap(), files)
    }

    fn trust(hash: &str, installed: bool) -> SkillTrust {
        SkillTrust { approved: vec![ApprovedSkill { name: "pdf".into(), hash: hash.into(), installed }], ..Default::default() }
    }

    impl Disk {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ss-installed-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Disk { folders: vec![dir.join("a"), dir.join("c")], dir, record: Record::default() }
        }

        fn run(&mut self, source: &str, trust: &SkillTrust, files: &[(String, SkillFiles)]) -> String {
            let files = files.iter().cloned().collect();
            apply(&mut self.record, source, &[self.dir.join("manifest.json")], trust, &self.folders, &files).unwrap().join("\n")
        }

        fn at(&self, i: usize) -> Option<String> {
            folder_hash(&self.folders[i].join("pdf")).ok()
        }
    }

    impl Drop for Disk {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_skill_is_written_updated_restored_and_removed() {
        let mut d = Disk::new("life");
        let (one, two) = (version("one"), version("two"));
        assert!(d.run("w", &trust(&one.0, true), std::slice::from_ref(&one)).contains("installed"));
        assert_eq!((d.at(0), d.at(1)), (Some(one.0.clone()), Some(one.0.clone())));
        assert_eq!(d.run("w", &trust(&one.0, true), std::slice::from_ref(&one)), "", "nothing to do is nothing to say");
        std::fs::write(d.folders[0].join("pdf/extra.md"), "x").unwrap();
        assert!(d.run("w", &trust(&one.0, true), std::slice::from_ref(&one)).contains("are back"));
        assert_eq!(d.at(0), Some(one.0.clone()));
        assert!(d.run("w", &trust(&two.0, true), std::slice::from_ref(&two)).contains("updated"));
        assert_eq!((d.at(0), d.at(1)), (Some(two.0.clone()), Some(two.0.clone())));
        assert!(d.run("w", &SkillTrust::default(), &[]).contains("removed"));
        assert_eq!((d.at(0), d.at(1)), (None, None));
        assert!(d.record.written.is_empty());
        let left: Vec<_> = std::fs::read_dir(&d.folders[0]).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn what_was_there_first_is_never_changed_nor_removed() {
        let mut d = Disk::new("first");
        let (one, two) = (version("one"), version("mine"));
        write(&d.folders[0].join("pdf"), &two.1).unwrap();
        write(&d.folders[1].join("pdf"), &one.1).unwrap();
        assert!(d.run("w", &trust(&one.0, true), std::slice::from_ref(&one)).contains("was there first"));
        d.run("w", &SkillTrust::default(), &[]);
        assert_eq!((d.at(0), d.at(1)), (Some(two.0), Some(one.0)), "the same files too are the developer's");
    }

    #[test]
    fn a_changed_copy_is_kept_when_the_workspace_gives_it_up() {
        let mut d = Disk::new("edited");
        let one = version("one");
        d.run("w", &trust(&one.0, true), std::slice::from_ref(&one));
        std::fs::write(d.folders[0].join("pdf/mine.md"), "x").unwrap();
        assert!(d.run("w", &SkillTrust::default(), &[]).contains("it is kept"));
        assert!(d.folders[0].join("pdf/mine.md").exists() && d.at(1).is_none());
    }

    #[test]
    fn two_workspaces_share_a_skill_and_the_last_one_removes_it() {
        let mut d = Disk::new("two");
        let (one, two) = (version("one"), version("two"));
        d.run("w1", &trust(&one.0, true), std::slice::from_ref(&one));
        d.run("w2", &trust(&one.0, true), std::slice::from_ref(&one));
        assert!(d.run("w2", &trust(&two.0, true), &[two]).contains("that one is kept"));
        assert_eq!(d.at(0), Some(one.0.clone()));
        d.run("w2", &trust(&one.0, true), std::slice::from_ref(&one));
        d.run("w1", &SkillTrust::default(), &[]);
        assert_eq!(d.at(0), Some(one.0.clone()), "the other workspace still wants it");
        d.run("w2", &SkillTrust::default(), &[]);
        assert_eq!(d.at(0), None);
    }

    #[test]
    fn two_workspaces_that_both_move_to_a_new_version_get_it() {
        let mut d = Disk::new("both");
        let (one, two) = (version("one"), version("two"));
        for w in ["w1", "w2"] {
            d.run(w, &trust(&one.0, true), std::slice::from_ref(&one));
        }
        assert!(d.run("w1", &trust(&two.0, true), std::slice::from_ref(&two)).contains("that one is kept"));
        assert!(d.run("w2", &trust(&two.0, true), std::slice::from_ref(&two)).contains("updated"));
        assert_eq!(d.run("w1", &trust(&two.0, true), std::slice::from_ref(&two)), "");
        assert_eq!((d.at(0), d.record.written["pdf"].by.len()), (Some(two.0), 2));
    }

    #[test]
    fn a_workspace_no_tool_is_set_up_for_gives_up_its_skills() {
        let mut d = Disk::new("gone");
        let one = version("one");
        let ws = uuid::Uuid::from_u128(1);
        let of = |gateway: &str| source(gateway, ws);
        d.run(&of("gw#a"), &trust(&one.0, true), std::slice::from_ref(&one));
        let write = |gateway: &str, clients: serde_json::Value| {
            let mut m = crate::state::Manifest::default();
            m.hosts.insert(gateway.into(), crate::state::WorkspaceManifest { workspace_id: Some(ws), ..Default::default() });
            let mut m = serde_json::to_value(&m).unwrap();
            m["hosts"][gateway]["clients"] = clients;
            std::fs::write(d.dir.join("manifest.json"), m.to_string()).unwrap();
        };
        let client = serde_json::json!([{ "client_id": "claude", "template_index": 0, "mode": "byok", "provider_id": null, "key_id": null, "mcp_server_ids": [], "mcp_local_servers": [], "mcp_local_commands": {}, "launch_command": null, "files": [], "last_provisioned": "2026-01-01T00:00:00Z" }]);
        write("gw#a", client.clone());
        let reads = |d: &Disk| serde_json::from_slice::<crate::state::Manifest>(&std::fs::read(d.dir.join("manifest.json")).unwrap()).is_ok();
        assert!(reads(&d) && still_set_up(&d.dir.join("manifest.json"), &of("gw#a")), "positive control");
        assert_eq!(release_gone(&mut d.record).unwrap(), Vec::<String>::new());
        assert_eq!(of_others(&d.record, "gw#a", &source("gw#a", uuid::Uuid::from_u128(2))).len(), 1);
        assert!(of_others(&d.record, "gw#a", &of("gw#a")).is_empty(), "its own are in its own answer");
        assert!(of_others(&d.record, "gw#b", &of("gw#b")).is_empty(), "another organisation's are not approved here");
        std::fs::write(d.dir.join("manifest.json"), "{ half").unwrap();
        assert!(release_gone(&mut d.record).unwrap().is_empty(), "a record that does not read removes nothing");
        write("gw#b", client);
        assert!(release_gone(&mut d.record).unwrap().join("\n").contains("no tool is set up"));
        assert!(d.at(0).is_none() && d.at(1).is_none() && d.record.written.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_removal_that_failed_is_tried_again() {
        use std::os::unix::fs::PermissionsExt;
        let mut d = Disk::new("retry");
        let one = version("one");
        d.run("w", &trust(&one.0, true), std::slice::from_ref(&one));
        let mode = |m: u32| std::fs::set_permissions(&d.folders[1], std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o555);
        let writable = std::fs::write(d.folders[1].join("x"), "").is_ok();
        let manifest = [d.dir.join("manifest.json")];
        let failed = apply(&mut d.record, "w", &manifest, &SkillTrust::default(), &d.folders, &BTreeMap::new());
        std::fs::set_permissions(&d.folders[1], std::fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            return; // root: nothing refuses it
        }
        assert!(failed.is_err() && d.at(1).is_some());
        assert!(d.run("w", &SkillTrust::default(), &[]).contains("removed"));
        assert!(d.at(1).is_none() && d.record.written.is_empty());
    }

    #[test]
    fn a_sandbox_is_given_the_skills_as_they_are_now() {
        let mut d = Disk::new("copies");
        let one = version("one");
        assert!(copies_of(&d.record, "gw", "w", &d.dir.join("run")).is_empty());
        d.run("w", &trust(&one.0, true), std::slice::from_ref(&one));
        assert!(copies_of(&d.record, "gw", "other", &d.dir.join("run")).is_empty(), "another workspace's is not given");
        let given = copies_of(&d.record, "gw", "w", &d.dir.join("run"));
        assert_eq!(given, [("pdf".to_string(), d.dir.join("run/pdf"))]);
        assert_eq!(folder_hash(&given[0].1), Ok(one.0));
    }

    #[test]
    fn what_a_gone_workspace_shared_stays_for_the_one_that_follows_it() {
        let mut d = Disk::new("moved");
        let one = version("one");
        let (a, b) = (source("gw", uuid::Uuid::from_u128(1)), source("gw", uuid::Uuid::from_u128(2)));
        d.run(&a, &trust(&one.0, true), std::slice::from_ref(&one));
        // Nothing was fetched for the second: the files are there. The first's
        // tools are not set up any more; the second's are.
        let manifest = d.dir.join("second.json");
        let mut m = crate::state::Manifest::default();
        m.hosts.insert("gw".into(), crate::state::WorkspaceManifest { workspace_id: Some(uuid::Uuid::from_u128(2)), ..Default::default() });
        let mut m = serde_json::to_value(&m).unwrap();
        m["hosts"]["gw"]["clients"] = serde_json::json!({ "claude-code": {} });
        std::fs::write(&manifest, m.to_string()).unwrap();
        claim(&mut d.record, &b, std::slice::from_ref(&manifest), &trust(&one.0, true));
        release_gone(&mut d.record).unwrap();
        assert_eq!(d.at(0), Some(one.0.clone()));
        assert_eq!(d.record.written["pdf"].by.keys().collect::<Vec<_>>(), [&b]);
        // A third of the same organisation, which let its version go, has it in
        // a sandbox too; one of another gateway does not.
        let third = source("gw", uuid::Uuid::from_u128(3));
        assert_eq!(copies_of(&d.record, "gw", &third, &d.dir.join("run")).len(), 1);
        assert!(copies_of(&d.record, "gw2", &source("gw2", uuid::Uuid::from_u128(3)), &d.dir.join("run2")).is_empty());
    }

    #[test]
    fn an_available_skill_waits_to_be_added_and_a_block_wins() {
        let mut d = Disk::new("available");
        let one = version("one");
        assert_eq!(d.run("w", &trust(&one.0, false), std::slice::from_ref(&one)), "");
        d.record.added.entry("w".into()).or_default().insert("pdf".into());
        assert!(d.run("w", &trust(&one.0, false), std::slice::from_ref(&one)).contains("installed"));
        for block in [BlockedSkill::Name("PDF".into()), BlockedSkill::Hash(one.0.clone())] {
            assert!(wanted(&d.record, "w", &SkillTrust { blocked: vec![block], ..trust(&one.0, true) }).is_empty());
        }
        let odd = SkillTrust { approved: vec![ApprovedSkill { name: "../x".into(), hash: one.0.clone(), installed: true }], ..Default::default() };
        assert!(wanted(&d.record, "w", &odd).is_empty(), "a name that leaves the folder is never written");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_its_place_is_not_followed_and_scripts_can_run() {
        use std::os::unix::fs::PermissionsExt;
        let mut d = Disk::new("link");
        let one = version("one");
        d.run("w", &trust(&one.0, true), std::slice::from_ref(&one));
        let mode = std::fs::metadata(d.folders[0].join("pdf/scripts/run.sh")).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111);
        let theirs = d.dir.join("theirs");
        std::fs::rename(d.folders[0].join("pdf"), &theirs).unwrap();
        std::os::unix::fs::symlink(&theirs, d.folders[0].join("pdf")).unwrap();
        d.run("w", &SkillTrust::default(), &[]);
        assert!(theirs.join("SKILL.md").exists());
    }
}
