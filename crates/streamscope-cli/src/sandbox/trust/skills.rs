//! Every skill a client could load: each folder holding a `SKILL.md`, and
//! each `.md` file directly in a folder named `skills`, wherever the client
//! can read — its state folders, the shared skills folder, the project. Found
//! by walking those folders, not by a list of places: a client that starts to
//! read another folder in them is covered.
//!
//! A folder that cannot be read whole is found all the same, with the reason
//! in place of its hash. Nothing is opened but regular files, and every walk
//! is bounded.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use streamscope_client_templates::trust::{is_left_out, skill_hash, SkillHashError, SKILL_MAX_BYTES, SKILL_MAX_FILES};

use super::{shown_path, Reads, Run};
use crate::sandbox::config_watch::{home_places, parse, read_bounded};

/// How much a scan looks at.
#[derive(Debug, Clone, Copy)]
pub(super) struct Caps {
    /// Entries walked under one root.
    pub walked: usize,
    /// Entries listed in one skill, the files its hash leaves out included.
    pub listed: usize,
}

pub(super) const CAPS: Caps = Caps { walked: 1_000_000, listed: 10_000 };

/// The most of a `SKILL.md` read for its name, when the folder is not read.
const NAME_BYTES: u64 = 64 << 10;

/// One skill, with every place it was found at.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FoundSkill {
    /// The name its text gives, else its folder's (its file's, for a lone
    /// `.md`).
    pub name: String,
    /// Its folder's own name, which a client may know it by.
    pub folder_name: String,
    /// Its hash, or why it has none.
    pub hash: Result<String, String>,
    /// As printed: `~/…` under a home, `./…` in the project.
    pub places: Vec<String>,
    /// Found only in the administrator's own folders of this computer.
    pub managed: bool,
    /// Where it is on disk: a folder, or a lone `.md` file.
    pub at: PathBuf,
    /// Every folder that holds it, but the administrator's own.
    pub folders: Vec<PathBuf>,
    /// It is one `.md` file.
    pub lone: bool,
    /// The skills whose folder it is in and whose hash covers it, each by
    /// name and hash.
    pub within: Vec<(String, String)>,
}

impl FoundSkill {
    /// Its files as they are now, for a reader or for a request; refused when
    /// they are not the ones [`FoundSkill::hash`] names.
    pub fn files(&self) -> Result<BTreeMap<String, Vec<u8>>, String> {
        let hash = self.hash.as_ref().map_err(Clone::clone)?;
        let files = if self.at.is_dir() {
            read_files(&self.at, CAPS.listed)?
        } else {
            let (bytes, _) = read_bounded(&self.at, SKILL_MAX_BYTES).ok_or("it is not a file that can be read")?;
            // Hashed under the name it was found by, whose `.md` may be `.MD`.
            let ends = self.places.first().and_then(|p| p.get(p.len().saturating_sub(3)..)).unwrap_or(".md");
            BTreeMap::from([(format!("{}{ends}", self.folder_name), bytes)])
        };
        match skill_hash(&files) {
            Ok(now) if now == *hash => Ok(files),
            _ => Err("it changed while it was read: try again".into()),
        }
    }
}

/// What a scan found.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Skills {
    pub found: Vec<FoundSkill>,
    /// Places not searched whole, each with why.
    pub cut: Vec<(String, String)>,
}

/// One folder to search.
struct Root {
    path: PathBuf,
    /// A place of skills whatever its files' folders are called: a client's
    /// state, a skills folder. False: the project, where a `.md` counts only
    /// under a dot folder and what a build writes is not searched.
    state: bool,
    /// It is a skills folder itself.
    skills_dir: bool,
    /// Folders named `commands` in it hold skills.
    commands: bool,
    not_loaded: Vec<&'static str>,
    managed: bool,
}

impl Root {
    fn skills(path: PathBuf) -> Self {
        let commands = path.file_name().is_some_and(|n| n == "commands");
        Root { path, state: true, skills_dir: true, commands, not_loaded: Vec::new(), managed: false }
    }
}

/// A folder of the walk.
#[derive(Clone)]
struct Dir {
    real: PathBuf,
    /// The path it was reached by, which is what is printed.
    via: PathBuf,
    /// Its `.md` files can be skills: state, or under a dot folder.
    hidden: bool,
    /// Its `.md` files are skills.
    loose: bool,
    /// Under a folder of commands.
    commands: bool,
}

struct Scan<'a> {
    run: &'a Run<'a>,
    caps: Caps,
    out: Skills,
    /// Folders walked, with what counted as a skill there.
    walked: HashSet<(PathBuf, bool, bool, bool)>,
    /// Folders a client keeps and does not load, and those of the skills it
    /// brings ([`own_places`]): a link to one, or in its place, is searched
    /// like any other.
    left: HashSet<PathBuf>,
    /// Each skill's real path, and its place in `out`.
    at: BTreeMap<PathBuf, usize>,
}

/// Every skill `run`'s clients could load. `configs`: their configuration, for
/// the skill folders it names.
pub(super) fn scan(run: &Run, configs: &[super::local_mcp::Config], caps: Caps) -> Skills {
    search(run, &roots(run, configs), caps)
}

/// The skills the clients bring, as they are on disk now.
pub(super) fn brought(run: &Run, caps: Caps) -> Vec<FoundSkill> {
    let roots: Vec<Root> = own_skills(run).into_iter().map(|(folder, ..)| Root::skills(folder)).collect();
    search(run, &roots, caps).found
}

fn search(run: &Run, roots: &[Root], caps: Caps) -> Skills {
    // Not resolved itself: a client that starts now may write it during the walk.
    let real = |folder: PathBuf| Some(dunce::canonicalize(folder.parent()?).ok()?.join(folder.file_name()?));
    let left = own_places(run).into_iter().filter_map(real).collect();
    let mut scan = Scan { run, caps, out: Skills::default(), walked: HashSet::new(), left, at: BTreeMap::new() };
    for root in roots {
        scan.walk(root);
    }
    // By the real folders, before the same content of two places is made one:
    // a copy that stands elsewhere is judged for itself.
    let folders: Vec<(PathBuf, String, String)> =
        scan.out.found.iter().filter(|s| !s.lone).filter_map(|s| Some((s.at.clone(), s.name.clone(), s.hash.clone().ok()?))).collect();
    for skill in &mut scan.out.found {
        let covers = |(at, ..): &&(PathBuf, String, String)| {
            let file = if skill.lone { skill.at.clone() } else { skill.at.join("SKILL.md") };
            let rel = file.strip_prefix(at).ok().filter(|_| *at != skill.at).map(|r| r.to_string_lossy().replace('\\', "/"));
            // What the outer hash leaves out, it does not cover.
            rel.is_some_and(|rel| !is_left_out(&rel, |_| true))
        };
        skill.within = folders.iter().filter(covers).map(|(_, name, hash)| (name.clone(), hash.clone())).collect();
    }
    let mut merged: Vec<FoundSkill> = Vec::new();
    for skill in scan.out.found {
        // The same content under the same name, copied to two places.
        match merged.iter_mut().find(|s| s.hash.is_ok() && s.hash == skill.hash && s.name == skill.name && s.folder_name == skill.folder_name && s.within == skill.within) {
            Some(same) => {
                same.managed &= skill.managed;
                same.places.extend(skill.places);
                same.folders.extend(skill.folders);
            }
            None => merged.push(skill),
        }
    }
    merged.sort_by(|a, b| (&a.name, &a.places).cmp(&(&b.name, &b.places)));
    Skills { found: merged, cut: scan.out.cut }
}

/// The folders searched, the clients' own first: what they do not load is
/// then known when a project that holds them is searched.
fn roots(run: &Run, configs: &[super::local_mcp::Config]) -> Vec<Root> {
    let mut roots = Vec::new();
    let homes = &run.roots.homes;
    for client in &run.clients {
        let left = client.loads.not_loaded.iter().copied().chain(super::local_mcp::switched_off(run, client, configs));
        let left: Vec<&'static str> = left.collect();
        for dir in client.state_dirs.iter().chain(client.loads.more_state) {
            for (_, path) in homes.iter().flat_map(|home| home_places(client, dir, Some(home), run.var)) {
                let (commands, not_loaded) = (client.loads.commands, left.clone());
                roots.push(Root { path, state: true, skills_dir: false, commands, not_loaded, managed: false });
            }
        }
        for dir in client.loads.managed_skills {
            // In a container they are the image's, which the project chose.
            roots.push(Root { managed: !run.roots.container, ..Root::skills(PathBuf::from(dir)) });
        }
    }
    roots.extend(homes.iter().map(|home| Root::skills(home.join(".agents/skills"))));
    if run.roots.reads == Reads::Open {
        let outside = homes.iter().map(PathBuf::as_path).chain(run.roots.project.ancestors().skip(1));
        for base in outside.chain(run.roots.main_checkout.as_deref()) {
            for client in &run.clients {
                roots.extend(client.loads.skill_dirs.iter().map(|dir| Root::skills(base.join(dir))));
            }
        }
        roots.extend(configured(run, configs).into_iter().map(Root::skills));
    }
    // Named on the command line: read wherever they are.
    for client in &run.clients {
        roots.extend(values_of(run.args, client.loads.skill_args).map(|v| Root::skills(run.resolve(v))));
        for project in values_of(run.args, client.loads.project_args) {
            roots.extend(client.loads.skill_dirs.iter().map(|dir| Root::skills(run.resolve(project).join(dir))));
        }
    }
    let commands = run.clients.iter().any(|c| c.loads.commands);
    for path in [&run.roots.project, &run.roots.cwd] {
        roots.push(Root { path: path.clone(), state: false, skills_dir: false, commands, not_loaded: Vec::new(), managed: false });
    }
    roots
}

/// The skill folders the clients' configuration and variables name. An
/// address is not one: what it serves is in the client's cache, searched at
/// the next start.
fn configured(run: &Run, configs: &[super::local_mcp::Config]) -> Vec<PathBuf> {
    let mut named: Vec<String> = Vec::new();
    for config in configs {
        let Some(doc) = &config.doc else { continue };
        for key in config.client.loads.skill_path_keys {
            let mut found = Vec::new();
            crate::sandbox::config_watch::lookup(doc, key, String::new(), &mut found);
            for (_, value) in found {
                match value {
                    Value::String(path) => named.push(path.clone()),
                    Value::Array(paths) => named.extend(paths.iter().filter_map(|p| p.as_str().map(str::to_string))),
                    _ => {}
                }
            }
        }
    }
    let vars = run.clients.iter().flat_map(|c| c.loads.skill_path_vars).filter_map(|v| (run.var)(v));
    named
        .iter()
        .filter(|p| !p.is_empty() && !p.contains("://"))
        .map(|p| run.resolve(p))
        .chain(vars)
        .collect()
}

/// Each value given to one of `flags` in the client's own arguments, as
/// `--flag value`, `--flag=value`, or several values after one flag.
fn values_of<'a>(args: &'a [String], flags: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    let mut taking = false;
    args.iter().take_while(|a| *a != "--").filter_map(move |arg| {
        if let Some((flag, value)) = arg.split_once('=')
            && flags.contains(&flag)
        {
            taking = false;
            return Some(value);
        }
        if arg.starts_with('-') {
            taking = flags.contains(&arg.as_str());
            return None;
        }
        taking.then_some(arg.as_str())
    })
}

/// Named `skill` or `skills`.
fn is_skills(name: &str) -> bool {
    name.eq_ignore_ascii_case("skills") || name.eq_ignore_ascii_case("skill")
}

fn is_md(name: &str) -> bool {
    name.len() > 3 && name.is_char_boundary(name.len() - 3) && name[name.len() - 3..].eq_ignore_ascii_case(".md")
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Whether a `SKILL.md`, whatever it is, stands in `dir`.
fn holds_skill(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join("SKILL.md")).is_ok_and(|m| !m.is_dir())
}

impl Scan<'_> {
    fn cut(&mut self, path: &Path, why: &str) {
        let place = (shown_path(&self.run.roots, path), why.to_string());
        if !self.out.cut.contains(&place) {
            self.out.cut.push(place);
        }
    }

    fn walk(&mut self, root: &Root) {
        let real = match dunce::canonicalize(&root.path) {
            Ok(real) => real,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return self.cut(&root.path, "it cannot be read"),
            Err(_) => return,
        };
        if !real.is_dir() {
            // A lone file named as a skill folder.
            if root.skills_dir && is_md(&file_name(&root.path)) {
                self.add(&real, &root.path, true, root.managed);
            }
            return;
        }
        let mut entries_left = self.caps.walked;
        let loose = root.skills_dir || is_skills(&file_name(&root.path));
        let mut stack =
            vec![Dir { real: real.clone(), via: root.path.clone(), hidden: root.state, loose, commands: root.skills_dir && root.commands }];
        while let Some(dir) = stack.pop() {
            if !self.walked.insert((dir.real.clone(), dir.hidden, dir.loose, dir.commands)) {
                continue;
            }
            let entries = match std::fs::read_dir(&dir.real) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    self.cut(&dir.via, "it cannot be read");
                    continue;
                }
            };
            for entry in entries {
                if entries_left == 0 {
                    return self.cut(&root.path, &format!("it holds more than {} files and folders", self.caps.walked));
                }
                entries_left -= 1;
                let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|t| (e, t))) else {
                    self.cut(&dir.via, "it cannot be read");
                    continue;
                };
                let name = entry.file_name();
                let (path, via) = (dir.real.join(&name), dir.via.join(&name));
                let name = name.to_string_lossy();
                // A link's own kind is its target's; a link to nothing still
                // stands for the file it is named as.
                let is_dir = if kind.is_symlink() { path.is_dir() } else { kind.is_dir() };
                if !is_dir {
                    if name.eq_ignore_ascii_case("SKILL.md") {
                        self.add(&dir.real, &dir.via, false, root.managed);
                    } else if is_md(&name) && dir.hidden && (dir.loose || dir.commands) {
                        self.add(&path, &via, true, root.managed);
                    }
                    continue;
                }
                let next = Dir {
                    real: path,
                    via,
                    hidden: dir.hidden || name.starts_with('.'),
                    loose: is_skills(&name),
                    commands: dir.commands
                        || (root.commands && name == "commands" && (root.state || file_name(&dir.via) == ".claude")),
                };
                if kind.is_symlink() {
                    self.link(root, &real, &dir, next, &mut stack);
                } else if !self.passed_over(root, &real, &dir, &next) {
                    stack.push(next);
                }
            }
        }
    }

    /// Whether the folder `next` is not searched: a folder its client does
    /// not load, or what git and a build keep in a project. One that is a
    /// skill, or stands among skills, is searched whatever its name.
    fn passed_over(&mut self, root: &Root, real: &Path, dir: &Dir, next: &Dir) -> bool {
        let rel = next.real.trim_prefix(real);
        if root.not_loaded.iter().any(|left| rel == Path::new(left)) {
            self.left.insert(next.real.clone());
        }
        if self.left.contains(&next.real) {
            return true;
        }
        if root.state {
            return false;
        }
        let name = file_name(&next.real);
        let built = name == ".git" || name == "node_modules" || (name == "target" && !dir.hidden);
        built && !dir.loose && !holds_skill(&next.real)
    }

    /// A linked folder. A client's own is always followed; a project's when
    /// skills are behind it or it stands among skills — any other link of a
    /// project may lead to a whole disk.
    fn link(&mut self, root: &Root, real: &Path, dir: &Dir, mut next: Dir, stack: &mut Vec<Dir>) {
        let commands = root.commands && file_name(&next.via) == ".claude" && next.real.join("commands").exists();
        let behind = || commands || ["SKILL.md", "skills", "skill"].iter().any(|n| next.real.join(n).exists());
        if !(root.state || dir.loose || next.loose || next.commands || behind()) {
            return;
        }
        let Ok(target) = dunce::canonicalize(&next.real) else { return self.cut(&next.via, "it cannot be read") };
        if real.starts_with(&target) && real != target {
            return self.cut(&next.via, "it is a link to a folder above");
        }
        next.real = target;
        stack.push(next);
    }

    /// The skill at `real`: a folder, or a lone file.
    fn add(&mut self, real: &Path, via: &Path, file: bool, managed: bool) {
        let real = if file { dunce::canonicalize(real).unwrap_or_else(|_| real.to_path_buf()) } else { real.to_path_buf() };
        let place = shown_path(&self.run.roots, via);
        if let Some(skill) = self.at.get(&real).and_then(|&i| self.out.found.get_mut(i)) {
            skill.managed &= managed;
            if !skill.places.contains(&place) {
                skill.places.push(place);
            }
            return;
        }
        let mut folder_name = file_name(via);
        let (hash, text) = if file {
            folder_name.truncate(folder_name.len().saturating_sub(3));
            read_lone(&real, &file_name(via))
        } else {
            read_folder(&real, self.caps.listed)
        };
        let name = text.and_then(|t| name_of(&t)).unwrap_or_else(|| folder_name.clone());
        self.at.insert(real.clone(), self.out.found.len());
        self.out.found.push(FoundSkill { name, folder_name, hash, places: vec![place], managed, folders: if managed { vec![] } else { vec![real.clone()] }, at: real, lone: file, within: vec![] });
    }
}

type Read = (Result<String, String>, Option<Vec<u8>>);

/// A lone `.md` file: a skill of that one file, under its own name.
fn read_lone(path: &Path, name: &str) -> Read {
    match read_bounded(path, SKILL_MAX_BYTES) {
        Some((bytes, true)) => (skill_hash(&BTreeMap::from([(name.to_string(), bytes.clone())])).map_err(|e| e.to_string()), Some(bytes)),
        Some((bytes, false)) => (Err(SkillHashError::TooLarge.to_string()), Some(bytes)),
        None => (Err("it is not a file that can be read".into()), None),
    }
}

/// The hash of the skill folder `root`, and its `SKILL.md`'s text.
fn read_folder(root: &Path, listed: usize) -> Read {
    let files = read_files(root, listed);
    let text = match &files {
        Ok(files) => files.iter().find(|(p, _)| p.eq_ignore_ascii_case("SKILL.md")).map(|(_, b)| b.clone()),
        Err(_) => read_bounded(&root.join("SKILL.md"), NAME_BYTES).map(|(b, _)| b),
    };
    (files.and_then(|files| skill_hash(&files).map_err(|e| e.to_string())), text)
}

pub(super) fn folder_hash(at: &Path) -> Result<String, String> {
    read_folder(at, CAPS.listed).0
}

pub(super) fn folder_files(at: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    read_files(at, CAPS.listed)
}

/// Every file of `root` by its path with `/`, or why it cannot be read whole.
fn read_files(root: &Path, listed: usize) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let paths = list_files(root, listed)?;
    let counted: Vec<&String> = paths.iter().filter(|p| !is_left_out(p, |source| paths.contains(source))).collect();
    if counted.len() > SKILL_MAX_FILES {
        return Err(SkillHashError::TooManyFiles.to_string());
    }
    let mut budget = SKILL_MAX_BYTES;
    let mut files = BTreeMap::new();
    for rel in counted {
        let (bytes, whole) = read_bounded(&root.join(rel), budget).ok_or_else(|| format!("its file {rel:?} cannot be read"))?;
        if !whole {
            return Err(SkillHashError::TooLarge.to_string());
        }
        budget -= bytes.len() as u64;
        files.insert(rel.clone(), bytes);
    }
    Ok(files)
}

/// Every place a client could keep the skills it brings
/// ([`crate::sandbox::profiles::Loads::own_skills`]).
fn own_places(run: &Run) -> Vec<PathBuf> {
    let rows = run.clients.iter().filter_map(|client| Some((client, client.loads.own_skills?.0)));
    rows.flat_map(|(client, row)| run.roots.homes.iter().flat_map(move |home| home_places(client, row, Some(home), run.var)))
        .map(|(_, folder)| folder)
        .collect()
}

/// The one this run's clients use, with its marker file: where the client's
/// variable points, else in the last home, which is the Windows sandbox
/// account's where there is one. The others are not loaded, and
/// another session may be reading them.
///
/// The last is whether it may be deleted, see [`leads_out`].
fn own_skills(run: &Run) -> Vec<(PathBuf, PathBuf, bool)> {
    let of = |client: &&crate::sandbox::profiles::AgentProfile| {
        let (row, marker) = client.loads.own_skills?;
        let (_, folder) = home_places(client, row, run.roots.homes.last().map(PathBuf::as_path), run.var).pop()?;
        let marker = folder.join(marker);
        let mut vars = client.windows_config.iter().map(|c| c.var).chain(client.loads.moved.iter().map(|(name, ..)| *name));
        let ours = !leads_out(run, &folder, vars.any(run.launched));
        Some((folder, marker, ours))
    };
    run.clients.iter().filter_map(of).collect()
}

/// Whether `folder` is really outside the Windows account's home though the
/// launch did not choose it (`launched`): a link there, or a variable of the
/// account's, is an agent's to write, and what is deleted is deleted with the
/// developer's rights.
fn leads_out(run: &Run, folder: &Path, launched: bool) -> bool {
    let Some(home) = run.roots.homes.get(1) else { return false };
    if launched && !folder.starts_with(home) {
        return false;
    }
    match (folder.parent().map(dunce::canonicalize), dunce::canonicalize(home)) {
        (Some(Ok(parent)), Ok(home)) => !parent.starts_with(home),
        (Some(Err(e)), _) => e.kind() != std::io::ErrorKind::NotFound,
        _ => true,
    }
}

/// Before a start: delete the folders of skills the clients bring, which they
/// write again from their own program. Returns those that are still there, as
/// printed, and why: a client that cannot write one again would load it as an
/// agent left it.
pub(super) fn delete_own_skills(run: &Run) -> Vec<(String, String)> {
    let mut left = Vec::new();
    for (folder, _, ours) in own_skills(run) {
        if !ours {
            if !std::fs::symlink_metadata(&folder).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                let why = "it is outside the sandbox account's folder; if that is right, give the run its variable with --env";
                left.push((shown_path(&run.roots, &folder), why.into()));
            }
            continue;
        }
        let gone = || match std::fs::remove_dir_all(&folder) {
            Err(e) if !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => Err(e),
            _ => Ok(()),
        };
        // Another start of the client may be writing it.
        if let Err(e) = gone().or_else(|_| gone()).or_else(|_| gone()) {
            left.push((shown_path(&run.roots, &folder), format!("the tool must write its own skills there again, and it cannot be deleted ({e})")));
        }
    }
    left
}

/// After a run: a start outside `ssai` then writes them again too. Only the
/// marker is deleted, since another run may be reading the folder; nothing
/// relies on it.
pub(super) fn mark_own_skills_old(run: &Run) {
    for (_, marker, _) in own_skills(run).into_iter().filter(|(.., ours)| *ours) {
        let _ = std::fs::remove_file(marker);
    }
}

/// Delete the bytecode in the skill folder `root` that its hash leaves out.
/// Python would run it in place of the source that was approved, and writes it
/// again from that source.
pub(super) fn clear_bytecode(root: &Path) -> Result<(), String> {
    let paths = list_files(root, CAPS.listed)?;
    for path in paths.iter().filter(|p| p.ends_with(".pyc") && is_left_out(p, |source| paths.contains(source))) {
        match std::fs::remove_file(root.join(path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("its compiled file {path:?} is not checked and cannot be deleted ({e})")),
            _ => {}
        }
    }
    Ok(())
}

/// The path with `/` of every file of `root`, or why they cannot be listed.
fn list_files(root: &Path, listed: usize) -> Result<BTreeSet<String>, String> {
    let mut paths = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    let mut left = listed;
    while let Some((dir, rel)) = stack.pop() {
        let said = |rel: &str| if rel.is_empty() { "it".to_string() } else { format!("its folder {rel:?}") };
        let entries = std::fs::read_dir(&dir).map_err(|_| format!("{} cannot be read", said(&rel)))?;
        for entry in entries {
            left = left.checked_sub(1).ok_or_else(|| format!("it holds more than {listed} files and folders"))?;
            let (entry, kind) = entry
                .and_then(|e| e.file_type().map(|t| (e, t)))
                .map_err(|_| format!("{} cannot be read", said(&rel)))?;
            let name = entry.file_name().into_string().map_err(|n| format!("it holds the file name {n:?}"))?;
            let rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let path = entry.path();
            let kind = if kind.is_symlink() {
                let inside = dunce::canonicalize(&path).is_ok_and(|t| t.starts_with(root));
                if !inside {
                    return Err(format!("its link {rel:?} leads out of it"));
                }
                std::fs::metadata(&path).map_err(|_| format!("its link {rel:?} cannot be read"))?.file_type()
            } else {
                kind
            };
            if kind.is_dir() {
                stack.push((path, rel));
            } else if kind.is_file() {
                paths.insert(rel);
            } else {
                return Err(format!("{rel:?} is not a regular file"));
            }
        }
    }
    Ok(paths)
}

/// The `name` a skill's text gives itself: one line that prints as it is.
fn name_of(text: &[u8]) -> Option<String> {
    let name = front_matter(text)?.get("name")?.as_str()?.trim().to_string();
    let plain = !name.is_empty() && name.chars().count() <= 100 && !name.chars().any(char::is_control);
    plain.then_some(name)
}

/// The YAML between the `---` lines a Markdown file starts with.
pub(super) fn front_matter(text: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(text);
    let text = text.trim_prefix('\u{feff}');
    let mut lines = text.split_inclusive('\n');
    if lines.next()?.trim_end() != "---" {
        return None;
    }
    let mut yaml = String::new();
    for line in lines {
        if line.trim_end() == "---" {
            return parse(Path::new("x.yaml"), yaml.as_bytes());
        }
        yaml.push_str(line);
    }
    None
}

/// The administrator's folders searched, and whether they are taken as such.
#[cfg(test)]
pub(super) fn managed_roots(run: &Run) -> Vec<(PathBuf, bool)> {
    let known: Vec<&Path> = run.clients.iter().flat_map(|c| c.loads.managed_skills).map(Path::new).collect();
    roots(run, &[]).into_iter().filter(|r| known.contains(&r.path.as_path())).map(|r| (r.path, r.managed)).collect()
}
