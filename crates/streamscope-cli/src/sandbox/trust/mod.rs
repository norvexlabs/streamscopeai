//! The check a run makes before its client starts: the skills the client
//! could load and the MCP servers it is configured with, held against what
//! the workspace trusts and what the developer trusted themselves.
//!
//! One function, [`at_launch`], for every system and sandbox; what differs is
//! what the launcher passes ([`Roots`]). Inside a container it runs as the
//! agent, on the container's own folders. [`after_run`] is the same reading
//! once the client has ended, naming what is new or changed.
//!
//! It is a guard for an agent and its developer, not a wall: a skill written
//! and used within one run is named only after it.

mod launcher;
mod local_mcp;
mod skills;
pub mod store;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use streamscope_client_templates::local_command_line;
use streamscope_client_templates::trust::{BlockedSkill, LocalMcpTrust, SkillTrust, TrustMode};

#[cfg(target_os = "linux")]
pub use launcher::InContainer;
pub use launcher::{Here, Rules};
pub use local_mcp::{is_gateways, never_approved, Difference, FoundServer, Starts};
pub use skills::{FoundSkill, Skills};
pub use store::OwnTrust;

use super::profiles::AgentProfile;
use store::Standing;

/// What the client can read outside its own folders and the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    /// What its sandbox grants: nothing else is searched.
    Granted,
    /// Everything (macOS, learn, off): the skill folders of the home and of
    /// each folder above the project are searched too, and the ones the
    /// client's configuration names.
    Open,
}

/// The folders of one run, as the client sees them.
#[derive(Debug, Clone)]
pub struct Roots {
    /// The homes the client's folders are in: the developer's, first; on
    /// Windows the sandbox account's too; in a container the agent's alone.
    pub homes: Vec<PathBuf>,
    pub project: PathBuf,
    /// Where the client starts.
    pub cwd: PathBuf,
    /// The main checkout, when the project is a linked worktree.
    pub main_checkout: Option<PathBuf>,
    /// What the developer's trust in this project's servers is kept under:
    /// [`crate::commands::project_network::project_key`] of the project on
    /// the host, whatever its path in a container.
    pub project_key: String,
    pub reads: Reads,
    /// The folders are a container's: its system folders are the image's,
    /// not an administrator's, and hold the gateway's layers.
    pub container: bool,
}

impl Roots {
    /// The folders of the project from where the client starts up to its root.
    fn inside(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self.cwd.ancestors().take_while(|d| d.starts_with(&self.project)).map(Path::to_path_buf).collect();
        dirs.extend([&self.cwd, &self.project].into_iter().filter(|d| !dirs.contains(d)).cloned().collect::<Vec<_>>());
        dirs
    }

    /// Whether a client's record of projects means this one by `path`: where
    /// it starts, or a folder that holds it.
    fn is_this_project(&self, path: &Path) -> bool {
        let real = |p: &Path| dunce::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let named = real(path);
        path.is_absolute() && (real(&self.cwd).starts_with(&named) || self.main_checkout.as_deref().is_some_and(|m| real(m) == named))
    }
}

/// One run to check.
pub struct Run<'a> {
    pub roots: Roots,
    /// The launched client, and each one it may run as a tool.
    pub clients: Vec<&'static AgentProfile>,
    /// The developer's own arguments for the client, before the launcher
    /// adds any.
    pub args: &'a [String],
    /// The environment the client is given.
    pub var: &'a dyn Fn(&str) -> Option<PathBuf>,
    /// Whether the launch itself gives a variable: the Windows sandbox
    /// account's own ones are an agent's to write.
    pub launched: &'a dyn Fn(&str) -> bool,
    /// Every origin of the gateway (`scheme://host[:port]`): a server there is
    /// the gateway's to judge.
    pub gateway: &'a [String],
}

impl Run<'_> {
    /// A path as a client's configuration gives it.
    fn resolve(&self, path: &str) -> PathBuf {
        match (path.strip_prefix("~/").or(path.strip_prefix('~').filter(|r| r.is_empty())), self.roots.homes.first()) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => self.roots.cwd.join(path),
        }
    }
}

/// What the gateway answered the workspace trusts; `None` where it never did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trust {
    pub skills: Option<SkillTrust>,
    pub local_mcp: Option<LocalMcpTrust>,
}

/// Everything one reading found.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Found {
    pub skills: Skills,
    /// The skills the clients bring: only a block counts for them.
    pub brought: Vec<FoundSkill>,
    pub servers: Vec<FoundServer>,
    /// Arguments that bring servers or plugins unseen.
    pub unread_args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to say.
    Silent,
    /// Said, and the client starts.
    Named,
    /// The client does not start.
    Refused,
}

/// Why, for the text and for a caller that lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// In the administrator's own folder of this computer.
    Managed,
    Blocked,
    Approved,
    /// By the developer.
    Trusted,
    Unknown,
    /// The developer trusted another version.
    Changed,
    /// Another version is approved.
    OtherVersion,
    /// It has an approved server's name and another launch.
    Differs(Difference),
    /// The approved package, and why the project makes other code run.
    Replaced(&'static str),
    /// Not behind the gateway.
    Remote,
    /// A script that sets the client up.
    Script,
    Unread(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Skill,
    Server,
    /// A folder that could not be searched whole.
    Folder,
    /// An argument that brings servers unseen.
    Argument,
}

/// One thing found, and what the run does about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    pub name: String,
    pub places: Vec<String>,
    /// What a server starts or reaches, safe to print.
    pub starts: Option<String>,
    pub verdict: Verdict,
    pub why: Why,
    pub source: Source,
}

/// Where a thing comes from, when that changes what can be done about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Here,
    /// A skill of the container's own folders, where no command on this
    /// computer finds it.
    Container,
    /// The Windows sandbox account's own home, which no command finds either;
    /// the developer can open it.
    Account,
    /// A skill the client brings, and writes again when it is deleted.
    Client,
}

/// The hash of the skill folder `at`, or why it has none.
pub fn folder_hash(at: &Path) -> Result<String, String> {
    skills::folder_hash(at)
}

/// The files of the skill folder `at`, or why they cannot be read.
pub fn folder_files(at: &Path) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    skills::folder_files(at)
}

/// The answer to a launcher.
#[derive(Debug, Clone)]
pub struct Check {
    /// Kept for [`after_run`].
    pub found: Found,
    /// Everything found, the silent ones too.
    pub items: Vec<Item>,
    /// The workspace's answer is missing, for skills or servers.
    unanswered: bool,
    /// The developer's trust counts in this run.
    own: bool,
}

/// What an unapproved thing does in `mode`.
fn settle(mode: TrustMode, trusted: bool) -> Verdict {
    match mode {
        TrustMode::Open => Verdict::Silent,
        TrustMode::Guided if trusted => Verdict::Silent,
        TrustMode::Guided => Verdict::Named,
        TrustMode::Locked => Verdict::Refused,
    }
}

/// Whether an approval or a block of `name` means `skill`. A lone file goes by
/// its name with `.md`: a command `ship.md` is not the skill `ship`.
fn is_named(skill: &FoundSkill, name: &str) -> bool {
    match (skill.lone, name.to_ascii_lowercase().strip_suffix(".md")) {
        (true, Some(stem)) => skill.folder_name.eq_ignore_ascii_case(stem),
        (true, None) => false,
        (false, _) => skill.name.eq_ignore_ascii_case(name) || skill.folder_name.eq_ignore_ascii_case(name),
    }
}

/// Whether the organisation blocks `skill`.
fn is_blocked(trust: &SkillTrust, skill: &FoundSkill) -> bool {
    let blocked = |b: &BlockedSkill| match b {
        BlockedSkill::Name(name) => is_named(skill, name),
        BlockedSkill::Hash(hash) => skill.hash.as_ref() == Ok(hash),
    };
    trust.blocked.iter().any(blocked)
}

/// What the run does about `skill`. A block wins over everything but the
/// administrator's own folder, which is not judged.
pub fn judge_skill(trust: &SkillTrust, own: Option<&OwnTrust>, skill: &FoundSkill) -> (Verdict, Why) {
    if skill.managed {
        return (Verdict::Silent, Why::Managed);
    }
    if is_blocked(trust, skill) {
        return (Verdict::Refused, Why::Blocked);
    }
    // The hash of the skill it is a part of covers it.
    if skill.within.iter().any(|(_, outer)| trust.approved.iter().any(|a| a.hash == *outer)) {
        return (Verdict::Silent, Why::Approved);
    }
    if skill.within.iter().any(|(name, outer)| own.is_some_and(|own| own.skill(name, outer) == Standing::Trusted)) {
        return (settle(trust.mode, true), Why::Trusted);
    }
    let hash = match &skill.hash {
        Ok(hash) => hash,
        Err(why) => return (settle(trust.mode, false), Why::Unread(why.clone())),
    };
    if trust.approved.iter().any(|a| a.hash == *hash) {
        return (Verdict::Silent, Why::Approved);
    }
    let standing = own.map_or(Standing::Never, |own| own.skill(&skill.name, hash));
    let why = match standing {
        Standing::Trusted => Why::Trusted,
        _ if trust.approved.iter().any(|a| is_named(skill, &a.name)) => Why::OtherVersion,
        Standing::Changed => Why::Changed,
        Standing::Never => Why::Unknown,
    };
    (settle(trust.mode, standing == Standing::Trusted), why)
}

/// What the run does about `server`: its launch is compared, never its name.
pub fn judge_server(trust: &LocalMcpTrust, own: Option<&OwnTrust>, server: &FoundServer, roots: &Roots) -> (Verdict, Why) {
    let mut why = Why::Unknown;
    match &server.starts {
        Starts::Unread(reason) => return (settle(trust.mode, false), Why::Unread(reason.clone())),
        Starts::Remote { .. } => why = Why::Remote,
        Starts::Script(_) => why = Why::Script,
        Starts::Program(launch) => {
            if trust.blocked.iter().any(|b| launch.is_blocked(b)) {
                return (Verdict::Refused, Why::Blocked);
            }
            if trust.approved.iter().any(|a| launch.differs(&a.launch).is_none()) {
                match launch.replaced_by(&roots.inside()) {
                    None => return (Verdict::Silent, Why::Approved),
                    Some(how) => why = Why::Replaced(how),
                }
            } else if let Some(near) =
                // By name, or by package: the library may know it under another name.
                trust.approved.iter().find(|a| a.slug == server.name).or_else(|| trust.approved.iter().find(|a| launch.same_package(&a.launch)))
            {
                why = launch.differs(&near.launch).map_or(Why::Unknown, Why::Differs);
            }
        }
    }
    let project = server.project.then_some(roots.project_key.as_str());
    let standing = match (own, server.starts.fingerprint(server.project)) {
        (Some(own), Some(print)) => own.server(project, &server.name, &print),
        _ => Standing::Never,
    };
    let trusted = standing == Standing::Trusted;
    let why = match (standing, why) {
        (Standing::Trusted, _) => Why::Trusted,
        (Standing::Changed, Why::Unknown) => Why::Changed,
        (_, why) => why,
    };
    (settle(trust.mode, trusted), why)
}

/// Read everything `run`'s clients could load. Blocking: it walks folders.
pub fn find(run: &Run) -> Found {
    find_with(run, skills::CAPS)
}

fn find_with(run: &Run, caps: skills::Caps) -> Found {
    let configs = local_mcp::configs(run);
    Found { skills: skills::scan(run, &configs, caps), brought: skills::brought(run, caps), servers: local_mcp::servers(run, &configs), unread_args: local_mcp::unread_args(run) }
}

/// The check before a client starts. `own`: the developer's trust, `None`
/// where a run could have written it (learn, off, a project that is the home
/// folder): it is then not used, and not offered.
pub fn at_launch(run: &Run, trust: &Trust, own: Option<&OwnTrust>) -> Check {
    let found = find(run);
    let mut check = Check {
        items: judge(run, trust, own, &found),
        found,
        unanswered: trust.skills.is_none() || trust.local_mcp.is_none(),
        own: own.is_some(),
    };
    // What a hash leaves out is no part of what was approved, so nothing of it
    // may run. The items of skills come first, in the order they were found.
    if let Some(trust) = trust.skills.as_ref().filter(|_| !check.refuses()) {
        for (skill, item) in check.found.skills.found.iter().zip(&mut check.items) {
            if !skill.lone
                && matches!(item.why, Why::Approved | Why::Trusted)
                && let Err(why) = skill.folders.iter().try_for_each(|folder| skills::clear_bytecode(folder))
            {
                (item.verdict, item.why) = (settle(trust.mode, false), Why::Unread(why));
            }
        }
        // Last: an approved skill can be a link into one of them.
        for (place, why) in skills::delete_own_skills(run) {
            check.items.push(unsearched(Kind::Folder, &place, why, trust.mode));
        }
    }
    check
}

/// Every item of `found`; what the workspace's answer is missing for is left
/// out, since no mode says what to do.
fn judge(run: &Run, trust: &Trust, own: Option<&OwnTrust>, found: &Found) -> Vec<Item> {
    let mut items = Vec::new();
    if let Some(trust) = &trust.skills {
        items.extend(found.skills.found.iter().map(|skill| skill_item(trust, own, skill, &run.roots)));
        let blocked = found.brought.iter().filter(|skill| is_blocked(trust, skill));
        items.extend(blocked.map(|skill| Item { source: Source::Client, ..skill_item(trust, own, skill, &run.roots) }));
        items.extend(found.skills.cut.iter().map(|(place, why)| unsearched(Kind::Folder, place, why.clone(), trust.mode)));
    }
    if let Some(trust) = &trust.local_mcp {
        items.extend(found.servers.iter().map(|server| server_item(trust, own, server, &run.roots)));
        let why = "what it brings is not checked".to_string();
        items.extend(found.unread_args.iter().map(|flag| unsearched(Kind::Argument, flag, why.clone(), trust.mode)));
    }
    items
}

/// What could not be searched.
fn unsearched(kind: Kind, place: &str, why: String, mode: TrustMode) -> Item {
    Item {
        kind,
        name: place.to_string(),
        places: vec![],
        starts: None,
        verdict: settle(mode, false),
        why: Why::Unread(why),
        source: Source::Here,
    }
}

/// Whether every one of `places` is in a home beside the developer's own.
fn source_of(places: &[String], roots: &Roots) -> Source {
    let others: Vec<String> = roots.homes.iter().skip(1).map(|home| home.display().to_string()).collect();
    let account = !places.is_empty() && places.iter().all(|place| others.iter().any(|home| place.starts_with(home.as_str())));
    if account { Source::Account } else { Source::Here }
}

fn skill_item(trust: &SkillTrust, own: Option<&OwnTrust>, skill: &FoundSkill, roots: &Roots) -> Item {
    let (verdict, why) = judge_skill(trust, own, skill);
    let source = if roots.container && !skill.places.iter().any(|p| p.starts_with("./")) { Source::Container } else { source_of(&skill.places, roots) };
    Item { kind: Kind::Skill, name: skill.name.clone(), places: skill.places.clone(), starts: None, verdict, why, source }
}

fn server_item(trust: &LocalMcpTrust, own: Option<&OwnTrust>, server: &FoundServer, roots: &Roots) -> Item {
    let (verdict, why) = judge_server(trust, own, server, roots);
    let starts = match &server.starts {
        Starts::Program(launch) => Some(format!("starts {}", launch.shown())),
        Starts::Remote { origin, .. } => Some(format!("connects to {}", plain(origin))),
        Starts::Script(_) | Starts::Unread(_) => None,
    };
    Item { kind: Kind::Server, name: server.name.clone(), places: server.places.clone(), starts, verdict, why, source: source_of(&server.places, roots) }
}

/// Each thing found, and how it stands.
pub type Judged<T> = Vec<(T, Item)>;

/// What `ssai skills` and `ssai mcp` show: everything any client could load in
/// `project`, wherever it reads, and how each stands. No client starts.
pub fn look(rules: &Rules, project: &Path) -> anyhow::Result<(Judged<FoundSkill>, Judged<FoundServer>)> {
    use anyhow::Context as _;
    let home = crate::state::home_dir().context("find the home folder")?;
    let run = Run {
        roots: Roots {
            homes: vec![home],
            project: project.to_path_buf(),
            cwd: project.to_path_buf(),
            main_checkout: super::protect::resolve(project).stat_only.into_iter().next(),
            project_key: crate::commands::project_network::project_key(project),
            reads: Reads::Open,
            container: false,
        },
        clients: super::profiles::AGENTS.iter().collect(),
        args: &[],
        var: &|name| launcher::value(&[], None, name),
        launched: &|_| false,
        gateway: &rules.gateway,
    };
    let found = find(&run);
    let own = rules.own.as_ref();
    let (skills, servers) = (rules.trust.skills.clone().unwrap_or_default(), rules.trust.local_mcp.clone().unwrap_or_default());
    Ok((
        found.skills.found.into_iter().map(|s| (skill_item(&skills, own, &s, &run.roots), s)).map(|(i, s)| (s, i)).collect(),
        found.servers.into_iter().map(|s| (server_item(&servers, own, &s, &run.roots), s)).map(|(i, s)| (s, i)).collect(),
    ))
}

impl Check {
    /// The client must not start.
    pub fn refuses(&self) -> bool {
        self.items.iter().any(|i| i.verdict == Verdict::Refused)
    }

    /// What to print before `client` starts, or in place of starting it.
    pub fn text(&self, client: &str) -> Option<String> {
        let of = |verdict| self.items.iter().filter(move |i| i.verdict == verdict).collect::<Vec<_>>();
        let (refused, named) = (of(Verdict::Refused), of(Verdict::Named));
        let mut out = Vec::new();
        if self.unanswered {
            out.push("ssai: the gateway has not said which skills and local MCP servers your workspace trusts: they are not all checked".to_string());
        }
        if !refused.is_empty() {
            out.push(format!("ssai: {} was not started. Your workspace does not allow:", plain(client)));
            out.extend(refused.iter().map(|i| i.text(self.own)));
        } else if !named.is_empty() {
            out.push(format!("ssai: {} can use what nobody in your organization has approved. Look at it first:", plain(client)));
            out.extend(named.iter().map(|i| i.text(self.own)));
        }
        (!out.is_empty()).then(|| out.join("\n"))
    }
}

/// What is new or changed in the clients' skills and servers since `before`,
/// approved ones aside; `None` when nothing is.
pub fn after_run(run: &Run, trust: &Trust, own: Option<&OwnTrust>, before: &Found) -> Option<String> {
    let mut now = find(run);
    skills::mark_own_skills_old(run);
    let known = |all: &[FoundSkill], s: &FoundSkill| all.iter().any(|b| b.name == s.name && b.folder_name == s.folder_name && b.hash == s.hash);
    now.skills.found.retain(|s| !known(&before.skills.found, s));
    now.brought.retain(|s| !known(&before.brought, s));
    now.skills.cut.retain(|c| !before.skills.cut.contains(c));
    let same = |s: &FoundServer, b: &FoundServer| {
        let print = s.starts.fingerprint(s.project);
        b.name == s.name && b.project == s.project && b.starts.fingerprint(b.project) == print && (print.is_some() || b.places == s.places)
    };
    now.servers.retain(|s| !before.servers.iter().any(|b| same(s, b)));
    now.unread_args.clear();
    // An answer that never came does not hide what a run added.
    let trust = Trust { skills: Some(trust.skills.clone().unwrap_or_default()), local_mcp: Some(trust.local_mcp.clone().unwrap_or_default()) };
    let new: Vec<Item> =
        judge(run, &trust, own, &now).into_iter().filter(|i| !matches!(i.why, Why::Approved | Why::Trusted | Why::Managed)).collect();
    if new.is_empty() {
        return None;
    }
    let lines = new.iter().map(|i| i.text(own.is_some())).collect::<Vec<_>>().join("\n");
    Some(format!("ssai: new or changed in this run. It is checked the next time a tool starts:\n{lines}"))
}

impl Item {
    /// Two lines: what and where, then what to do.
    fn text(&self, own: bool) -> String {
        let name = plain(&self.name);
        // A file that does not read names no server: its place is its name.
        let unnamed = self.kind == Kind::Server && self.places == [self.name.as_str()];
        let what = match self.kind {
            Kind::Skill => format!("skill {name}"),
            Kind::Server if unnamed => "MCP servers".to_string(),
            Kind::Server => format!("MCP server {name}"),
            Kind::Folder => format!("folder {name}"),
            Kind::Argument => format!("argument {name}"),
        };
        let place = match self.places.as_slice() {
            [] => String::new(),
            [one] => format!(" in {}", plain(one)),
            [first, more @ ..] => format!(" in {} and {} more place{}", plain(first), more.len(), if more.len() == 1 { "" } else { "s" }),
        };
        let place = if self.source == Source::Container { format!("{place} of the container") } else { place };
        let starts = self.starts.as_ref().map(|s| format!(", which {s}")).unwrap_or_default();
        format!("  {what}{place}{starts}: {}\n    {}", self.reason(), self.next_step(own))
    }

    /// How it stands, in a few words.
    pub fn reason(&self) -> String {
        match &self.why {
            Why::Managed => "from your administrator".into(),
            Why::Approved => "approved".into(),
            Why::Trusted if self.verdict == Verdict::Refused => "you trust it, but only approved ones may be used here".into(),
            Why::Trusted => "you trust it".into(),
            Why::Blocked => "blocked by your administrator".into(),
            Why::Unknown => "not approved".into(),
            Why::Changed => "it changed since you trusted it".into(),
            Why::OtherVersion => "not the approved version".into(),
            Why::Differs(how) => format!("not the approved server: {}", how.said()),
            Why::Replaced(how) => (*how).into(),
            Why::Remote => "not behind the gateway".into(),
            Why::Script => "a script that can add any MCP server or skill: only running it tells".into(),
            Why::Unread(why) => format!("it cannot be checked: {}", plain(why)),
        }
    }

    fn next_step(&self, own: bool) -> String {
        if self.source == Source::Client {
            return "it comes with the tool: ask your administrator to lift the block\n    or, if a newer version of the tool no longer has it, delete it from there".into();
        }
        if self.source == Source::Container {
            // The copy ssai gives the container is read-only there.
            let away = format!("{IN_CONTAINER_DELETE}\n    or, if ssai installed it, bring it up to date: ssai sync");
            return match &self.why {
                Why::Blocked | Why::Unread(_) => away,
                _ => format!("copy it into your project, to trust it or to ask for it from there\n    or {away}"),
            };
        }
        let noun = if self.kind == Kind::Skill { "skill" } else { "mcp" };
        let remove = match self.kind {
            Kind::Skill => "delete it from there",
            Kind::Server => "remove its entry from there",
            Kind::Folder => "remove it",
            Kind::Argument => return "leave it out of the command".into(),
        };
        match &self.why {
            Why::Blocked if self.kind == Kind::Skill => return "to start: delete it from there".into(),
            Why::Blocked => return "to start: remove its entry from there".into(),
            Why::Replaced(_) => return "take it out of the project".into(),
            Why::Script if self.verdict == Verdict::Named && own => {
                return format!("read it, then trust it yourself: {}", command(&["mcp", "trust", &self.name]));
            }
            Why::Script => return "put its settings in crush.json, which can be checked, and delete it".into(),
            Why::Unread(_) => return format!("put that right, or {remove}"),
            _ => {}
        }
        if self.source == Source::Account {
            return match self.kind {
                Kind::Skill => format!("copy it into your project, to trust it or to ask for it from there\n    or {remove}"),
                _ => remove.into(),
            };
        }
        let ask = match self.why {
            Why::Remote => format!("ask your administrator to add it to the gateway: {}\n    or {remove}", command(&["request", "server", &self.name])),
            _ => format!("ask your administrator: {}", command(&["request", noun, &self.name])),
        };
        let trust = if self.kind == Kind::Skill { "skills" } else { "mcp" };
        let decide = match self.verdict {
            Verdict::Named if own => format!("trust it yourself: {}\n    or {ask}", command(&[trust, "trust", &self.name])),
            _ => ask,
        };
        let in_project = self.kind == Kind::Skill && self.places.iter().all(|p| p.starts_with("./"));
        // Something approved has this name: what ssai wrote is only out of date,
        // and asking for it would put the old one back in the profile. A sync
        // keeps the entry of a server that was edited, so only a new set-up
        // writes the approved one in every case.
        match self.why {
            // ssai writes no skill into a project.
            Why::OtherVersion if in_project => decide,
            Why::OtherVersion => format!("if ssai installed it, update it: ssai sync\n    or {decide}"),
            Why::Differs(_) => {
                let again = if self.places.iter().any(|p| p.starts_with("./")) { "ssai provision --local" } else { "ssai provision" };
                format!("if ssai installed it, set your tool up again: {again}\n    or {decide}")
            }
            // An approval taken back leaves what ssai wrote until the next sync.
            Why::Unknown if self.verdict == Verdict::Refused && !in_project => format!("{decide}\n    or, if ssai installed it, take it away: ssai sync"),
            _ => decide,
        }
    }
}

/// What takes a skill out of the container: it came with the image, or a run
/// wrote it into the agent's home there.
const IN_CONTAINER_DELETE: &str =
    "take it out: from the image, or with ssai sandbox exec --client <tool> -- sh -c 'rm -r <its folder>'";

/// An `ssai` command to copy: a name is quoted, since a file chose it.
fn command(args: &[&str]) -> String {
    plain(&local_command_line("ssai", &args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &[]))
}

/// Text from a file, for a terminal: what does not print is escaped.
pub(crate) fn plain(text: &str) -> String {
    text.chars().map(|c| if matches!(c, '\'' | '"' | '\\') { c.to_string() } else { c.escape_debug().to_string() }).collect()
}

/// `path` as printed: `./…` in the project, `~/…` in the first home, with `/`
/// on every system, as the tables of the clients write it.
fn shown_path(roots: &Roots, path: &Path) -> String {
    let under = |base: &Path, mark: &str| {
        let rest = path.strip_prefix(base).ok()?;
        let parts = rest.components().map(|c| c.as_os_str().to_string_lossy().into_owned());
        Some(std::iter::once(mark.to_string()).chain(parts).collect::<Vec<_>>().join("/"))
    };
    under(&roots.project, ".")
        .or_else(|| roots.homes.first().and_then(|home| under(home, "~")))
        .unwrap_or_else(|| {
            let path = path.display().to_string();
            if cfg!(windows) { path.replace('/', "\\") } else { path }
        })
}

#[cfg(test)]
mod tests;
