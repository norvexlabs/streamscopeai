//! Named sandbox network profiles, built from a tenant's destination lists
//! (*groups*, addressed by their handle).
//!
//! A profile is the groups it allows, the groups it blocks, and its own allow
//! and block entries ([`ProfileDocument`]). A destination passes when
//! something allows it and nothing blocks it ([`Policy`]). Three kinds are
//! read by name ([`Catalog::resolve`]):
//! - `workspace` (alias `policy`): the lists the workspace's client-access
//!   profile attaches — the default;
//! - a **preset**: a profile the administrator writes beside it;
//! - a **local** profile, from the developer's own file. A local profile
//!   with a preset's name shadows the preset;
//! - a **project** profile, from the project's own file, addressed as
//!   `project:<name>` ([`PROJECT_PREFIX`]), so it shadows nothing.
//!
//! `gateway` names the empty profile: nothing besides the gateway.
//!
//! A profile with `extends` **inherits**: its base's allows and blocks plus
//! its own, a block always winning. One without is **standalone**: only what
//! it says. A preset extends the workspace or another preset; a local profile
//! extends either, or another local profile (one extending its own name
//! extends the preset of that name); a project profile extends the workspace,
//! a preset, or another project profile, named `project:<name>`.
//!
//! Only the groups a resolved profile uses are parsed. Of those, an allowed
//! entry this build cannot read is left out and reported ([`Skipped`]: it
//! allows less); a blocked one refuses the profile — leaving it out would
//! allow what it blocks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::destination::{DestinationError, DestinationSet, ListError, Mode, Policy, MAX_ENTRIES};

/// The most profiles of one kind (presets, local or project profiles).
pub const MAX_PROFILES: usize = 64;
/// The most `extends` hops from a profile to its root.
pub const MAX_DEPTH: usize = 4;
/// The longest profile name.
pub const MAX_NAME_LEN: usize = 63;
/// The longest description.
pub const MAX_DESCRIPTION_LEN: usize = 500;
/// The most lists one profile names, in `allow_lists` and `block_lists`.
pub const MAX_LISTS: usize = 128;
/// The most destinations a report of a developer's own profile names; it counts
/// the others. So many of the longest fit in one row of the audit trail.
pub const MAX_REPORTED: usize = 100;

/// The workspace profile's name.
pub const WORKSPACE: &str = "workspace";
/// Another name of the workspace profile.
pub const WORKSPACE_ALIAS: &str = "policy";
/// The empty profile's name.
pub const GATEWAY: &str = "gateway";
/// Names no preset or local profile may take.
pub const RESERVED: [&str; 3] = [WORKSPACE, WORKSPACE_ALIAS, GATEWAY];
/// What a project profile's name is addressed with: `project:<name>`.
pub const PROJECT_PREFIX: &str = "project:";

/// One profile, as an administrator's preset or a developer's local profile
/// is written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ProfileDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The profile this one inherits from; absent, it is standalone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    /// Handles of the groups it allows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_lists: Vec<String>,
    /// Handles of the groups it blocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_lists: Vec<String>,
    /// Its own allowed entries, in the destination-list syntax.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Its own blocked entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block: Vec<String>,
}

/// A group: one destination list, named by its handle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Group {
    pub handle: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub entries: Vec<String>,
}

/// The workspace profile: the groups the workspace's client-access profile
/// attaches, by handle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WorkspaceLists {
    #[serde(default)]
    pub allow_lists: Vec<String>,
    #[serde(default)]
    pub block_lists: Vec<String>,
}

/// Where a profile comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Gateway,
    Workspace,
    Preset,
    Local,
    Project,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Gateway => "gateway",
            Kind::Workspace => "workspace",
            Kind::Preset => "preset",
            Kind::Local => "local",
            Kind::Project => "project",
        }
    }
}

/// What put an entry in a resolved profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A group the profile (or one it inherits from) names.
    Group { handle: String, name: String },
    /// A profile's own entries.
    Own { kind: Kind, profile: String },
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Group { name, .. } => f.write_str(name),
            Origin::Own { kind, profile } => write!(f, "{} profile '{profile}'", kind.as_str()),
        }
    }
}

/// One source of a resolved profile's allowed or blocked entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub origin: Origin,
    pub set: DestinationSet,
}

/// An allowed entry this build cannot read, left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub origin: Origin,
    pub entry: String,
    pub error: DestinationError,
}

/// A profile, resolved: every part it allows and blocks, with its origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub kind: Kind,
    pub name: String,
    /// The profiles read, this one first, its root last: the workspace for
    /// a profile that inherits, itself or another standalone one otherwise.
    pub chain: Vec<(Kind, String)>,
    pub allow: Vec<Part>,
    pub block: Vec<Part>,
    pub skipped: Vec<Skipped>,
}

/// What decided a verdict ([`Resolved::explain`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Permitted, by what allows it.
    Permitted(Option<&'a Origin>),
    /// Refused by what blocks it.
    Blocked(&'a Origin),
    /// Refused: nothing allows it.
    NotAllowed,
    /// Refused: a name an entry allows, at a local address (loopback,
    /// unspecified), which only an address entry opens.
    LocalAddress,
    /// Refused: the cloud metadata address, which no entry opens.
    Metadata,
}

impl Resolved {
    fn gateway() -> Resolved {
        Resolved {
            kind: Kind::Gateway,
            name: GATEWAY.to_string(),
            chain: vec![(Kind::Gateway, GATEWAY.to_string())],
            allow: Vec::new(),
            block: Vec::new(),
            skipped: Vec::new(),
        }
    }

    /// The flattened policy the guard applies.
    pub fn policy(&self) -> Policy {
        let flat = |parts: &[Part]| {
            let mut set = DestinationSet::default();
            for p in parts {
                set.extend(p.set.clone());
            }
            set
        };
        Policy { allow: flat(&self.allow), block: flat(&self.block) }
    }

    /// The name a run selects it by: a project profile's `project:<name>`,
    /// any other's own name.
    pub fn address(&self) -> String {
        if self.kind == Kind::Project { format!("{PROJECT_PREFIX}{}", self.name) } else { self.name.clone() }
    }

    /// True when the profile extends another — the workspace, a preset or a
    /// local one — and so takes its lists and its blocks.
    pub fn inherits(&self) -> bool {
        self.chain.len() > 1
    }

    /// The guard's verdict on `ip` dialled for `name` (see
    /// [`Policy::permits`]), and what decided it.
    pub fn explain(&self, name: Option<&str>, ip: IpAddr, port: u16) -> Verdict<'_> {
        let blocked_by = self.block.iter().find(|p| {
            name.is_some_and(|n| p.set.matches_name(n, port, Mode::Block)) || p.set.matches_ip(ip, port, Mode::Block)
        });
        if self.policy().permits(name, ip, port) {
            let by_name = name.and_then(|n| self.allow.iter().find(|p| p.set.matches_name(n, port, Mode::Allow)));
            let by = by_name.or_else(|| self.allow.iter().find(|p| p.set.matches_ip(ip, port, Mode::Allow)));
            return Verdict::Permitted(by.map(|p| &p.origin));
        }
        match blocked_by {
            Some(p) => Verdict::Blocked(&p.origin),
            None if crate::destination::is_imds_ip(ip) => Verdict::Metadata,
            None if crate::destination::is_local_addr(ip)
                && name.is_some_and(|n| self.allow.iter().any(|p| p.set.matches_name(n, port, Mode::Allow))) =>
            {
                Verdict::LocalAddress
            }
            None => Verdict::NotAllowed,
        }
    }
}

/// Why a profile, or a set of them, is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("no network profile '{name}': known are {}", known.join(", "))]
    NotFound { name: String, known: Vec<String> },
    #[error("'{0}' is not a profile name: lowercase letters, digits and '-', starting with a letter or a digit, at most 63 characters")]
    BadName(String),
    #[error("'{0}' is a reserved name: name the profile otherwise")]
    Reserved(String),
    #[error("{count} {kind} profiles: at most {MAX_PROFILES}")]
    TooMany { kind: &'static str, count: usize },
    #[error("profile '{profile}': {count} entries in allow and block, at most {MAX_ENTRIES}")]
    TooManyEntries { profile: String, count: usize },
    #[error("profile '{profile}': {count} lists in allow_lists and block_lists, at most {MAX_LISTS}")]
    TooManyLists { profile: String, count: usize },
    #[error("profile '{0}': the description is longer than {MAX_DESCRIPTION_LEN} characters")]
    DescriptionTooLong(String),
    #[error("profile '{profile}': {field} names '{handle}', which is no group (groups: {})", known.join(", "))]
    UnknownGroup { profile: String, field: &'static str, handle: String, known: Vec<String> },
    #[error("profile '{profile}': extends '{extends}', which it cannot (it may extend: {})", known.join(", "))]
    UnknownBase { profile: String, extends: String, known: Vec<String> },
    #[error("profile '{}' extends itself: {}", chain[0], chain.join(" → "))]
    Cycle { chain: Vec<String> },
    #[error("profile '{}' extends more than {MAX_DEPTH} deep: {}", chain[0], chain.join(" → "))]
    TooDeep { chain: Vec<String> },
    #[error("profile '{profile}': {field} {error}")]
    BadEntry { profile: String, field: &'static str, error: ListError },
    #[error("group '{group}' blocks an entry this build cannot read ({error}): update ssai")]
    BadGroupEntry { group: String, error: ListError },
}

/// An administrator's preset, as the client-access content and the provision
/// bundle carry it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub name: String,
    pub document: ProfileDocument,
}

/// True for a handle — a group's, or a profile's name: `[a-z0-9][a-z0-9-]*`,
/// at most [`MAX_NAME_LEN`] bytes.
pub fn is_handle(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The handle a name reads as: lowercased, every run of other characters one
/// `-`, none at either end, cut to [`MAX_NAME_LEN`]. Empty when the name holds
/// no ASCII letter or digit.
pub fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_NAME_LEN));
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            if out.len() == MAX_NAME_LEN {
                break;
            }
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            if out.len() + 1 >= MAX_NAME_LEN {
                break;
            }
            out.push('-');
        }
    }
    out.truncate(out.trim_end_matches('-').len());
    out
}

/// True for a name a preset or a local profile may take: a handle
/// ([`is_handle`]) other than the [`RESERVED`] names.
pub fn check_name(name: &str) -> Result<(), ProfileError> {
    if !is_handle(name) {
        return Err(ProfileError::BadName(name.to_string()));
    }
    if RESERVED.contains(&name) {
        return Err(ProfileError::Reserved(name.to_string()));
    }
    Ok(())
}

/// Everything a profile name may resolve against: the groups, the workspace
/// profile, the presets, the local profiles and the project profiles (keyed
/// by their name without [`PROJECT_PREFIX`]).
#[derive(Clone, Copy, Debug)]
pub struct Catalog<'a> {
    pub groups: &'a [Group],
    pub workspace: &'a WorkspaceLists,
    pub presets: &'a BTreeMap<String, ProfileDocument>,
    pub locals: &'a BTreeMap<String, ProfileDocument>,
    pub projects: &'a BTreeMap<String, ProfileDocument>,
}

/// One profile's own content, as the walk reads it.
struct Node<'a> {
    allow_lists: &'a [String],
    block_lists: &'a [String],
    allow: &'a [String],
    block: &'a [String],
    extends: Option<&'a str>,
}

impl<'a> Catalog<'a> {
    /// Every name a run may select, in the order `ssai network list` shows.
    pub fn names(&self) -> Vec<String> {
        let mut out = vec![GATEWAY.to_string(), WORKSPACE.to_string()];
        out.extend(self.presets.keys().filter(|n| !self.locals.contains_key(*n)).cloned());
        out.extend(self.locals.keys().cloned());
        out.extend(self.projects.keys().map(|n| format!("{PROJECT_PREFIX}{n}")));
        out
    }

    /// Check every preset, local and project profile: names, counts, and that
    /// each resolves. Returns the allowed entries left out on the way.
    pub fn check(&self) -> Result<Vec<Skipped>, ProfileError> {
        for (kind, profiles) in [("preset", self.presets), ("local", self.locals), ("project", self.projects)] {
            if profiles.len() > MAX_PROFILES {
                return Err(ProfileError::TooMany { kind, count: profiles.len() });
            }
            for name in profiles.keys() {
                check_name(name)?;
            }
        }
        let mut skipped = Vec::new();
        for (kind, profiles) in [(Kind::Preset, self.presets), (Kind::Local, self.locals), (Kind::Project, self.projects)] {
            for name in profiles.keys() {
                skipped.extend(self.resolve_as(kind, name)?.skipped);
            }
        }
        Ok(skipped)
    }

    /// Resolve the profile `name` selects: `gateway`, `workspace` (or
    /// `policy`), a project profile (`project:<name>`), a local profile, or a
    /// preset no local profile shadows.
    pub fn resolve(&self, name: &str) -> Result<Resolved, ProfileError> {
        let not_found = || ProfileError::NotFound { name: name.to_string(), known: self.names() };
        if let Some(bare) = name.strip_prefix(PROJECT_PREFIX) {
            if !self.projects.contains_key(bare) {
                return Err(not_found());
            }
            return self.resolve_as(Kind::Project, bare);
        }
        let kind = match name {
            GATEWAY => return Ok(Resolved::gateway()),
            WORKSPACE | WORKSPACE_ALIAS => Kind::Workspace,
            n if self.locals.contains_key(n) => Kind::Local,
            n if self.presets.contains_key(n) => Kind::Preset,
            _ => return Err(not_found()),
        };
        let name = if kind == Kind::Workspace { WORKSPACE } else { name };
        self.resolve_as(kind, name)
    }

    fn node(&self, kind: Kind, name: &str) -> Result<Node<'a>, ProfileError> {
        if kind == Kind::Workspace {
            let w = self.workspace;
            return Ok(Node { allow_lists: &w.allow_lists, block_lists: &w.block_lists, allow: &[], block: &[], extends: None });
        }
        let profiles = match kind {
            Kind::Preset => self.presets,
            Kind::Project => self.projects,
            _ => self.locals,
        };
        let doc = &profiles[name];
        check_name(name)?;
        if doc.description.as_ref().is_some_and(|d| d.chars().count() > MAX_DESCRIPTION_LEN) {
            return Err(ProfileError::DescriptionTooLong(name.to_string()));
        }
        let count = doc.allow.len() + doc.block.len();
        if count > MAX_ENTRIES {
            return Err(ProfileError::TooManyEntries { profile: name.to_string(), count });
        }
        let count = doc.allow_lists.len() + doc.block_lists.len();
        if count > MAX_LISTS {
            return Err(ProfileError::TooManyLists { profile: name.to_string(), count });
        }
        Ok(Node {
            allow_lists: &doc.allow_lists,
            block_lists: &doc.block_lists,
            allow: &doc.allow,
            block: &doc.block,
            extends: doc.extends.as_deref(),
        })
    }

    /// The profile `extends` names, seen from the profile `(kind, name)`.
    fn base(&self, kind: Kind, name: &str, extends: &str) -> Result<(Kind, String), ProfileError> {
        if extends == WORKSPACE || extends == WORKSPACE_ALIAS {
            return Ok((Kind::Workspace, WORKSPACE.to_string()));
        }
        let in_project = extends.strip_prefix(PROJECT_PREFIX);
        let found = match kind {
            Kind::Project if in_project.is_some_and(|n| n != name && self.projects.contains_key(n)) => {
                return Ok((Kind::Project, in_project.unwrap_or(extends).to_string()));
            }
            Kind::Local if extends != name && self.locals.contains_key(extends) => Some(Kind::Local),
            // A local profile extending its own name means the preset of that
            // name and only that: once withdrawn, the base is unknown (which
            // a default falls back from), never the profile itself.
            Kind::Local | Kind::Preset | Kind::Project if self.presets.contains_key(extends) => Some(Kind::Preset),
            _ => None,
        };
        match found {
            Some(k) => Ok((k, extends.to_string())),
            None => {
                let mut known = vec![WORKSPACE.to_string()];
                if kind == Kind::Local {
                    known.extend(self.locals.keys().filter(|n| *n != name).cloned());
                }
                if kind == Kind::Project {
                    known.extend(self.projects.keys().filter(|n| *n != name).map(|n| format!("{PROJECT_PREFIX}{n}")));
                }
                known.extend(self.presets.keys().cloned());
                Err(ProfileError::UnknownBase { profile: name.to_string(), extends: extends.to_string(), known })
            }
        }
    }

    fn resolve_as(&self, kind: Kind, name: &str) -> Result<Resolved, ProfileError> {
        let groups: BTreeMap<&str, &Group> = self.groups.iter().map(|g| (g.handle.as_str(), g)).collect();
        let unknown_group = |profile: &str, field: &'static str, handle: &str| ProfileError::UnknownGroup {
            profile: profile.to_string(),
            field,
            handle: handle.to_string(),
            known: groups.keys().map(|h| h.to_string()).collect(),
        };
        let mut chain = vec![(kind, name.to_string())];
        let mut allow_groups: BTreeSet<&str> = BTreeSet::new();
        let mut block_groups: BTreeSet<&str> = BTreeSet::new();
        let mut allow = Vec::new();
        let mut block = Vec::new();
        let mut skipped = Vec::new();
        let (mut kind_at, mut name_at) = (kind, name.to_string());
        loop {
            let node = self.node(kind_at, &name_at)?;
            for (field, handles, into) in
                [("allow_lists", node.allow_lists, &mut allow_groups), ("block_lists", node.block_lists, &mut block_groups)]
            {
                for h in handles {
                    let (key, _) = groups.get_key_value(h.as_str()).ok_or_else(|| unknown_group(&name_at, field, h))?;
                    into.insert(*key);
                }
            }
            let origin = Origin::Own { kind: kind_at, profile: name_at.clone() };
            let (set, left_out) = DestinationSet::parse_allowed(node.allow);
            skipped.extend(left_out.into_iter().map(|(entry, error)| Skipped { origin: origin.clone(), entry, error }));
            if !set.is_empty() {
                allow.push(Part { origin: origin.clone(), set });
            }
            let set = DestinationSet::parse_union(node.block)
                .map_err(|error| ProfileError::BadEntry { profile: name_at.clone(), field: "block", error })?;
            if !set.is_empty() {
                block.push(Part { origin, set });
            }
            let Some(extends) = node.extends else { break };
            let next = self.base(kind_at, &name_at, extends)?;
            let names = |extra: &str| chain.iter().map(|(_, n)| n.clone()).chain([extra.to_string()]).collect::<Vec<_>>();
            if chain.contains(&next) {
                return Err(ProfileError::Cycle { chain: names(&next.1) });
            }
            if chain.len() > MAX_DEPTH {
                return Err(ProfileError::TooDeep { chain: names(&next.1) });
            }
            chain.push(next.clone());
            (kind_at, name_at) = next;
        }
        let mut allow_parts = Vec::with_capacity(allow_groups.len());
        for h in allow_groups {
            let g = groups[h];
            let origin = Origin::Group { handle: g.handle.clone(), name: g.name.clone() };
            let (set, left_out) = DestinationSet::parse_allowed(&g.entries);
            skipped.extend(left_out.into_iter().map(|(entry, error)| Skipped { origin: origin.clone(), entry, error }));
            allow_parts.push(Part { origin, set });
        }
        let mut block_parts = Vec::with_capacity(block_groups.len());
        for h in block_groups {
            let g = groups[h];
            let set = DestinationSet::parse_union(&g.entries)
                .map_err(|error| ProfileError::BadGroupEntry { group: g.name.clone(), error })?;
            block_parts.push(Part { origin: Origin::Group { handle: g.handle.clone(), name: g.name.clone() }, set });
        }
        allow_parts.extend(allow);
        block_parts.extend(block);
        Ok(Resolved { kind, name: name.to_string(), chain, allow: allow_parts, block: block_parts, skipped })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn group(handle: &str, name: &str, entries: &[&str]) -> Group {
        Group { handle: handle.into(), name: name.into(), description: String::new(), entries: entries.iter().map(|e| e.to_string()).collect() }
    }

    fn groups() -> Vec<Group> {
        vec![
            group("internet", "Internet", &["@internet:1-65535"]),
            group("internal-networks", "Internal networks", &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]),
            group("github", "GitHub", &["github.com", "*.github.com"]),
            group("company-git", "Company git", &["git.corp.example"]),
            group("paste-sites", "Paste sites", &["pastebin.com"]),
            group("broken", "Broken", &["@from-a-newer-build"]),
        ]
    }

    fn doc(json: serde_json::Value) -> ProfileDocument {
        serde_json::from_value(json).unwrap()
    }

    fn profiles(items: &[(&str, serde_json::Value)]) -> BTreeMap<String, ProfileDocument> {
        items.iter().map(|(n, j)| (n.to_string(), doc(j.clone()))).collect()
    }

    struct World {
        groups: Vec<Group>,
        workspace: WorkspaceLists,
        presets: BTreeMap<String, ProfileDocument>,
        locals: BTreeMap<String, ProfileDocument>,
        projects: BTreeMap<String, ProfileDocument>,
    }

    impl World {
        fn new(presets: &[(&str, serde_json::Value)], locals: &[(&str, serde_json::Value)]) -> World {
            World {
                groups: groups(),
                workspace: WorkspaceLists { allow_lists: vec!["internet".into()], block_lists: vec!["internal-networks".into()] },
                presets: profiles(presets),
                locals: profiles(locals),
                projects: BTreeMap::new(),
            }
        }

        fn with_projects(mut self, projects: &[(&str, serde_json::Value)]) -> World {
            self.projects = profiles(projects);
            self
        }

        fn catalog(&self) -> Catalog<'_> {
            Catalog { groups: &self.groups, workspace: &self.workspace, presets: &self.presets, locals: &self.locals, projects: &self.projects }
        }

        fn permits(&self, profile: &str, name: Option<&str>, addr: &str, port: u16) -> bool {
            self.catalog().resolve(profile).unwrap().policy().permits(name, ip(addr), port)
        }
    }

    #[test]
    fn a_document_refuses_an_unknown_field_and_reads_empty() {
        assert!(serde_json::from_value::<ProfileDocument>(serde_json::json!({"allowlists": ["github"]})).is_err());
        assert_eq!(doc(serde_json::json!({})), ProfileDocument::default());
        let d = doc(serde_json::json!({"extends": "workspace", "allow": ["a.lan"]}));
        assert_eq!(serde_json::to_value(&d).unwrap(), serde_json::json!({"extends": "workspace", "allow": ["a.lan"]}), "empty fields are left out");
    }

    #[test]
    fn gateway_permits_nothing_and_workspace_is_the_attached_lists() {
        let w = World::new(&[], &[]);
        let c = w.catalog();
        assert!(c.resolve(GATEWAY).unwrap().policy().is_empty());
        assert!(!w.permits(GATEWAY, Some("example.org"), "93.184.215.14", 443));
        assert!(w.permits(WORKSPACE, Some("example.org"), "93.184.215.14", 443));
        assert!(!w.permits(WORKSPACE, Some("git.corp.example"), "10.1.2.3", 443), "Internal networks blocks it");
        assert_eq!(c.resolve(WORKSPACE_ALIAS).unwrap(), c.resolve(WORKSPACE).unwrap(), "policy is the workspace");
        assert!(!c.resolve(WORKSPACE).unwrap().inherits());
    }

    #[test]
    fn an_inheriting_profile_adds_to_its_base_and_never_undoes_a_block() {
        let w = World::new(&[], &[
            ("dev", serde_json::json!({"extends": "workspace", "allow_lists": ["company-git"], "allow": ["10.1.2.3"]})),
        ]);
        let r = w.catalog().resolve("dev").unwrap();
        assert!(r.inherits());
        assert_eq!(r.chain, vec![(Kind::Local, "dev".into()), (Kind::Workspace, WORKSPACE.into())]);
        assert!(w.permits("dev", Some("example.org"), "93.184.215.14", 443), "the base's Internet");
        assert!(!w.permits("dev", Some("git.corp.example"), "10.1.2.3", 443), "the base's block wins over its own allows");
        let standalone = World::new(&[], &[("solo", serde_json::json!({"allow_lists": ["company-git"]}))]);
        assert!(standalone.permits("solo", Some("git.corp.example"), "10.1.2.3", 443), "a standalone profile is not bound by it");
        assert!(!standalone.permits("solo", Some("example.org"), "93.184.215.14", 443), "nor given its allows");
        assert!(!standalone.catalog().resolve("solo").unwrap().inherits());
        let on_standalone = World::new(&[("base", serde_json::json!({"allow_lists": ["github"]}))], &[
            ("dev", serde_json::json!({"extends": "base", "allow": ["x.lan"]})),
        ]);
        assert!(on_standalone.catalog().resolve("dev").unwrap().inherits(), "extending a standalone preset inherits it");
        assert!(!on_standalone.catalog().resolve("base").unwrap().inherits());
    }

    #[test]
    fn a_local_profile_shadows_a_preset_and_one_extending_its_own_name_extends_the_preset() {
        let w = World::new(
            &[("corp-dev", serde_json::json!({"extends": "workspace", "allow_lists": ["github"]}))],
            &[("corp-dev", serde_json::json!({"extends": "corp-dev", "allow": ["my-box.example.org"]}))],
        );
        let c = w.catalog();
        let r = c.resolve("corp-dev").unwrap();
        assert_eq!(r.kind, Kind::Local);
        assert_eq!(r.chain, vec![(Kind::Local, "corp-dev".into()), (Kind::Preset, "corp-dev".into()), (Kind::Workspace, WORKSPACE.into())]);
        assert!(w.permits("corp-dev", Some("my-box.example.org"), "93.184.215.15", 443));
        assert!(!w.permits("corp-dev", Some("api.github.com"), "10.0.0.1", 443), "the workspace block still wins");
        assert_eq!(c.names(), vec!["gateway", "workspace", "corp-dev"], "listed once, as the local one");
        // The preset withdrawn: the base is unknown, not the profile itself.
        let alone = World::new(&[], &[("me", serde_json::json!({"extends": "me"}))]);
        assert_matches!(alone.catalog().resolve("me"), Err(ProfileError::UnknownBase { extends, .. }) if extends == "me");
        let unknown = World::new(&[("p", serde_json::json!({}))], &[
            ("me", serde_json::json!({"extends": "nope"})),
            ("other", serde_json::json!({})),
        ]);
        let err = unknown.catalog().resolve("me").unwrap_err();
        assert_matches!(&err, ProfileError::UnknownBase { known, .. }
            if known == &vec!["workspace".to_string(), "other".to_string(), "p".to_string()], "every base but itself");
    }

    #[test]
    fn a_project_profile_is_addressed_by_its_prefix_and_shadows_nothing() {
        let w = World::new(
            &[("corp-dev", serde_json::json!({"extends": "workspace", "allow_lists": ["github"]}))],
            &[("dev", serde_json::json!({"allow": ["my-box.example.org"]}))],
        )
        .with_projects(&[
            ("dev", serde_json::json!({"extends": "corp-dev", "allow_lists": ["company-git"]})),
            ("corp-dev", serde_json::json!({"allow": ["build.example.org"]})),
            ("top", serde_json::json!({"extends": "project:dev", "allow": ["cache.example.org"]})),
        ]);
        let c = w.catalog();
        // A bare name never reaches a project profile: the local and the
        // preset of that name stay what they were.
        assert_eq!(c.resolve("dev").unwrap().kind, Kind::Local);
        assert_eq!(c.resolve("corp-dev").unwrap().kind, Kind::Preset);
        let r = c.resolve("project:dev").unwrap();
        assert_eq!((r.kind, r.name.as_str(), r.address()), (Kind::Project, "dev", "project:dev".to_string()));
        assert_eq!(r.chain, vec![(Kind::Project, "dev".into()), (Kind::Preset, "corp-dev".into()), (Kind::Workspace, WORKSPACE.into())]);
        assert!(w.permits("project:dev", Some("git.corp.example"), "93.184.215.16", 443), "its own group");
        assert!(!w.permits("project:dev", Some("git.corp.example"), "10.1.2.3", 443), "the workspace's block still wins");
        let top = c.resolve("project:top").unwrap();
        assert_eq!(top.chain[..2], [(Kind::Project, "top".into()), (Kind::Project, "dev".into())], "extends another project profile by its address");
        assert!(c.names().contains(&"project:dev".to_string()) && c.names().contains(&"dev".to_string()));
        assert!(c.check().is_ok());
        // A bare name in extends is a preset, never the project profile.
        let bare = World::new(&[], &[]).with_projects(&[("a", serde_json::json!({})), ("b", serde_json::json!({"extends": "a"}))]);
        assert_matches!(bare.catalog().resolve("project:b"), Err(ProfileError::UnknownBase { known, .. })
            if known == vec!["workspace".to_string(), "project:a".to_string()]);
        // Itself, a cycle, an unknown group, a profile no project holds.
        let own = World::new(&[], &[]).with_projects(&[("a", serde_json::json!({"extends": "project:a"}))]);
        assert_matches!(own.catalog().resolve("project:a"), Err(ProfileError::UnknownBase { .. }));
        let cycle = World::new(&[], &[]).with_projects(&[
            ("a", serde_json::json!({"extends": "project:b"})),
            ("b", serde_json::json!({"extends": "project:a"})),
        ]);
        assert_matches!(cycle.catalog().resolve("project:a"), Err(ProfileError::Cycle { .. }));
        let unknown = World::new(&[], &[]).with_projects(&[("a", serde_json::json!({"allow_lists": ["nope"]}))]);
        assert_matches!(unknown.catalog().resolve("project:a"), Err(ProfileError::UnknownGroup { handle, .. }) if handle == "nope");
        assert_matches!(c.resolve("project:nope"), Err(ProfileError::NotFound { .. }));
        assert_matches!(c.resolve("project:"), Err(ProfileError::NotFound { .. }));
        let reserved = World::new(&[], &[]).with_projects(&[("workspace", serde_json::json!({}))]);
        assert_matches!(reserved.catalog().check(), Err(ProfileError::Reserved(_)));
    }

    #[test]
    fn an_own_block_entry_wins_over_an_allowed_group() {
        let w = World::new(&[], &[("o", serde_json::json!({"allow_lists": ["github"], "block": ["api.github.com"]}))]);
        assert!(w.permits("o", Some("github.com"), "140.82.112.3", 443), "the positive control");
        assert!(!w.permits("o", Some("api.github.com"), "140.82.112.5", 443));
        let r = w.catalog().resolve("o").unwrap();
        assert_eq!(r.explain(Some("api.github.com"), ip("140.82.112.5"), 443), Verdict::Blocked(&Origin::Own { kind: Kind::Local, profile: "o".into() }));
    }

    #[test]
    fn a_preset_extends_only_presets_and_the_workspace() {
        let w = World::new(&[("p", serde_json::json!({"extends": "mine"}))], &[("mine", serde_json::json!({}))]);
        let err = w.catalog().resolve("p").unwrap_err();
        assert_matches!(&err, ProfileError::UnknownBase { known, .. } if known == &vec!["workspace".to_string(), "p".to_string()]);
        assert_matches!(World::new(&[("p", serde_json::json!({"extends": "gateway"}))], &[]).catalog().resolve("p"), Err(ProfileError::UnknownBase { .. }));
        assert_matches!(World::new(&[("p", serde_json::json!({"extends": "p"}))], &[]).catalog().resolve("p"), Err(ProfileError::Cycle { .. }));
        let cyc = World::new(&[("a", serde_json::json!({"extends": "b"})), ("b", serde_json::json!({"extends": "a"}))], &[]);
        let err = cyc.catalog().resolve("a").unwrap_err();
        assert_eq!(err, ProfileError::Cycle { chain: vec!["a".into(), "b".into(), "a".into()] });
        assert!(err.to_string().contains("a → b → a"), "{err}");
    }

    /// `l0 → l1 → … → l{n-1} → workspace`: `n` hops.
    fn chain_of(n: usize) -> World {
        let locals: Vec<(String, serde_json::Value)> = (0..n)
            .map(|i| {
                let base = if i + 1 == n { WORKSPACE.to_string() } else { format!("l{}", i + 1) };
                (format!("l{i}"), serde_json::json!({"extends": base}))
            })
            .collect();
        let refs: Vec<(&str, serde_json::Value)> = locals.iter().map(|(n, j)| (n.as_str(), j.clone())).collect();
        World::new(&[], &refs)
    }

    #[test]
    fn a_chain_is_read_to_its_depth_cap_and_refused_past_it() {
        let at = chain_of(MAX_DEPTH);
        assert_eq!(at.catalog().resolve("l0").unwrap().chain.len(), MAX_DEPTH + 1);
        let past = chain_of(MAX_DEPTH + 1);
        assert_matches!(past.catalog().resolve("l0"), Err(ProfileError::TooDeep { .. }));
        assert!(past.catalog().resolve("l1").is_ok(), "the same chain one hop shorter");
    }

    #[test]
    fn an_unknown_group_or_name_is_refused_naming_what_exists() {
        let w = World::new(&[], &[("x", serde_json::json!({"block_lists": ["nope"]}))]);
        let err = w.catalog().resolve("x").unwrap_err();
        assert_matches!(&err, ProfileError::UnknownGroup { profile, field: "block_lists", handle, known } if profile == "x" && handle == "nope" && known.contains(&"github".to_string()));
        let err = w.catalog().resolve("y").unwrap_err();
        assert_matches!(&err, ProfileError::NotFound { known, .. } if known == &vec!["gateway".to_string(), "workspace".to_string(), "x".to_string()]);
        let mut ws = World::new(&[], &[]);
        ws.workspace.allow_lists.push("gone".into());
        assert_matches!(ws.catalog().resolve(WORKSPACE), Err(ProfileError::UnknownGroup { .. }));
    }

    #[test]
    fn only_the_groups_a_profile_uses_are_parsed() {
        let w = World::new(&[], &[
            ("plain", serde_json::json!({"allow_lists": ["github"]})),
            ("allows-broken", serde_json::json!({"allow_lists": ["broken", "github"]})),
            ("blocks-broken", serde_json::json!({"allow_lists": ["github"], "block_lists": ["broken"]})),
        ]);
        let c = w.catalog();
        assert!(c.resolve("plain").unwrap().skipped.is_empty(), "an unreadable group it does not use never stops it");
        let r = c.resolve("allows-broken").unwrap();
        assert_eq!(r.skipped.len(), 1, "an allowed entry it cannot read is left out");
        assert_eq!(r.skipped[0].entry, "@from-a-newer-build");
        assert!(r.policy().permits(Some("github.com"), ip("140.82.112.3"), 443), "and the rest still applies");
        assert_matches!(c.resolve("blocks-broken"), Err(ProfileError::BadGroupEntry { .. }), "a blocked one refuses");
        let own = World::new(&[], &[("o", serde_json::json!({"allow": ["@nope", "a.lan"], "block": ["b.lan"]}))]);
        assert_eq!(own.catalog().resolve("o").unwrap().skipped.len(), 1);
        let own_block = World::new(&[], &[("o", serde_json::json!({"block": ["b.lan", "@nope"]}))]);
        assert_matches!(own_block.catalog().resolve("o"), Err(ProfileError::BadEntry { field: "block", .. }));
    }

    #[test]
    fn a_name_is_bounded_on_both_sides_and_reserved_names_are_refused() {
        assert!(check_name(&"a".repeat(MAX_NAME_LEN)).is_ok());
        assert_matches!(check_name(&"a".repeat(MAX_NAME_LEN + 1)), Err(ProfileError::BadName(_)));
        for ok in ["a", "0", "front-end", "a-", "corp2"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "Front", "a_b", "a.b", "a b", "é"] {
            assert_matches!(check_name(bad), Err(ProfileError::BadName(_)), "{bad:?}");
        }
        for r in RESERVED {
            assert_matches!(check_name(r), Err(ProfileError::Reserved(_)), "{r}");
        }
    }

    #[test]
    fn a_name_slugs_to_a_handle() {
        assert_eq!(slug("Company git"), "company-git");
        assert_eq!(slug("  Paste sites!! (blocked) "), "paste-sites-blocked");
        assert_eq!(slug("Équipe Données"), "quipe-donn-es");
        assert_eq!(slug("日本"), "");
        assert_eq!(slug("---"), "");
        assert_eq!(slug(&"a".repeat(MAX_NAME_LEN + 10)), "a".repeat(MAX_NAME_LEN));
        let edge = format!("{} b", "a".repeat(MAX_NAME_LEN - 1));
        assert_eq!(slug(&edge), "a".repeat(MAX_NAME_LEN - 1), "a separator never ends the cut");
    }

    proptest! {
        /// A slug is a handle, or empty.
        #[test]
        fn a_slug_is_a_handle_or_empty(name in "\\PC{0,80}") {
            let s = slug(&name);
            prop_assert!(s.is_empty() || is_handle(&s), "{:?} → {:?}", name, s);
        }
    }

    #[test]
    fn a_catalog_is_checked_to_its_profile_cap_and_refused_past_it() {
        let many = |n: usize| -> Vec<(String, serde_json::Value)> { (0..n).map(|i| (format!("p{i}"), serde_json::json!({}))).collect() };
        let refs = |v: &[(String, serde_json::Value)]| -> BTreeMap<String, ProfileDocument> {
            v.iter().map(|(n, j)| (n.clone(), doc(j.clone()))).collect()
        };
        let mut w = World::new(&[], &[]);
        w.presets = refs(&many(MAX_PROFILES));
        w.locals = refs(&many(MAX_PROFILES));
        assert!(w.catalog().check().is_ok());
        w.locals = refs(&many(MAX_PROFILES + 1));
        assert_matches!(w.catalog().check(), Err(ProfileError::TooMany { kind: "local", count: 65 }));
        w.locals = BTreeMap::new();
        w.presets = refs(&many(MAX_PROFILES + 1));
        assert_matches!(w.catalog().check(), Err(ProfileError::TooMany { kind: "preset", .. }));
        let bad = World::new(&[("Bad", serde_json::json!({}))], &[]);
        assert_matches!(bad.catalog().check(), Err(ProfileError::BadName(_)));
        let reserved = World::new(&[], &[("workspace", serde_json::json!({}))]);
        assert_matches!(reserved.catalog().check(), Err(ProfileError::Reserved(_)));
    }

    #[test]
    fn a_profile_holds_entries_to_its_cap_and_is_refused_past_it() {
        let entries = |n: usize| -> Vec<String> { (0..n).map(|i| format!("h{i}.lan")).collect() };
        let mut w = World::new(&[], &[]);
        let half = MAX_ENTRIES / 2;
        w.locals.insert("e".into(), ProfileDocument { allow: entries(half), block: entries(MAX_ENTRIES - half), ..Default::default() });
        assert!(w.catalog().resolve("e").is_ok());
        w.locals.insert("e".into(), ProfileDocument { allow: entries(half + 1), block: entries(MAX_ENTRIES - half), ..Default::default() });
        assert_matches!(w.catalog().resolve("e"), Err(ProfileError::TooManyEntries { count, .. }) if count == MAX_ENTRIES + 1);
        let lists = |n: usize| -> Vec<String> { vec!["github".to_string(); n] };
        w.locals.insert("e".into(), ProfileDocument { allow_lists: lists(MAX_LISTS - 1), block_lists: lists(1), ..Default::default() });
        assert!(w.catalog().resolve("e").is_ok(), "the list cap itself");
        w.locals.insert("e".into(), ProfileDocument { allow_lists: lists(MAX_LISTS), block_lists: lists(1), ..Default::default() });
        assert_matches!(w.catalog().resolve("e"), Err(ProfileError::TooManyLists { count, .. }) if count == MAX_LISTS + 1);
        w.locals.insert("e".into(), ProfileDocument { description: Some("d".repeat(MAX_DESCRIPTION_LEN)), ..Default::default() });
        assert!(w.catalog().resolve("e").is_ok());
        w.locals.insert("e".into(), ProfileDocument { description: Some("d".repeat(MAX_DESCRIPTION_LEN + 1)), ..Default::default() });
        assert_matches!(w.catalog().resolve("e"), Err(ProfileError::DescriptionTooLong(_)));
    }

    #[test]
    fn explain_names_what_decided() {
        let w = World::new(&[], &[("dev", serde_json::json!({"extends": "workspace", "allow": ["git.corp.example"], "block_lists": ["paste-sites"]}))]);
        let r = w.catalog().resolve("dev").unwrap();
        let group = |h: &str, n: &str| Origin::Group { handle: h.into(), name: n.into() };
        assert_eq!(r.explain(Some("example.org"), ip("93.184.215.14"), 443), Verdict::Permitted(Some(&group("internet", "Internet"))));
        let own = Origin::Own { kind: Kind::Local, profile: "dev".into() };
        assert_eq!(r.explain(Some("git.corp.example"), ip("203.0.113.9"), 443), Verdict::Permitted(Some(&own)));
        assert_eq!(r.explain(Some("git.corp.example"), ip("10.1.2.3"), 443), Verdict::Blocked(&group("internal-networks", "Internal networks")));
        assert_eq!(r.explain(Some("pastebin.com"), ip("104.20.1.1"), 443), Verdict::Blocked(&group("paste-sites", "Paste sites")));
        assert_eq!(r.explain(None, ip("127.0.0.1"), 443), Verdict::NotAllowed);
        assert_eq!(r.explain(Some("git.corp.example"), ip("127.0.0.1"), 443), Verdict::LocalAddress, "an allowed name at a local address");
        assert_eq!(r.explain(Some("other.example"), ip("127.0.0.1"), 443), Verdict::NotAllowed, "a name nothing allows");
        assert_eq!(r.explain(None, ip("169.254.169.254"), 80), Verdict::Metadata, "no entry opens it");
        assert_eq!(group("github", "GitHub").to_string(), "GitHub");
        assert_eq!(own.to_string(), "local profile 'dev'");
    }

    // Properties over a small world: six groups, a workspace and one local
    // profile, drawn at random.
    const HANDLES: [&str; 5] = ["internet", "internal-networks", "github", "company-git", "paste-sites"];
    const OWN: [&str; 6] = ["a.corp.example", "*.corp.example", "8.8.8.8", "10.0.0.0/8", "github.com:22", "@internet"];
    const NAMES: [&str; 5] = ["git.corp.example", "github.com", "pastebin.com", "example.org", "a.corp.example"];
    const ADDRS: [&str; 6] = ["10.1.2.3", "140.82.112.3", "8.8.8.8", "127.0.0.1", "192.168.1.1", "2606:4700::1"];

    fn handles() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(prop::sample::select(HANDLES.to_vec()), 0..4).prop_map(|v| v.into_iter().map(String::from).collect())
    }

    fn own() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(prop::sample::select(OWN.to_vec()), 0..3).prop_map(|v| v.into_iter().map(String::from).collect())
    }

    fn document(extends: Option<String>) -> impl Strategy<Value = ProfileDocument> {
        (handles(), handles(), own(), own()).prop_map(move |(allow_lists, block_lists, allow, block)| ProfileDocument {
            extends: extends.clone(),
            allow_lists,
            block_lists,
            allow,
            block,
            description: None,
        })
    }

    fn workspace() -> impl Strategy<Value = WorkspaceLists> {
        (handles(), handles()).prop_map(|(allow_lists, block_lists)| WorkspaceLists { allow_lists, block_lists })
    }

    fn probe() -> impl Strategy<Value = (Option<&'static str>, &'static str, u16)> {
        (prop::option::of(prop::sample::select(NAMES.to_vec())), prop::sample::select(ADDRS.to_vec()), prop::sample::select(vec![22u16, 443, 8080]))
    }

    fn resolve(ws: &WorkspaceLists, local: &ProfileDocument) -> Resolved {
        let groups = groups();
        let presets = BTreeMap::new();
        let locals: BTreeMap<String, ProfileDocument> = [("me".to_string(), local.clone())].into();
        let projects = BTreeMap::new();
        Catalog { groups: &groups, workspace: ws, presets: &presets, locals: &locals, projects: &projects }.resolve("me").unwrap()
    }

    proptest! {
        /// An inheriting profile never permits what its base blocks.
        #[test]
        fn an_inheriting_profile_never_permits_what_its_base_blocks(ws in workspace(), local in document(Some(WORKSPACE.into())), (name, addr, port) in probe()) {
            // The base's blocks, read from the groups themselves, not through the resolver.
            let all = groups();
            let entries: Vec<String> = all.iter().filter(|g| ws.block_lists.contains(&g.handle)).flat_map(|g| g.entries.clone()).collect();
            let base = DestinationSet::parse_union(&entries).unwrap();
            let ip: IpAddr = addr.parse().unwrap();
            let base_blocks = name.is_some_and(|n| base.matches_name(n, port, Mode::Block)) || base.matches_ip(ip, port, Mode::Block);
            if base_blocks {
                prop_assert!(!resolve(&ws, &local).policy().permits(name, ip, port));
            }
        }

        /// A standalone profile's verdict does not depend on the workspace.
        #[test]
        fn a_standalone_profile_does_not_depend_on_the_workspace(a in workspace(), b in workspace(), local in document(None), (name, addr, port) in probe()) {
            let ip: IpAddr = addr.parse().unwrap();
            prop_assert_eq!(resolve(&a, &local).policy().permits(name, ip, port), resolve(&b, &local).policy().permits(name, ip, port));
        }

        /// The order of the group handles does not matter.
        #[test]
        fn the_order_of_the_groups_does_not_matter(ws in workspace(), local in document(Some(WORKSPACE.into())), (name, addr, port) in probe()) {
            let mut reversed = local.clone();
            reversed.allow_lists.reverse();
            reversed.block_lists.reverse();
            let mut ws_rev = ws.clone();
            ws_rev.allow_lists.reverse();
            ws_rev.block_lists.reverse();
            let ip: IpAddr = addr.parse().unwrap();
            prop_assert_eq!(resolve(&ws, &local).policy().permits(name, ip, port), resolve(&ws_rev, &reversed).policy().permits(name, ip, port));
        }
    }
}
