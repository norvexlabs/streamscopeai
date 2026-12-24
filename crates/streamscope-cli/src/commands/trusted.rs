//! `ssai skills` and `ssai mcp`: what the clients on this computer could load
//! here, how it stands in the workspace, and the developer's own trust.

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Subcommand;

use streamscope_client_templates::skill;

use crate::commands::project_network::project_key;
use crate::commands::run::{gateway_origins, WorkspaceTarget};
use crate::commands::session::{confirm_no, pick, Choice};
use crate::sandbox::trust::{self, plain, store, FoundServer, FoundSkill, Item, Rules, Starts, Trust, Verdict, Why};

#[derive(Subcommand)]
pub enum SkillsCommand {
    /// The skills your clients can load here, and how each stands.
    List {
        #[arg(long)]
        host: Option<String>,
    },
    /// Add a skill your workspace approves: written now, kept up to date by
    /// `ssai sync`.
    Add {
        name: String,
        #[arg(long)]
        host: Option<String>,
    },
    /// Remove a skill you added.
    Remove {
        name: String,
        #[arg(long)]
        host: Option<String>,
    },
    /// Trust a skill yourself, at the content it has now.
    Trust {
        name: String,
        /// Do not ask.
        #[arg(long, short)]
        yes: bool,
        #[arg(long)]
        host: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum McpCommand {
    /// The local MCP servers your clients are set up with here, and how each
    /// stands.
    List {
        #[arg(long)]
        host: Option<String>,
    },
    /// Trust a server yourself, as it starts now.
    Trust {
        name: String,
        /// Do not ask.
        #[arg(long, short)]
        yes: bool,
        #[arg(long)]
        host: Option<String>,
    },
}

/// What is found here, held against `target`'s workspace.
pub struct Here {
    pub skills: Vec<(FoundSkill, Item)>,
    pub servers: Vec<(FoundServer, Item)>,
    pub project: PathBuf,
    pub approved: Trust,
}

pub fn here(target: &WorkspaceTarget) -> Result<Here> {
    let project = crate::state::project_here()?;
    let approved = Trust { skills: Some(target.access.skills.clone()), local_mcp: Some(target.access.local_mcp.clone()) };
    let mut trust = approved.clone();
    let elsewhere = super::installed_skills::approved_elsewhere(&target.host_key, target.workspace_id);
    trust.skills.iter_mut().for_each(|s| s.approved.extend(elsewhere.iter().cloned()));
    // A file that does not read counts as no trust, so `trust` can replace it.
    let own = store::read(&store::path()?).unwrap_or_else(|e| {
        crate::ui::warn("", format_args!("what you trusted yourself is not counted: {e:#}"));
        store::OwnTrust::default()
    });
    let rules = Rules {
        trust,
        own: Some(own.for_project(&project_key(&project))),
        gateway: gateway_origins(&target.host_key, &target.proxy_origins),
        workspace: Some((target.host_key.clone(), target.workspace_id)),
    };
    let (skills, servers) = trust::look(&rules, &project)?;
    Ok(Here { skills, servers, project, approved })
}

/// The one of `all` called `name`; asked for when several are.
pub fn named<'a, T>(all: &'a [(T, Item)], name: &str, what: &str, list: &str) -> Result<&'a (T, Item)> {
    let found: Vec<_> = all.iter().filter(|(_, item)| item.name == name).collect();
    let shown = plain(name);
    match found.as_slice() {
        [] => bail!("no {what} called \"{shown}\" here: `{list}` lists them"),
        [one] => Ok(one),
        several if std::io::stdin().is_terminal() => {
            let choices: Vec<_> = several.iter().map(|(_, i)| Choice::new(plain(&i.places.join(", ")))).collect();
            let at = pick(&format!("Several are called \"{shown}\". Which one?"), &choices)?;
            several.get(at).copied().context("nothing chosen")
        }
        several => bail!(
            "{} are called \"{shown}\", in {}: run this at a terminal to choose",
            several.len(),
            several.iter().map(|(_, i)| plain(&i.places.join(", "))).collect::<Vec<_>>().join("; ")
        ),
    }
}

fn agreed(question: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        bail!("not at a terminal: add --yes once you have looked at it");
    }
    if !confirm_no(question)? {
        bail!("nothing changed");
    }
    Ok(())
}

pub async fn skills(command: Option<SkillsCommand>) -> Result<()> {
    match command.unwrap_or(SkillsCommand::List { host: None }) {
        SkillsCommand::List { host } => {
            let here = here(&crate::commands::run::workspace_target(host.as_deref()).await?)?;
            let approved = here.approved.skills.unwrap_or_default().approved;
            let absent: Vec<_> = approved
                .iter()
                .filter(|a| !here.skills.iter().any(|(s, _)| s.hash.as_ref() == Ok(&a.hash) || s.name == a.name))
                .collect();
            let missing: Vec<&str> = absent.iter().map(|a| a.name.as_str()).collect();
            print!("{}", list_text(here.skills.iter().map(|(_, i)| i), &missing, "skill", "ssai skills trust", "ssai request skill"));
            if absent.iter().any(|a| a.installed) {
                println!("`ssai sync` writes those installed for everyone.");
            }
            if absent.iter().any(|a| !a.installed && skill::is_skill_name(&a.name)) {
                println!("`ssai skills add <name>` adds one.");
            }
        }
        SkillsCommand::Add { name, host } => choose(&name, host.as_deref(), true).await?,
        SkillsCommand::Remove { name, host } => choose(&name, host.as_deref(), false).await?,
        SkillsCommand::Trust { name, yes, host } => {
            let here = here(&crate::commands::run::workspace_target(host.as_deref()).await?)?;
            let (skill, item) = named(&here.skills, &name, "skill", "ssai skills")?;
            may_be_trusted(item)?;
            let hash = skill.hash.as_ref().map_err(|why| anyhow::anyhow!("{} cannot be trusted: {}", plain(&name), plain(why)))?;
            let files = skill.files().map_err(anyhow::Error::msg)?;
            println!("skill {} in {}:", plain(&skill.name), plain(&item.places.join(", ")));
            for (path, bytes) in &files {
                println!("  {}  {} bytes", plain(path), bytes.len());
            }
            agreed("Did you read it, and do you trust it as it is now?", yes)?;
            store::record(&store::path()?, |t| t.trust_skill(&skill.name, hash))?;
            println!("Trusted. When its files change, ssai names it again.");
        }
    }
    Ok(())
}

async fn choose(name: &str, host: Option<&str>, have: bool) -> Result<()> {
    let target = crate::commands::run::workspace_target(host).await?;
    let setup = super::installed_skills::SetUp { gateway: &target.host_key, workspace: target.workspace_id, manifests: vec![target.manifest.clone()] };
    super::installed_skills::choose(&target.open().await?, &setup, name, have).await
}

pub async fn mcp(command: Option<McpCommand>) -> Result<()> {
    match command.unwrap_or(McpCommand::List { host: None }) {
        McpCommand::List { host } => {
            let here = here(&crate::commands::run::workspace_target(host.as_deref()).await?)?;
            let approved = here.approved.local_mcp.unwrap_or_default().approved;
            let missing: Vec<&str> = approved
                .iter()
                .filter(|a| !here.servers.iter().any(|(s, _)| matches!(&s.starts, Starts::Program(l) if l.differs(&a.launch).is_none())))
                .map(|a| a.slug.as_str())
                .collect();
            print!("{}", list_text(here.servers.iter().map(|(_, i)| i), &missing, "local MCP server", "ssai mcp trust", "ssai request mcp"));
        }
        McpCommand::Trust { name, yes, host } => {
            let here = here(&crate::commands::run::workspace_target(host.as_deref()).await?)?;
            let (server, item) = named(&here.servers, &name, "MCP server", "ssai mcp")?;
            may_be_trusted(item)?;
            let print = server.starts.fingerprint(server.project).with_context(|| format!("{} cannot be trusted: {}", plain(&name), item.reason()))?;
            println!("MCP server {} in {}:", plain(&server.name), plain(&item.places.join(", ")));
            match &server.starts {
                Starts::Program(l) => {
                    println!("  starts {}", whole_line(l.command.as_str(), &l.args));
                    for setting in l.settings() {
                        println!("  with {setting}");
                    }
                }
                Starts::Remote { origin, path } => println!("  connects to {}{}", plain(origin), plain(path)),
                Starts::Script(_) => println!("  a script the tool runs when it starts: read it before you trust it"),
                Starts::Unread(_) => {}
            }
            agreed("Do you trust it as it starts now?", yes)?;
            let project = server.project.then(|| project_key(&here.project));
            store::record(&store::path()?, |t| t.trust_server(project.as_deref(), &server.name, &print))?;
            println!("Trusted. When how it starts changes, ssai names it again.");
        }
    }
    Ok(())
}

/// The whole command, each word quoted as needed: the developer decides on it,
/// so nothing of it is left out.
pub fn whole_line(command: &str, args: &[String]) -> String {
    plain(&streamscope_client_templates::local_command_line(command, args, &[]))
}

/// A block, an approval and a Locked workspace leave the developer nothing to
/// decide.
fn may_be_trusted(item: &Item) -> Result<()> {
    match item.why {
        Why::Blocked => bail!("{} is blocked by your administrator", plain(&item.name)),
        Why::Approved | Why::Managed | Why::Trusted => bail!("nothing to do: {}", item.reason()),
        Why::Unread(_) => bail!("{} cannot be trusted: {}", plain(&item.name), item.reason()),
        _ if item.verdict == Verdict::Refused => {
            bail!("in your workspace only what your administrator approved starts: trusting {} would change nothing", plain(&item.name))
        }
        _ => Ok(()),
    }
}

fn list_text<'a>(items: impl Iterator<Item = &'a Item>, missing: &[&str], what: &str, trust: &str, ask: &str) -> String {
    let mut out = String::new();
    let (mut askable, mut trustable) = (false, false);
    for item in items {
        askable |= matches!(item.why, Why::Unknown | Why::Changed | Why::OtherVersion | Why::Differs(_));
        trustable |= may_be_trusted(item).is_ok();
        out.push_str(&format!("{}  {}\n", plain(&item.name), item.reason()));
        if let Some(starts) = &item.starts {
            out.push_str(&format!("    {starts}\n"));
        }
        for place in &item.places {
            out.push_str(&format!("    {}\n", plain(place)));
        }
    }
    if out.is_empty() {
        out = format!("No {what} here.\n");
    }
    match (trustable, askable) {
        (true, true) => out.push_str(&format!("\n`{trust} <name>` trusts one yourself, `{ask} <name>` asks your administrator.\n")),
        (true, false) => out.push_str(&format!("\n`{trust} <name>` trusts one yourself.\n")),
        (false, true) => out.push_str(&format!("\n`{ask} <name>` asks your administrator.\n")),
        (false, false) => {}
    }
    if !missing.is_empty() {
        let names: Vec<_> = missing.iter().map(|n| plain(n)).collect();
        out.push_str(&format!("\nApproved in your workspace and not here: {}\n", names.join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::trust::Kind;

    fn item(name: &str, why: Why) -> Item {
        Item { kind: Kind::Skill, name: name.into(), places: vec!["~/.agents/skills/x".into()], starts: None, verdict: Verdict::Named, why, source: trust::Source::Here }
    }

    #[test]
    fn the_list_offers_a_next_step_only_for_what_is_not_decided() {
        let text = |items: &[Item], missing: &[&str]| list_text(items.iter(), missing, "skill", "ssai skills trust", "ssai request skill");
        assert_eq!(text(&[], &[]), "No skill here.\n");
        assert!(!text(&[item("pdf", Why::Approved), item("x", Why::Blocked)], &[]).contains("ssai skills trust"));
        let refused = Item { verdict: Verdict::Refused, ..item("x", Why::Unknown) };
        assert!(may_be_trusted(&refused).is_err(), "in Locked the developer's trust counts for nothing");
        let locked = text(&[refused], &[]);
        assert!(!locked.contains("trust") && locked.contains("ssai request skill <name>"), "{locked}");
        for (why, asks) in [(Why::Remote, false), (Why::Script, false), (Why::Unread("x".into()), false), (Why::OtherVersion, true)] {
            assert_eq!(text(&[item("x", why.clone())], &[]).contains("ssai request skill"), asks, "{why:?}");
        }
        assert!(may_be_trusted(&item("x", Why::Unread("x".into()))).is_err(), "what does not read is not trusted");
        let shown = text(&[item("p\u{1b}df", Why::Changed)], &["docx"]);
        assert!(shown.contains("ssai skills trust <name>") && shown.contains("not here: docx") && !shown.contains('\u{1b}'), "{shown}");
    }

    #[test]
    fn what_is_decided_is_not_trusted_again() {
        for why in [Why::Blocked, Why::Approved, Why::Trusted, Why::Managed] {
            assert!(may_be_trusted(&item("x", why)).is_err());
        }
        assert!(may_be_trusted(&item("x", Why::Unknown)).is_ok() && may_be_trusted(&item("x", Why::OtherVersion)).is_ok());
    }

    #[test]
    fn a_name_that_is_not_here_is_said_and_one_of_two_is_never_guessed() {
        let two = [((), item("a", Why::Unknown)), ((), item("a", Why::Changed)), ((), item("b", Why::Unknown))];
        assert!(named(&two, "c", "skill", "ssai skills").unwrap_err().to_string().contains("ssai skills"));
        assert_eq!(named(&two, "b", "skill", "ssai skills").unwrap().1.name, "b");
        if !std::io::stdin().is_terminal() {
            assert!(named(&two, "a", "skill", "ssai skills").is_err());
        }
    }
}
