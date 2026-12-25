//! `ssai request`: ask the administrator for what a sandboxed run is refused,
//! and read the answers.
//!
//! The destinations of the last run come from [`crate::sandbox::refused`]:
//! the agent chose them, so they are shown and picked by the developer, never
//! sent by themselves.

use std::io::IsTerminal;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use streamscope_client_templates::destination::{Destination, DestinationSet, Reach};
use streamscope_client_templates::network_profile::ProfileDocument;
use streamscope_client_templates::skill;

use crate::api::{
    AccessRequest, AccessRequestContent, AccessRequestStatus, ApiClient, CreateAccessRequest, LimitMetric, OwnRequests,
    RequestedLaunch, RequestedVariable,
};
use crate::commands::session::{ask_text, confirm_no, pick_many_ticked, Choice};
use crate::commands::trusted;
use crate::sandbox::refused;
use crate::sandbox::trust::{never_approved, plain, FoundServer, Item, Starts, Why};

#[derive(Subcommand)]
pub enum RequestCommand {
    /// Ask for destinations the sandbox does not reach.
    Network {
        /// `host[:port]`, `*.domain[:port]`, an address or a range (port 443
        /// when absent).
        #[arg(required_unless_present_any = ["last", "profile"])]
        destinations: Vec<String>,
        /// Choose among what your last sandboxed run was refused.
        #[arg(long, conflicts_with_all = ["destinations", "profile"])]
        last: bool,
        /// What this network profile of yours (or `project:<name>`) allows
        /// and the workspace's does not.
        #[arg(long, conflicts_with = "destinations")]
        profile: Option<String>,
        /// Why you need it, in one line: your administrator reads it.
        #[arg(long)]
        reason: Option<String>,
        /// Send without asking (needs --reason).
        #[arg(long, short)]
        yes: bool,
        /// Gateway, when several are provisioned (origin or origin#slug).
        #[arg(long)]
        host: Option<String>,
    },
    /// Ask for a skill your clients can load here, at the content it has now.
    /// Its files are sent: your administrator reads them.
    Skill {
        /// As `ssai skills` lists it.
        name: String,
        #[command(flatten)]
        how: How,
    },
    /// Ask for a local MCP server: one your clients are set up with here, or
    /// a command after `--`. Of its variables only the names are sent.
    Mcp {
        /// As `ssai mcp` lists it, or the name to give the command.
        name: String,
        /// The whole command, for a server that is not set up yet.
        #[arg(last = true)]
        command: Vec<String>,
        #[command(flatten)]
        how: How,
    },
    /// Ask for a model, or for the provider that has it.
    Model {
        /// As you know it. `ssai` cannot tell you whether it exists here.
        name: String,
        #[command(flatten)]
        how: How,
    },
    /// Ask for a remote MCP server (a local one: `ssai request mcp`).
    Server {
        /// Its name, or its address.
        name: String,
        #[command(flatten)]
        how: How,
    },
    /// Ask for an AI client your workspace does not offer.
    Client {
        name: String,
        #[command(flatten)]
        how: How,
    },
    /// Ask to offer a network profile of yours to everyone in your workspace.
    NetworkProfile {
        /// A profile of your `network.json`, or `project:<name>`.
        name: String,
        #[command(flatten)]
        how: How,
    },
    /// Ask for another value of one of your limits in this workspace.
    Limit {
        #[arg(value_enum)]
        limit: LimitMetric,
        /// The value you ask for.
        amount: f64,
        #[command(flatten)]
        how: How,
    },
    /// Ask for an account and a key for a program: a pipeline, a nightly job.
    Key {
        /// What the program is called.
        name: String,
        /// How many days the key works, from when you take it.
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u16).range(1..=365))]
        days: u16,
        #[command(flatten)]
        how: How,
    },
    /// Take back a request that has no answer yet.
    Withdraw {
        /// Its number in `ssai request`, or its id.
        request: String,
        #[arg(long)]
        host: Option<String>,
    },
}

#[derive(clap::Args)]
pub struct How {
    /// Why you need it, in one line.
    #[arg(long)]
    reason: Option<String>,
    /// Send without asking.
    #[arg(long, short)]
    yes: bool,
    /// Gateway, when several are provisioned (origin or origin#slug).
    #[arg(long)]
    host: Option<String>,
}

impl How {
    /// The reason and the developer's word, after they saw what is sent. With
    /// `why`, the reason is asked for when it is not given.
    fn settle(&self, why: bool) -> Result<String> {
        let mut reason = self.reason.as_deref().unwrap_or_default().trim().to_string();
        if !reason.is_empty() {
            valid_reason(&reason).map_err(anyhow::Error::msg)?;
        } else if why {
            if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
                bail!("say why with --reason \"...\": your administrator reads it");
            }
            reason = ask_text("Why do you need it?", "clone the shared library", valid_reason)?;
        }
        if !self.yes {
            if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
                bail!("not at a terminal: add --yes to send it");
            }
            if !confirm_no("Send this to your administrator?")? {
                bail!("not sent");
            }
        }
        Ok(reason)
    }
}

pub async fn run(command: Option<RequestCommand>, host: Option<String>) -> Result<()> {
    match command {
        None => {
            let (target, api) = open(host.as_deref()).await?;
            let all = mine(&api, target.workspace_id).await?;
            print!("{}", list_text(&all));
            if std::io::stdout().is_terminal() {
                let shown: Vec<_> = all.iter().filter(|r| r.unseen).map(|r| r.id).collect();
                mark_seen(&api, &shown).await;
            }
            Ok(())
        }
        Some(RequestCommand::Withdraw { request, host: at }) => {
            let (target, api) = open(at.or(host).as_deref()).await?;
            let all = mine(&api, target.workspace_id).await?;
            let found = pick(&all, &request)?;
            api.withdraw_access_request(found.id).await?;
            println!("Withdrawn: {}", asked_for(&found.content));
            Ok(())
        }
        Some(RequestCommand::Skill { name, how }) => {
            let (target, api) = open(how.host.as_deref().or(host.as_deref())).await?;
            let here = trusted::here(&target)?;
            let (skill, item) = trusted::named(&here.skills, &name, "skill", "ssai skills")?;
            may_ask(item)?;
            let files = skill.files().map_err(|why| anyhow::anyhow!("{} cannot be sent: {}", plain(&name), plain(&why)))?;
            let zip = packed(&files)?;
            println!("You send the skill {} from {}:", plain(&skill.name), plain(&item.places.join(", ")));
            for (path, bytes) in &files {
                println!("  {}  {} bytes", plain(path), bytes.len());
            }
            let reason = how.settle(false)?;
            api.request_skill(target.workspace_id, &reason, zip).await?;
            sent();
            Ok(())
        }
        Some(RequestCommand::Mcp { name, command, how }) => {
            let (target, api) = open(how.host.as_deref().or(host.as_deref())).await?;
            let launch = match command.split_first() {
                Some((command, args)) => RequestedLaunch { command: command.clone(), args: args.to_vec(), env: vec![] },
                None => {
                    let here = trusted::here(&target)?;
                    let (server, item) = trusted::named(&here.servers, &name, "MCP server", "ssai mcp")?;
                    may_ask(item)?;
                    launch_of(server)?
                }
            };
            let words: Vec<&str> = std::iter::once(&launch.command).chain(&launch.args).map(String::as_str).collect();
            let variables: Vec<&str> = launch.env.iter().map(|v| v.name.as_str()).collect();
            if let Some(why) = never_approved(&words, &variables) {
                bail!("{} cannot be approved as it is: {why}", plain(&name));
            }
            println!("You ask for the local MCP server {}:", plain(&name));
            println!("  starts {}", trusted::whole_line(&launch.command, &launch.args));
            if !launch.env.is_empty() {
                let names: Vec<_> = launch.env.iter().map(|v| plain(&v.name)).collect();
                println!("  with the variables {} (their values are not sent)", names.join(", "));
            }
            println!("Your administrator reads this line: it must hold no password or token.");
            send(&target, &api, AccessRequestContent::LocalServer { name, launch }, how.settle(false)?).await
        }
        Some(RequestCommand::Model { name, how }) => {
            by_name(host, how, false, format!("You ask for the model {}.", plain(&name)), AccessRequestContent::Model { name }).await
        }
        Some(RequestCommand::Server { name, how }) => {
            let shown = format!(
                "You ask for the remote MCP server {}.\nYour administrator reads this line: it must hold no password or token.",
                plain(&name)
            );
            by_name(host, how, true, shown, AccessRequestContent::McpServer { name }).await
        }
        Some(RequestCommand::Client { name, how }) => {
            by_name(host, how, false, format!("You ask for the client {}.", plain(&name)), AccessRequestContent::Client { name }).await
        }
        Some(RequestCommand::Limit { limit, amount, how }) => {
            let content = AccessRequestContent::Limit { metric: limit, amount };
            by_name(host, how, false, format!("You ask for {}, for yourself.", in_short(&content)), content).await
        }
        Some(RequestCommand::Key { name, days, how }) => {
            let shown = format!(
                "You ask for an account for {}, with a key that works for {}.\nOnce approved, you take the key in the portal, under Access requests: it is shown once.",
                plain(&name),
                in_days(days)
            );
            by_name(host, how, true, shown, AccessRequestContent::AutomationKey { name, days }).await
        }
        Some(RequestCommand::NetworkProfile { name, how }) => {
            let (target, api) = open(how.host.as_deref().or(host.as_deref())).await?;
            let (name, document) = super::network::to_share(&target.access, &target.host_key, &name)?;
            print!("{}", profile_text(&name, &document));
            send(&target, &api, AccessRequestContent::NetworkProfile { name, document }, how.settle(true)?).await
        }
        Some(RequestCommand::Network { destinations, last, profile, reason, yes, host: at }) => {
            let (target, api) = open(at.or(host).as_deref()).await?;
            let (entries, network_profile) = if last {
                from_last_run(&target)?
            } else if let Some(name) = profile {
                (super::network::beyond_the_workspace(&target.access, &target.host_key, &name)?, Some(name))
            } else {
                (destinations, None)
            };
            let entries = canonical(&entries)?;
            print!("{}", shown(&entries));
            let reason = How { reason, yes, host: None }.settle(true)?;
            send(&target, &api, AccessRequestContent::Network { entries, network_profile }, reason).await
        }
    }
}

/// Ask for something by its name alone. Whether it exists is not said: the
/// gateway takes any name.
async fn by_name(host: Option<String>, how: How, why: bool, shown: String, content: AccessRequestContent) -> Result<()> {
    let (target, api) = open(how.host.as_deref().or(host.as_deref())).await?;
    println!("{shown}");
    send(&target, &api, content, how.settle(why)?).await
}

async fn send(target: &super::run::WorkspaceTarget, api: &ApiClient, content: AccessRequestContent, reason: String) -> Result<()> {
    api.create_access_request(&CreateAccessRequest { workspace_id: target.workspace_id, content, reason }).await?;
    sent();
    Ok(())
}

/// A network profile, as the developer sees what they send of it.
fn profile_text(name: &str, document: &ProfileDocument) -> String {
    let mut out = format!("You ask to offer this network profile to everyone in your workspace, as {}:\n", plain(name));
    let base = document.extends.as_deref();
    out += &format!("  builds on {}\n", base.map_or("no other profile".to_string(), plain));
    for (what, names) in [
        ("allows the list", &document.allow_lists),
        ("blocks the list", &document.block_lists),
        ("allows", &document.allow),
        ("blocks", &document.block),
    ] {
        for n in names {
            out += &format!("  {what} {}{}\n", plain(n), if what == "allows" { reach_note(n) } else { "" });
        }
    }
    out
}

fn sent() {
    println!("Sent. `ssai request` shows the answer, and `ssai run` says when there is one.");
}

/// Say on stderr each answer the developer was not shown yet, one line each.
/// Returns the requests it named, for [`mark_seen`]: none where nobody reads
/// them, so they are told the next time.
pub(crate) fn tell(requests: &OwnRequests) -> Vec<uuid::Uuid> {
    let news = news(&requests.answers, std::io::stderr().is_terminal());
    for (_, line) in &news {
        crate::ui::ssai(line);
    }
    news.into_iter().map(|(id, _)| id).collect()
}

/// How long the gateway may take to note what was shown.
const MARK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Tell the gateway which answers were shown. Best effort and silent: a tool
/// may have the terminal by now, and an answer not marked is told once more.
pub(crate) async fn mark_seen(api: &ApiClient, shown: &[uuid::Uuid]) {
    let _ = tokio::time::timeout(MARK_TIMEOUT, async {
        for some in shown.chunks(100) {
            api.mark_answers_seen(some).await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
}

/// The line of each answer, by its request; none unless somebody `reads` them.
fn news(answers: &[AccessRequest], reads: bool) -> Vec<(uuid::Uuid, String)> {
    let line = |r: &AccessRequest| {
        if !matches!(r.status, AccessRequestStatus::Approved | AccessRequestStatus::Declined) {
            return None;
        }
        let said = if r.answer.is_empty() { String::new() } else { format!(": \"{}\"", plain(&r.answer)) };
        Some((r.id, format!("your request for {} was {}{said}", in_short(&r.content), r.status.label())))
    };
    answers.iter().filter(|_| reads).filter_map(line).collect()
}

/// The most destinations a line names.
const NAMED: usize = 3;

/// What was asked for, within a sentence.
fn in_short(content: &AccessRequestContent) -> String {
    match content {
        AccessRequestContent::Network { entries, .. } => {
            let named = entries.iter().take(NAMED).map(|e| plain(e)).collect::<Vec<_>>().join(", ");
            match entries.len().saturating_sub(NAMED) {
                0 => named,
                more => format!("{named} and {more} more"),
            }
        }
        AccessRequestContent::Skill { name } => format!("the skill {}", plain(name)),
        AccessRequestContent::LocalServer { name, .. } | AccessRequestContent::McpServer { name } => {
            format!("the MCP server {}", plain(name))
        }
        AccessRequestContent::Model { name } => format!("the model {}", plain(name)),
        AccessRequestContent::Client { name } => format!("the client {}", plain(name)),
        AccessRequestContent::NetworkProfile { name, .. } => format!("the network profile {}", plain(name)),
        AccessRequestContent::Limit { metric, amount } => format!("{amount} as your {}", metric.label()),
        AccessRequestContent::AutomationKey { name, .. } => format!("an automation key for {}", plain(name)),
        AccessRequestContent::Other => "something this ssai does not know".to_string(),
    }
}

fn in_days(days: u16) -> String {
    format!("{days} day{}", if days == 1 { "" } else { "s" })
}

fn may_ask(item: &Item) -> Result<()> {
    match item.why {
        Why::Approved | Why::Managed => bail!("nothing to ask for: {} is {}", plain(&item.name), item.reason()),
        // An approval would change nothing: a block wins.
        Why::Blocked => bail!("{} is blocked by your administrator: ask them to lift the block first", plain(&item.name)),
        _ => Ok(()),
    }
}

/// How `server` starts, without the value of any variable.
fn launch_of(server: &FoundServer) -> Result<RequestedLaunch> {
    match &server.starts {
        Starts::Program(l) if !l.is_plain() => bail!(
            "{} has settings beside its command (the folder it starts in, a file of variables), which cannot be approved: \
             take them out first",
            plain(&server.name)
        ),
        Starts::Program(l) => Ok(RequestedLaunch {
            command: l.command.clone(),
            args: l.args.clone(),
            env: l.variables().map(|name| RequestedVariable { name: name.to_string() }).collect(),
        }),
        Starts::Remote { .. } => bail!(
            "{} runs on another computer: ask for it on the gateway with `ssai request server {}`",
            plain(&server.name),
            plain(&server.name)
        ),
        Starts::Script(_) => bail!("{} is a script, which cannot be approved: put its settings in crush.json", plain(&server.name)),
        Starts::Unread(why) => bail!("{} cannot be read: {}", plain(&server.name), plain(why)),
    }
}

/// The most the gateway takes of one skill, packed.
const MAX_ZIP: usize = 2 * 1024 * 1024;

/// `files` as the ZIP that is sent; refused when one of them is made to hold
/// secrets, or when they are no skill the gateway takes.
fn packed(files: &skill::SkillFiles) -> Result<Vec<u8>> {
    let secret = |path: &&String| {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        (name == ".env" || name.starts_with(".env.")) && ![".env.example", ".env.sample", ".env.template"].contains(&name.as_str())
    };
    if let Some(path) = files.keys().find(secret) {
        bail!("{} can hold passwords, so nothing is sent: take it out of the skill first", plain(path));
    }
    skill::header(files).map_err(|e| anyhow::anyhow!("it cannot be approved: {e}"))?;
    let zip = skill::pack(files).map_err(|e| anyhow::anyhow!("it cannot be sent: {e}"))?;
    if zip.len() > MAX_ZIP {
        bail!("it is over 2 MB once packed: your gateway does not take it");
    }
    Ok(zip)
}

async fn open(host: Option<&str>) -> Result<(super::run::WorkspaceTarget, ApiClient)> {
    let target = super::run::workspace_target(host).await?;
    let api = target.open().await?;
    Ok((target, api))
}

async fn mine(api: &ApiClient, workspace: uuid::Uuid) -> Result<Vec<AccessRequest>> {
    let mut all = api.access_requests().await?;
    all.retain(|r| r.workspace_id == workspace);
    Ok(all)
}

fn valid_reason(s: &str) -> Result<(), &'static str> {
    match s.trim().chars().count() {
        0 => Err("say why in one line"),
        1..=500 => Ok(()),
        _ => Err("at most 500 characters"),
    }
}

/// The entries in their stored form, each once; refuses what is no
/// destination or can never be allowed.
fn canonical(entries: &[String]) -> Result<Vec<String>> {
    for e in entries {
        let d = Destination::parse(e).map_err(|why| anyhow::anyhow!("{e:?}: {why}"))?;
        if d.reach() == Reach::Metadata {
            bail!("{e:?} is the cloud metadata address: no sandbox ever reaches it");
        }
    }
    let entries = DestinationSet::parse_union(entries).map_err(|e| anyhow::anyhow!("{e}"))?.canonical();
    if entries.is_empty() {
        bail!("nothing to ask for");
    }
    Ok(entries)
}

/// How much an entry opens, where that is more than one host.
fn reach_note(entry: &str) -> &'static str {
    match Destination::parse(entry).map(|d| d.reach()) {
        Ok(Reach::Subdomains) => "  (every name under it)",
        Ok(Reach::Private) => "  (a private address)",
        Ok(Reach::Internet) => "  (the whole Internet)",
        _ => "",
    }
}

fn shown(entries: &[String]) -> String {
    entries.iter().fold("You ask for:\n".to_string(), |out, e| out + &format!("  {e}{}\n", reach_note(e)))
}

/// What the developer picks among what the last run of this gateway was
/// refused, and the network profile it ran with.
fn from_last_run(target: &super::run::WorkspaceTarget) -> Result<(Vec<String>, Option<String>)> {
    let Some(last) = refused::read()?.filter(|l| l.proxy_origins == target.proxy_origins) else {
        bail!("no sandboxed run on {} was refused a destination that can be asked for", target.host_key);
    };
    println!(
        "Refused in the last run of {} in {} ({}). The agent chose these addresses: ask only for those you know.",
        plain(&last.command),
        plain(&last.project),
        last.at.format("%Y-%m-%d %H:%M UTC")
    );
    if !std::io::stdin().is_terminal() {
        bail!("not at a terminal: name them instead: ssai request network {}", last.destinations.join(" "));
    }
    let items: Vec<_> = last.destinations.iter().map(|d| Choice::new(d.as_str())).collect();
    let picked = pick_many_ticked("Which do you ask for?", &items, 0, &[])?;
    if picked.is_empty() {
        bail!("nothing chosen, nothing sent");
    }
    Ok((picked.into_iter().filter_map(|i| last.destinations.get(i).cloned()).collect(), last.network_profile))
}

fn pick<'a>(all: &'a [AccessRequest], named: &str) -> Result<&'a AccessRequest> {
    let found = match named.parse::<usize>() {
        Ok(n) => n.checked_sub(1).and_then(|i| all.get(i)),
        Err(_) => all.iter().find(|r| r.id.to_string() == named),
    };
    let found = found.with_context(|| format!("no request {named:?}: `ssai request` lists yours"))?;
    if found.status != AccessRequestStatus::Open {
        bail!("it is {} already", found.status.label());
    }
    Ok(found)
}

fn asked_for(content: &AccessRequestContent) -> String {
    match content {
        AccessRequestContent::Network { entries, .. } => format!("network {}", entries.join(", ")),
        AccessRequestContent::Skill { name } => format!("skill {}", plain(name)),
        AccessRequestContent::LocalServer { name, launch } => {
            format!("MCP server {}: {}", plain(name), trusted::whole_line(&launch.command, &launch.args))
        }
        AccessRequestContent::Model { name } => format!("model {}", plain(name)),
        AccessRequestContent::McpServer { name } => format!("remote MCP server {}", plain(name)),
        AccessRequestContent::Client { name } => format!("client {}", plain(name)),
        AccessRequestContent::NetworkProfile { name, .. } => format!("network profile {}", plain(name)),
        AccessRequestContent::Limit { metric, amount } => format!("{}: {amount}", metric.label()),
        AccessRequestContent::AutomationKey { name, days } => format!("automation key for {}, {}", plain(name), in_days(*days)),
        AccessRequestContent::Other => "something this ssai does not know (update it: ssai update)".to_string(),
    }
}

fn list_text(all: &[AccessRequest]) -> String {
    if all.is_empty() {
        return "You asked for nothing in this workspace yet.\n\
                `ssai request network <host>` asks for a destination the sandbox refuses,\n\
                `ssai request skill <name>` for a skill, `ssai request mcp <name>` for a local MCP server,\n\
                `ssai request model <name>` for a model, `ssai request server <name>` for a remote MCP server.\n\
                `ssai request --help` lists the others.\n"
            .to_string();
    }
    let mut out = String::new();
    for (i, r) in all.iter().enumerate() {
        out.push_str(&format!(
            "{:>3}  {:<9}  {}  {}\n",
            i + 1,
            r.status.label(),
            r.created_at.format("%Y-%m-%d"),
            asked_for(&r.content)
        ));
        if !r.answer.is_empty() {
            out.push_str(&format!("     answer: {}\n", plain(&r.answer)));
        }
        if r.key_ready {
            out.push_str("     its key waits for you in the portal, under Access requests\n");
        }
    }
    if all.iter().any(|r| r.status == AccessRequestStatus::Approved) {
        out.push_str("What is approved applies from your next `ssai run`.\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(status: &str, answer: &str) -> AccessRequest {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::new_v4(), "workspace_id": uuid::Uuid::nil(), "workspace_name": "dev",
            "content": {"kind": "network", "entries": ["git.example.com:22"]}, "reason": "clone",
            "status": status, "answer": answer, "created_at": "2026-12-24T10:00:00Z", "decided_at": null,
        }))
        .unwrap()
    }

    #[test]
    fn only_an_open_request_is_withdrawn_by_its_number_or_id() {
        let all = [request("open", ""), request("declined", "use the mirror")];
        assert_eq!(pick(&all, "1").unwrap().id, all[0].id);
        assert_eq!(pick(&all, &all[0].id.to_string()).unwrap().id, all[0].id);
        assert!(pick(&all, "2").unwrap_err().to_string().contains("declined"));
        for unknown in ["0", "3", "x"] {
            assert!(pick(&all, unknown).is_err(), "{unknown}");
        }
    }

    #[test]
    fn the_list_says_the_state_the_answer_and_when_it_applies() {
        assert!(list_text(&[]).contains("ssai request network"));
        let text = list_text(&[request("declined", "use the\u{1b}[2J mirror")]);
        assert!(text.contains("declined") && text.contains("git.example.com:22") && !text.contains('\u{1b}'), "{text}");
        assert!(!text.contains("next `ssai run`"), "{text}");
        assert!(list_text(&[request("approved", "")]).contains("next `ssai run`"));
    }

    #[test]
    fn an_answer_is_one_line_and_nothing_typed_reaches_the_terminal_raw() {
        let said = |r: AccessRequest| news(&[r], true).into_iter().map(|(_, line)| line).collect::<Vec<_>>();
        assert_eq!(said(request("approved", "")), ["your request for git.example.com:22 was approved"]);
        assert_eq!(
            said(request("declined", "it's\u{1b}[2J on\nthe mirror")),
            [r#"your request for git.example.com:22 was declined: "it's\u{1b}[2J on\nthe mirror""#]
        );
        let of = |content: serde_json::Value| in_short(&serde_json::from_value(content).unwrap());
        assert_eq!(of(serde_json::json!({"kind": "network", "entries": ["a.x", "b.x", "c.x"]})), "a.x, b.x, c.x");
        assert_eq!(of(serde_json::json!({"kind": "network", "entries": ["a.x", "b.x", "c.x", "d.x"]})), "a.x, b.x, c.x and 1 more");
        assert_eq!(of(serde_json::json!({"kind": "skill", "name": "p\u{7}df"})), "the skill p\\u{7}df");
        assert_eq!(of(serde_json::json!({"kind": "local_server", "name": "db"})), "the MCP server db");
        for (kind, said) in [
            ("model", "the model x"),
            ("mcp_server", "the MCP server x"),
            ("client", "the client x"),
            ("network_profile", "the network profile x"),
        ] {
            assert_eq!(of(serde_json::json!({"kind": kind, "name": "x"})), said);
        }
        assert_eq!(
            of(serde_json::json!({"kind": "limit", "metric": "tokens_per_minute", "amount": 200000.0})),
            "200000 as your tokens per minute"
        );
        assert_eq!(of(serde_json::json!({"kind": "automation_key", "name": "x", "days": 9})), "an automation key for x");
    }

    #[test]
    fn only_an_answer_somebody_reads_is_told_and_then_marked() {
        let all = [request("approved", ""), request("open", ""), request("withdrawn", ""), request("declined", "")];
        let ids = |reads| news(&all, reads).into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        assert_eq!(ids(true), [all[0].id, all[3].id]);
        assert!(ids(false).is_empty());
    }

    #[test]
    fn a_shared_profile_is_shown_whole_before_it_is_sent() {
        let document = serde_json::from_value(serde_json::json!({
            "extends": "workspace", "allow_lists": ["company-git"], "block_lists": ["paste-sites"],
            "allow": ["*.example.com"], "block": ["bad.example"],
        }))
        .unwrap();
        let text = profile_text("deploy", &document);
        for line in ["as deploy:", "builds on workspace", "allows the list company-git", "blocks the list paste-sites", "blocks bad.example"] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(text.contains("allows *.example.com  (every name under it)"), "{text}");
    }

    #[test]
    fn a_key_that_waits_is_said_until_it_is_taken() {
        let mut r = request("approved", "");
        r.content = AccessRequestContent::AutomationKey { name: "nightly".into(), days: 1 };
        assert!(!list_text(std::slice::from_ref(&r)).contains("waits for you"));
        r.key_ready = true;
        let text = list_text(&[r]);
        assert!(text.contains("automation key for nightly, 1 day\n") && text.contains("waits for you in the portal"), "{text}");
    }

    #[test]
    fn a_later_kind_of_request_is_listed_and_not_an_error() {
        let c: AccessRequestContent = serde_json::from_value(serde_json::json!({"kind": "later", "x": 1})).unwrap();
        assert!(asked_for(&c).contains("ssai update"));
    }

    #[test]
    fn what_can_never_be_allowed_is_refused_before_it_is_sent() {
        let of = |s: &str| canonical(&[s.to_string()]);
        assert!(of("git.example.com:22").is_ok());
        assert!(of("169.254.169.254").is_err());
        assert!(of("https://x/y").is_err());
        assert!(canonical(&[]).is_err());
        assert_eq!(canonical(&["A.example".into(), "a.example".into()]).unwrap().len(), 1);
    }

    #[test]
    fn a_skill_with_a_file_of_secrets_is_not_sent() {
        let of = |extra: &str| {
            let md = b"---\nname: x\ndescription: d\n---\nhi\n".to_vec();
            packed(&[("SKILL.md".to_string(), md), (extra.to_string(), b"A=1".to_vec())].into())
        };
        for bad in [".env", "sub/.env", ".ENV", ".env.local"] {
            assert!(of(bad).is_err(), "{bad}");
        }
        for fine in [".env.example", "env.md", "sub/environment"] {
            assert!(of(fine).is_ok(), "{fine}");
        }
        assert!(packed(&[("ship.md".to_string(), b"a command".to_vec())].into()).is_ok());
        assert!(packed(&[("ship.txt".to_string(), b"no skill".to_vec())].into()).is_err());
    }

    #[test]
    fn a_reason_is_one_to_five_hundred_characters() {
        assert!(valid_reason("  ").is_err());
        assert!(valid_reason(&"é".repeat(500)).is_ok());
        assert!(valid_reason(&"é".repeat(501)).is_err());
    }
}
