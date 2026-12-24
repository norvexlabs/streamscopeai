//! `ssai sandbox exec`: one command as the sandbox account, as a run starts
//! the client — in the current folder when a project granted to the account
//! holds it, git trusting that project, with a run's environment — to look
//! at or tidy what a client keeps there (its sessions, its database), which
//! the developer's own account may not reach.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::launch::{self, Account};
use crate::sandbox::profiles::AgentProfile;
use super::{acl, prepare, setup};

/// Run `argv` (a program, resolved on the `PATH` a run gives, and its
/// arguments) as the sandbox account, with no input, its output relayed; its
/// exit code. It starts in `cwd` when a granted project holds it ([`holding`]),
/// git trusting each such project as a run does; else in the account's profile,
/// said so; with `agent`, its configuration variables as a run of it sets
/// them ([`prepare::config_vars`]), so the client finds the files a run of it
/// keeps. It ends nothing of the account's and grants nothing: the command
/// is started directly ([`launch::run_direct`]). It takes no part in the run
/// lock — a run that starts or ends meanwhile ends the account's processes,
/// this command among them.
pub async fn exec(argv: Vec<String>, cwd: PathBuf, agent: Option<&'static AgentProfile>) -> Result<i32> {
    let Some((program, args)) = argv.split_first() else {
        anyhow::bail!("name the command to run, after `--`");
    };
    let (program, args) = (program.clone(), args.to_vec());
    // The probe signs in and reads the firewall: blocking, as the run is.
    tokio::task::spawn_blocking(move || {
        let ready = setup::probe().map_err(anyhow::Error::msg)?;
        let account = Account { name: ready.record.account, sid: ready.record.account_sid, password: ready.password };
        let projects = acl::granted_projects(&acl::record_path()?)?;
        let holding = holding(&cwd, &projects);
        let (dir, given) = if holding.is_empty() {
            crate::ui::warn(
                "",
                format_args!(
                    "no project granted to the sandbox account holds {} — the command starts in the account's \
                     profile (`ssai sandbox status` lists the granted projects)",
                    cwd.display()
                ),
            );
            (None, Vec::new())
        } else {
            // A home folder granted by an older ssai is no project any more.
            crate::places::check(&cwd)?;
            // Each project holding the folder trusted, as the run of
            // whichever one a client there is confined to trusts it.
            let mut given = Vec::new();
            for root in &holding {
                let vars = prepare::git_trust_vars(&given, root)?;
                given.extend(vars);
            }
            (Some(cwd.as_path()), given)
        };
        // The client's variables first, as a run sets them ahead of its own.
        let mut env = match agent {
            Some(agent) => {
                let profile = super::run::profile_dir()?;
                let appdata = crate::state::UserDirs::current()?.appdata.map(|d| dunce::canonicalize(&d).unwrap_or(d));
                let copies = prepare::copies_dir().ok();
                prepare::config_vars(agent, &profile, appdata.as_deref(), copies.as_deref())
            }
            None => Vec::new(),
        };
        env.push((crate::sandbox::PATH_ALONE.into(), "1".into()));
        env.extend(given);
        // A run refreshing a copy the command reads holds the run lock
        // exclusively: the command waits until it is done (taking the lock
        // shared), and lets go once its process exists — a run starting after
        // that ends it before any refresh, as it ends every process of the
        // account; held for the command's life, the lock would keep a run
        // that ends from ending what its agent left.
        let hold = super::leftovers::RunHold::wait_shared(&super::leftovers::run_lock()?).context("wait for the sandbox's run lock")?;
        launch::run_direct(&account, &program, &args, dir, &env, move || drop(hold)).context("run the command as the sandbox account")
    })
    .await?
}

/// The granted projects holding `cwd` (a nested one beside its parent: a run
/// from the folder may be confined to either).
fn holding<'a>(cwd: &Path, projects: &'a [PathBuf]) -> Vec<&'a Path> {
    projects.iter().filter(|root| super::run::within(cwd, root)).map(PathBuf::as_path).collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    #[test]
    fn a_command_starts_in_a_folder_every_granted_project_holding_it_is_trusted_for() {
        let projects = [PathBuf::from(r"C:\src\app"), PathBuf::from(r"C:\src\app\sub"), PathBuf::from(r"C:\src\other")];
        let at = |cwd: &str| super::holding(Path::new(cwd), &projects).into_iter().map(Path::to_path_buf).collect::<Vec<_>>();
        assert_eq!(at(r"C:\src\app"), [projects[0].clone()]);
        assert_eq!(at(r"c:\SRC\App\docs"), [projects[0].clone()], "compared without case");
        assert_eq!(at(r"C:\src\app\sub\x"), [projects[0].clone(), projects[1].clone()], "the parent and the nested one");
        // Positive control above; a sibling sharing a prefix, a parent and
        // another drive are held by none.
        assert!(at(r"C:\src\application").is_empty());
        assert!(at(r"C:\src").is_empty());
        assert!(at(r"D:\src\app").is_empty());
    }
}
