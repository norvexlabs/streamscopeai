//! `ssai sandbox exec`: one command as the sandbox account, in its profile —
//! to look at or tidy what a client keeps there (its sessions, its database),
//! which the developer's own account may not reach.

use anyhow::{Context, Result};

use super::launch::{self, Account};
use super::setup;

/// Run `argv` (a program, resolved on the account's `PATH`, and its
/// arguments) as the sandbox account, in its profile, with no input, its
/// output relayed; its exit code. It ends nothing of the account's and grants
/// nothing: the command is started directly ([`launch::run_direct`]). It takes
/// no part in the run lock — a run that starts or ends meanwhile ends the
/// account's processes, this command among them.
pub async fn exec(argv: Vec<String>) -> Result<i32> {
    let Some((program, args)) = argv.split_first() else {
        anyhow::bail!("name the command to run, after `--`");
    };
    let (program, args) = (program.clone(), args.to_vec());
    // The probe signs in and reads the firewall: blocking, as the run is.
    tokio::task::spawn_blocking(move || {
        let ready = setup::probe().map_err(anyhow::Error::msg)?;
        let account = Account { name: ready.record.account, sid: ready.record.account_sid, password: ready.password };
        launch::run_direct(&account, &program, &args).context("run the command as the sandbox account")
    })
    .await?
}
