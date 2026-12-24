//! A command whose reader has gone (`ssai licenses | head -1`) ends as it
//! would have, on every system: no crash report, exit code 0.

use std::process::{Command, Stdio};

fn licenses(stdout: Stdio) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ssai")).arg("licenses").stdout(stdout).stderr(Stdio::piped()).output().unwrap()
}

#[test]
fn a_command_whose_reader_has_gone_ends_quietly() {
    // The same command writes something where it is read.
    assert!(licenses(Stdio::piped()).stdout.len() > 100);

    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let done = licenses(writer.into());
    assert_eq!(String::from_utf8_lossy(&done.stderr), "");
    assert_eq!(done.status.code(), Some(0));
}
