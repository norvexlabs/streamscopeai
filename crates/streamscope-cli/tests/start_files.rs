//! A login shell in the native sandbox, whose start files hold what the run may not
//! read: bash must not say so before the output of each command (a model takes that for
//! a command that failed), and the files stay unread.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

/// What `bash -c script` (`-lc` for a login shell) writes, the sandbox letting it read
/// the system and `granted`, in the home `home`.
fn bash(home: &Path, granted: &[&Path], flag: &str, script: &str) -> (String, String, Option<i32>) {
    let system = ["/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/dev"].map(Path::new);
    let policy = serde_json::json!({
        "net_connect": [], "fs_rw": ["/dev/null"], "fs_deny": [],
        "fs_ro": system.iter().chain(granted).filter(|p| p.exists()).collect::<Vec<_>>(),
    });
    let done = Command::new(env!("CARGO_BIN_EXE_ssai"))
        .args(["__run-confined", &policy.to_string(), "--", "bash", flag, script])
        .env("HOME", home)
        .current_dir("/usr")
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (text(&done.stdout), text(&done.stderr), done.status.code())
}

#[test]
fn a_login_shell_is_silent_about_start_files_it_may_not_read() {
    let home = std::env::temp_dir().canonicalize().unwrap().join(format!("ssai-login-shell-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let (profile, other) = (home.join(".profile"), home.join("other"));
    std::fs::write(&profile, "echo from the profile\n").unwrap();
    std::fs::write(&other, "echo from another file\n").unwrap();

    let silent = (String::from("done\n"), String::new(), Some(0));
    assert_eq!(bash(&home, &[], "-lc", "echo done"), silent);
    // It stays unread, and no other file is said to be gone.
    let (out, err, _) = bash(&home, &[], "-c", "cat ~/.profile; (. ~/other)");
    assert_eq!(out, "");
    assert!(err.contains("other: Permission denied"), "{err}");
    // One the run may read is read.
    let (out, err, _) = bash(&home, &[&profile], "-lc", "echo done");
    assert_eq!((out.as_str(), err.as_str()), ("from the profile\ndone\n", ""));
    std::fs::remove_dir_all(&home).unwrap();
}
