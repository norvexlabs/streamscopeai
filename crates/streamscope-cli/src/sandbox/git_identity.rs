//! The developer's git identity (`user.name`, `user.email`), which a sandbox
//! gives the agent's git: the agent runs with none of the developer's own git
//! configuration, and git refuses to commit — or makes an identity up — with
//! no identity at all.

use std::path::Path;

/// The developer's global git identity as git gives it in `project` (an
/// `includeIf` for its folder applies), each key when set.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code, reason = "read by the Windows and container sandboxes"))]
pub fn developer(project: &Path) -> Vec<(&'static str, String)> {
    ["user.name", "user.email"].into_iter().filter_map(|key| global_git_config(project, key).map(|v| (key, v))).collect()
}

/// The developer's global git configuration's value for `key` in `cwd`, its
/// includes followed (git reads none for `--global` unless asked), a
/// conditional one as it applies there; `None` when unset or git cannot be
/// run.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code, reason = "read by the Windows and container sandboxes"))]
fn global_git_config(cwd: &Path, key: &str) -> Option<String> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(["config", "--global", "--includes", "--get", key])
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"] {
        cmd.env_remove(var);
    }
    let out = cmd.output().ok()?;
    let v = String::from_utf8(out.stdout).ok()?.trim_end_matches(['\r', '\n']).to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// `entries` (`section.name`, value) as a git configuration file, each value
/// quoted and escaped as git reads it back.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code, reason = "read by the Windows and container sandboxes"))]
pub fn config_text<K: AsRef<str>>(entries: &[(K, String)]) -> String {
    let mut out = String::new();
    let mut section = "";
    for (key, value) in entries {
        let (sec, name) = key.as_ref().split_once('.').unwrap_or(("user", key.as_ref()));
        if sec != section {
            out.push_str(&format!("[{sec}]\n"));
            section = sec;
        }
        let quoted = value.replace('\\', r"\\").replace('"', r#"\""#).replace('\n', r"\n");
        out.push_str(&format!("\t{name} = \"{quoted}\"\n"));
    }
    out
}
