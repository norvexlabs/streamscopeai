//! Line-preserving `KEY=VALUE` env-file merge (Gemini CLI's `~/.gemini/.env`).
//! Comments and unknown lines are kept verbatim; our keys are updated in
//! place or appended. Ownership paths are the variable names.

use anyhow::{bail, Result};

use super::MergeOutcome;
use crate::state::{sha256_hex, OwnedLeaf};

/// [`super::project`] for an env file: the line of each recorded variable
/// (the first, which [`merge`] edits), in the records' order.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub(super) fn project(text: &str, owned: &[OwnedLeaf]) -> String {
    let lines = variables(text);
    let mut out = String::new();
    for record in owned {
        // The last line of a name: what a dotenv loader gives.
        if let Some((name, value)) = lines.iter().rev().find(|(name, _)| *name == record.path) {
            out.push_str(&format!("{name}={value}\n"));
        }
    }
    out
}

/// The `KEY=VALUE` lines of an env file, as [`merge`] reads them: blank lines
/// and `#` comments skipped, both sides trimmed, the value as written.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub(crate) fn variables(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// A variable of an env file as a dotenv loader gives it to the tool: an
/// `export ` before its name dropped, and one pair of matching quotes around
/// its value.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub(crate) fn as_loaded(name: &str, value: &str) -> (String, String) {
    let name = name.strip_prefix("export ").map_or(name, str::trim_start);
    let quoted = |q: char| value.len() >= 2 && value.starts_with(q) && value.ends_with(q);
    let value = if quoted('"') || quoted('\'') { &value[1..value.len() - 1] } else { value };
    (name.to_string(), value.to_string())
}

pub fn merge(
    existing: Option<&str>,
    rendered: &str,
    prev_owned: &[OwnedLeaf],
) -> Result<MergeOutcome> {
    // Parse the rendered body into ordered (key, value) pairs.
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in rendered.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            bail!("rendered env content has a non KEY=VALUE line: {line:?}");
        };
        pairs.push((k.trim().to_string(), v.trim().to_string()));
    }

    let owned: Vec<OwnedLeaf> = pairs
        .iter()
        .map(|(k, v)| OwnedLeaf {
            path: k.clone(),
            entry: None,
            value_hash: sha256_hex(v.as_bytes()),
            state: false,
        })
        .collect();

    let mut lines: Vec<String> = existing
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();

    let key_of = |line: &str| -> Option<String> {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            return None;
        }
        t.split_once('=').map(|(k, _)| k.trim().to_string())
    };
    let value_of = |line: &str| -> Option<String> {
        line.trim().split_once('=').map(|(_, v)| v.trim().to_string())
    };

    // Update in place / append. A paste-me sentinel never overwrites a value
    // the user already filled in: it replaces only the value the last run
    // wrote for that variable.
    for (k, v) in &pairs {
        match lines.iter_mut().find(|l| key_of(l).as_deref() == Some(k)) {
            Some(line) => {
                let current = value_of(line).unwrap_or_default();
                let theirs = current != *v && !super::is_what_we_wrote(prev_owned, k, &sha256_hex(current.as_bytes()));
                if !(super::is_paste_sentinel(v) && theirs) {
                    *line = format!("{k}={v}");
                }
            }
            None => lines.push(format!("{k}={v}")),
        }
    }

    // Removal of previously-owned keys that left the render — unedited only.
    let mut kept_edited = Vec::new();
    for prev in prev_owned {
        if owned.iter().any(|o| o.path == prev.path) {
            continue;
        }
        let Some(idx) = lines
            .iter()
            .position(|l| key_of(l).as_deref() == Some(prev.path.as_str()))
        else {
            continue;
        };
        let current = value_of(&lines[idx]).unwrap_or_default();
        if sha256_hex(current.as_bytes()) == prev.value_hash {
            lines.remove(idx);
        } else {
            kept_edited.push(prev.path.clone());
        }
    }

    let mut contents = lines.join("\n");
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    Ok(MergeOutcome {
        contents,
        owned,
        kept_edited,
        withdrawn: Vec::new(),
    })
}
