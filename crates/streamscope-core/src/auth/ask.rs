//! How a refusal tells a person to ask for what they were refused. The start of
//! each refusal, its status and its code stay as they were: this is a sentence
//! at its end.

/// `name` in a command, unless a shell would read something else in it.
fn in_command(name: &str) -> &str {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-');
    if (1..=200).contains(&name.len()) && name.chars().all(plain) && !name.starts_with('-') { name } else { "<name>" }
}

const PORTAL: &str = "or My access in the portal";

/// The same for a model nobody has and one the workspace does not have.
pub fn model(name: &str) -> String {
    format!(". To ask your administrator for it: `ssai request model {}`, {PORTAL}", in_command(name))
}

pub fn mcp_server(name: &str) -> String {
    format!(". To ask your administrator for it: `ssai request server {}`, {PORTAL}", in_command(name))
}

/// `limit` as `ssai request limit` names it.
pub fn limit(limit: &'static str) -> String {
    format!(". To ask for more: `ssai request limit {limit} <value>`, {PORTAL}")
}
