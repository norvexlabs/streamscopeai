//! `ssai access`: what the developer has in a workspace, what they do there on
//! their own, and the command that asks for the rest. The portal's My access
//! shows the same answer.

use anyhow::Result;
use streamscope_client_templates::trust::TrustMode;

use crate::api::{AccessItem, AccessItems, LimitLayer, PortalAccess, TrustedItems};
use crate::sandbox::trust::plain;

pub async fn run(host: Option<String>) -> Result<()> {
    let target = super::run::workspace_target(host.as_deref()).await?;
    let api = target.open().await?;
    let access = api.access(target.workspace_id).await?;
    print!("{}", text(&access));
    Ok(())
}

/// The most models a provider is shown with.
const MODELS: usize = 5;

fn text(a: &PortalAccess) -> String {
    let mut out = format!("Your access in the workspace {}\n", plain(&a.workspace_name));
    items(&mut out, "Models", &a.models, "ssai request model <name>");
    items(&mut out, "MCP servers on the gateway", &a.mcp_servers, "ssai request server <name>");
    items(&mut out, "AI clients", &a.clients, "ssai request client <name>");
    trusted(&mut out, "Skills", &a.skills, "skills", "ssai request skill <name>");
    trusted(&mut out, "Local MCP servers", &a.local_mcp, "mcp", "ssai request mcp <name>");

    title(&mut out, "Network of the sandbox");
    line(&mut out, "you have", &names(std::iter::once("the workspace's profile".to_string()).chain(a.network.offered.iter().map(|n| plain(n)))));
    if a.network.own_profiles {
        let shown = if a.network.own_profiles_shown { " (your administrator is told when a run uses one that opens more than the workspace's)" } else { "" };
        line(&mut out, "on your own", &format!("network profiles of your own, in network.json{shown}"));
    }
    line(&mut out, "to ask", "ssai request network <host>");

    title(&mut out, "API keys");
    if a.personal_keys {
        line(&mut out, "on your own", "make them in the portal, or let ssai obtain one for each tool");
    } else {
        line(&mut out, "you have", "none to make: ssai obtains a key for each run");
    }
    line(&mut out, "to ask", "ssai request key <program>, for a pipeline or another program");

    title(&mut out, "Your limits");
    let own = a.limits.layers.iter().find(|l| l.bucket == "member");
    let caps = own.map(|l| caps(l, &a.limits.currency)).unwrap_or_default();
    line(&mut out, "you have", if caps.is_empty() { "no limit of your own" } else { &caps });
    line(&mut out, "to ask", "ssai request limit <limit> <value>");
    out
}

fn title(out: &mut String, what: &str) {
    *out += &format!("\n{what}\n");
}

fn line(out: &mut String, label: &str, what: &str) {
    *out += &format!("  {label:<12} {what}\n");
}

fn names(all: impl IntoIterator<Item = String>) -> String {
    let all: Vec<String> = all.into_iter().collect();
    if all.is_empty() { "nothing yet".into() } else { all.join(", ") }
}

/// A provider with its first models, else the name alone.
fn named(item: &AccessItem) -> String {
    let name = plain(&item.name);
    if item.models.is_empty() {
        return name;
    }
    let shown: Vec<String> = item.models.iter().take(MODELS).map(|m| plain(m)).collect();
    let more = item.model_count.max(item.models.len()) - shown.len();
    let more = if more == 0 { String::new() } else { format!(" and {more} more") };
    format!("{name} ({}{more})", shown.join(", "))
}

fn items(out: &mut String, what: &str, items: &AccessItems, ask: &str) {
    title(out, what);
    line(out, "you have", &names(items.granted.iter().map(named)));
    if let Some(missing) = items.missing.as_ref().filter(|m| !m.is_empty()) {
        line(out, "not yet", &names(missing.iter().map(named)));
    }
    line(out, "to ask", ask);
}

fn trusted(out: &mut String, what: &str, items: &TrustedItems, command: &str, ask: &str) {
    title(out, what);
    line(out, "approved", &names(items.approved.iter().map(|n| plain(n))));
    match items.mode {
        TrustMode::Open => line(out, "on your own", "any other that is not blocked"),
        TrustMode::Guided => line(out, "on your own", &format!("trust another one yourself: ssai {command} trust <name>")),
        TrustMode::Locked => {}
    }
    line(out, "to ask", ask);
}

/// The limits that are set, and nothing for the others.
fn caps(l: &LimitLayer, currency: &str) -> String {
    let rates = [
        (&l.requests_per_minute, "LLM requests per minute"),
        (&l.requests_per_minute_mcp, "MCP requests per minute"),
        (&l.requests_per_minute_a2a, "A2A requests per minute"),
        (&l.tokens_per_minute, "tokens per minute"),
    ];
    let budgets = [(&l.daily_budget, "a day"), (&l.monthly_budget, "a month")];
    let rates = rates.into_iter().filter_map(|(m, what)| m.cap.map(|c| format!("{c} {what}")));
    let budgets = budgets.into_iter().filter_map(|(m, per)| m.cap.map(|c| format!("{c:.2} {currency} {per}")));
    rates.chain(budgets).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(missing: serde_json::Value, mode: &str, personal_keys: bool) -> PortalAccess {
        let none = serde_json::json!({ "granted": [], "missing": missing });
        let meter = |cap: Option<f64>| serde_json::json!({ "cap": cap, "used": 0.0, "inherited": false });
        serde_json::from_value(serde_json::json!({
            "workspace_id": uuid::Uuid::nil(), "workspace_name": "dev", "names_shown": !missing.is_null(),
            "models": { "granted": [{ "name": "OpenAI", "description": "", "models": ["a", "b", "c", "d", "e", "f"], "model_count": 9 }], "missing": missing },
            "mcp_servers": none, "clients": none,
            "skills": { "mode": mode, "approved": ["pdf\u{1b}[2J"] }, "local_mcp": { "mode": mode, "approved": [] },
            "network": { "offered": ["deploy"], "own_profiles": true, "own_profiles_shown": true },
            "personal_keys": personal_keys,
            "limits": { "currency": "EUR", "layers": [
                { "bucket": "workspace", "requests_per_minute": meter(Some(900.0)), "requests_per_minute_mcp": meter(None),
                  "requests_per_minute_a2a": meter(None), "tokens_per_minute": meter(None), "daily_budget": meter(None), "monthly_budget": meter(None) },
                { "bucket": "member", "requests_per_minute": meter(Some(60.0)), "requests_per_minute_mcp": meter(None),
                  "requests_per_minute_a2a": meter(None), "tokens_per_minute": meter(None), "daily_budget": meter(Some(2.5)), "monthly_budget": meter(None) },
            ] },
        }))
        .unwrap()
    }

    #[test]
    fn what_is_missing_is_named_only_when_the_gateway_names_it() {
        let hidden = text(&access(serde_json::Value::Null, "guided", true));
        assert!(!hidden.contains("not yet"), "{hidden}");
        assert!(hidden.contains("OpenAI (a, b, c, d, e and 4 more)") && hidden.contains("ssai request model <name>"), "{hidden}");
        let named = text(&access(serde_json::json!([{ "name": "Mistral", "description": "" }]), "guided", true));
        assert!(named.contains("not yet      Mistral"), "{named}");
    }

    #[test]
    fn each_mode_says_what_the_developer_does_alone() {
        let of = |mode, keys| text(&access(serde_json::Value::Null, mode, keys));
        assert!(of("open", true).contains("any other that is not blocked"));
        assert!(of("guided", true).contains("ssai skills trust <name>"));
        let locked = of("locked", false);
        assert!(!locked.contains("trust <name>") && locked.contains("ssai obtains a key for each run"), "{locked}");
        assert!(!locked.contains('\u{1b}'));
    }

    #[test]
    fn the_limits_are_the_developers_own_and_only_those_that_are_set() {
        let said = text(&access(serde_json::Value::Null, "open", true));
        assert!(said.contains("you have     60 LLM requests per minute, 2.50 EUR a day\n"), "{said}");
        assert!(!said.contains("900"), "{said}");
    }
}
