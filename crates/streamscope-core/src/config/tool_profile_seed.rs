//! The ready-made tool profiles, as `seeds/tool-policy/profiles.json` ships them.
//!
//! Each is a Standalone profile: its own rules, then a copy of every tool-call
//! rule of `rules.json`. The copies are made here and written nowhere else, so
//! a pattern corrected in `rules.json` reaches every profile.
//!
//! First match wins, so a profile's own rules carry a priority that runs before
//! the copied classifications (100) and after the copied blocks that name a
//! precise reason (10).

use serde::Deserialize;

use super::tool_rules::{Rule, RuleAction, Scope};

/// One entry of `profiles.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolProfileSeed {
    /// Permanent: it names the profile in `seeded_profiles` and ends the ids of
    /// its rules, so none has an id an administrator chose for their own.
    pub key: String,
    pub name: String,
    pub description: String,
    /// The key of the profile whose own rules apply here too to a request from
    /// outside the sandbox ([`Rule::outside_sandbox_only`]).
    #[serde(default)]
    pub outside_sandbox: Option<String>,
    pub rules: Vec<Rule>,
}

/// A ready-made profile with every rule it holds, in evaluation order.
#[derive(Debug, Clone)]
pub struct ToolProfile {
    pub key: String,
    pub name: String,
    pub description: String,
    pub rules: Vec<Rule>,
}

/// `seeds` with their full rule lists, over the rules of `rules.json`.
/// An `outside_sandbox` naming no profile is an error, never a profile that is
/// more permissive than its text says.
pub fn expand(seeds: &[ToolProfileSeed], base: &[Rule]) -> Result<Vec<ToolProfile>, String> {
    seeds
        .iter()
        .map(|seed| {
            let suffixed = |rule: &Rule| Rule { id: format!("{}.{}", rule.id, seed.key), ..rule.clone() };
            let mut rules = Vec::new();
            if let Some(key) = &seed.outside_sandbox {
                let strict = seeds
                    .iter()
                    .find(|other| other.key == *key)
                    .ok_or_else(|| format!("profile {}: outside_sandbox names no profile: {key}", seed.key))?;
                rules.extend(strict.rules.iter().map(|rule| Rule {
                    action: RuleAction::Block,
                    outside_sandbox_only: true,
                    ..suffixed(rule)
                }));
            }
            rules.extend(seed.rules.iter().map(suffixed));
            rules.extend(base.iter().filter(|rule| rule.scope == Scope::ToolCalls).map(suffixed));
            Ok(ToolProfile {
                key: seed.key.clone(),
                name: seed.name.clone(),
                description: seed.description.clone(),
                rules,
            })
        })
        .collect()
}
