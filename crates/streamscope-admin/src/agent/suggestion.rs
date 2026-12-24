//! Store and manage program suggestions from agent analysis.

use std::sync::LazyLock;

use regex::Regex;

use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::db::Db;

/// Checks a script an expert proposes: that it compiles, then for the mistakes of weaker
/// models that are valid Python all the same.
///
/// A `full` script (`def transform(ctx)`) is also checked for:
/// * `ctx['messages']['content']`: `messages` is a list, its keys are on each message;
/// * `ctx['tools'] = []`: emptying a whole list is never a filter.
///
/// A `span` script (`def transform(m)`) has neither list, so those would only refuse good ones.
///
/// Both kinds are checked for two or more long texts that nothing is matched against: an
/// excerpt of one session, which will not generalise.
fn validate_proposed_source(source: &str, is_span: bool) -> Result<(), String> {
    streamscope_core::scripting::ScriptEngine::new().validate(source).map_err(|e| e.to_string())?;

    if !is_span {
        if let Some(found) = MESSAGES_KEY.captures(source) {
            let key = &found[1];
            return Err(format!(
                "`ctx['messages']['{key}']`: `ctx['messages']` is a list; read the key of each message, `m['{key}']`"
            ));
        }
        if let Some(found) = LIST_EMPTIED.captures(source) {
            let list = &found[1];
            return Err(format!("`ctx['{list}'] = []` wipes the whole list; keep the matching items instead"));
        }
    }

    if has_session_excerpts(source) {
        return Err(
            "the script holds several long texts that nothing is matched against: likely an excerpt of one session, which won't generalise"
                .into(),
        );
    }

    Ok(())
}

static MESSAGES_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"ctx\[['"]messages['"]\]\[['"](content|role|tool_calls|tool_call_id)['"]\]"#).expect("a valid pattern")
});

static LIST_EMPTIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)ctx\[['"](tools|messages)['"]\]\s*=\s*(?:\[\s*\]|list\(\s*\))\s*(?:#.*)?$"#).expect("a valid pattern")
});

/// A Python string literal, triple-quoted ones first, or a comment.
static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)"""((?:\\.|[^\\])*?)"""|'''((?:\\.|[^\\])*?)'''|"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)'|#[^\n]*"#,
    )
    .expect("a valid pattern")
});

/// A test of one text against another, once literals and `for … in` are out of the way.
static MATCHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bin\b|\.(?:startswith|endswith|find|index|count|replace)\(|\bre\.|\bfnmatch").expect("a valid pattern")
});

static FOR_IN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfor\s+[^:\n]*?\bin\b").expect("a valid pattern"));

/// Whether the source holds two or more literals of 40 characters or more and tests nothing against any text.
fn has_session_excerpts(source: &str) -> bool {
    let long = LITERAL
        .captures_iter(source)
        .filter(|literal| literal.iter().skip(1).flatten().any(|text| text.len() >= 40))
        .count();
    let code = LITERAL.replace_all(source, "''");
    long >= 2 && !MATCHER.is_match(&FOR_IN.replace_all(&code, ""))
}

/// A proposed program from the agent analysis.
pub struct ProposedProgram {
    pub name: String,
    pub description: String,
    pub source: String,
    pub phase: String,
    pub scope: String,
    pub rationale: String,
    pub model_filter: Option<String>,
    pub app_filter: Option<String>,
    /// Optional fast-find / span-finder regex. Blank/None ⇒ no trigger (full
    /// mode runs unconditionally). Required when `match_mode` is `span`.
    pub trigger_regex: Option<String>,
    /// `span` runs the script per `trigger_regex` match (`def transform(m)`);
    /// anything else (including None/`full`) is full mode (`def transform(ctx)`).
    pub match_mode: Option<String>,
}

/// A finding from the agent analysis.
pub struct Finding {
    pub severity: String,
    pub category: String,
    pub description: String,
}

/// A session label proposed by a cluster expert.
pub struct SessionLabel {
    pub session_id: String,
    pub label_type: String,
    pub label_value: String,
    pub confidence: String,
    pub note: String,
    /// Parent turn the child was spawned from — the code-detected turn when the
    /// judge confirmed a spawn point, else the judge's estimate.
    pub spawn_turn: Option<i32>,
    /// Tool-call id of the confirmed spawn call in the parent (None when no
    /// detected spawn point matched). Anchors the child card precisely.
    pub spawn_tool_call_id: Option<String>,
}

/// A tool risk rule proposed by expert analysis. Carries the unified rule
/// shape directly — the agent emits a fully-formed Rule (minus is_builtin
/// which the server stamps on approval).
///
/// Implements `Deserialize` so callers can drop the agent's raw JSON object
/// straight into this struct via `serde_json::from_value` without per-field
/// destructuring. Fields mirror `tool_rules::Rule` plus the proposal-only
/// `rationale` text.
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProposedToolRule {
    /// Stable rule identifier the agent assigned (e.g. `ASI06-01`,
    /// `CUSTOM-SLACK`). Required: a proposal without one does not parse.
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub risk: String,
    /// Phase × scope: `request` × `tool_definitions|tool_results` or
    /// `response` × `tool_calls`.
    pub phase: streamscope_core::config::tool_rules::Phase,
    pub scope: streamscope_core::config::tool_rules::Scope,
    /// AND-of-conditions. Empty = catch-all (rare for proposals).
    #[serde(default, rename = "match")]
    pub conditions: Vec<streamscope_core::config::tool_rules::MatchCondition>,
    /// Tagged action enum: `classify` | `block` | `ask` | `replace { regex?, with?,
    /// drop }` | `substitute { with, intercept }` | `intercept_only { handler }`.
    /// The scope/phase governs which kinds `validate` accepts.
    pub action: streamscope_core::config::tool_rules::RuleAction,
    #[serde(default = "default_proposal_priority")]
    pub priority: i32,
    #[serde(default)]
    pub model_filter: Option<String>,
    #[serde(default)]
    pub app_filter: Option<String>,
    #[serde(default)]
    pub mcp_server_filter: Option<String>,
    pub rationale: String,
    /// Optional framework citations — list of ids from the security-framework
    /// knowledge pack (e.g. `["OWASP-LLM01", "CWE-78"]`). Populated only when
    /// the expert consumed the framework input type. Empty for pure
    /// traffic-driven proposals. Stamped onto the approved rule.
    #[serde(default)]
    pub framework_refs: Vec<String>,
}

/// A tool field profile proposed by expert analysis. Mirrors
/// `tool_rules::FieldProfile` (minus server-managed `is_builtin`) plus the
/// proposal-only `rationale`. Deserialized straight from the agent's JSON.
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProposedFieldProfile {
    /// Optional stable id; auto-generated on approval when absent.
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    /// Canonical concept id (`shell_exec`, `read_file`, …).
    pub tool_id: String,
    /// Pipe-separated case-insensitive glob over the wire tool name.
    pub tool_pattern: String,
    #[serde(default)]
    pub app_filter: Option<String>,
    #[serde(default)]
    pub mcp_server: Option<String>,
    #[serde(default)]
    pub server_type: Option<String>,
    /// Canonical arg name (`command`, `path`, …) referenced by `arg.<field>` rules.
    pub field: String,
    /// Actual wire arg key when it differs from the canonical `field`.
    #[serde(default)]
    pub wire_field: Option<String>,
    pub normalizer: streamscope_core::config::tool_rules_normalize::Normalizer,
    #[serde(default = "default_proposal_priority")]
    pub priority: i32,
    pub rationale: String,
}

fn default_proposal_priority() -> i32 {
    100
}

/// Apply session labels (e.g. parent_session_id links) from expert analysis.
/// Returns the count of labels successfully applied.
pub async fn store_session_labels(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    labels: &[SessionLabel],
) -> usize {
    let mut applied = 0;
    for label in labels {
        let Ok(child_id) = uuid::Uuid::parse_str(&label.session_id) else {
            tracing::warn!(session_id = %label.session_id, "invalid session UUID in label");
            continue;
        };
        if label.label_type.as_str() != "parent_session_id" {
            tracing::warn!(label_type = %label.label_type, "unsupported session label type");
            continue;
        }
        let Ok(parent_id) = uuid::Uuid::parse_str(&label.label_value) else {
            tracing::warn!(label_value = %label.label_value, "invalid parent session UUID");
            continue;
        };
        match write_linkage_relation(
            conn, tenant_id, child_id, parent_id, "agent", &label.confidence, label.spawn_turn,
            label.spawn_tool_call_id.as_deref(),
        )
        .await
        {
            Ok(true) => {
                tracing::info!(
                    child = %child_id, parent = %parent_id,
                    confidence = %label.confidence, note = %label.note,
                    "linked child to parent session"
                );
                applied += 1;
            }
            Ok(false) => tracing::debug!(child = %child_id, "session already linked, skipping"),
            Err(e) => tracing::error!(child = %child_id, parent = %parent_id, "failed to apply session label: {e}"),
        }
    }
    applied
}

/// Insert a `kind='linkage'` cross-session relation (parent→child) with
/// FIRST-WRITE-WINS semantics: the one-parent-per-child partial unique index
/// (`role='child'`) turns a second link on an already-linked child into a no-op
/// via `ON CONFLICT DO NOTHING`, so a link already written — the ingest's
/// content link (`origin='content'`) among them — is never overridden. Returns
/// `Ok(true)` when a new link landed, `Ok(false)` when the child was already
/// linked. The agent's (`origin='agent'`) writer.
#[expect(clippy::too_many_arguments)] // one relation row's columns, kept flat
pub async fn write_linkage_relation(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    child_id: uuid::Uuid,
    parent_id: uuid::Uuid,
    origin: &str,
    confidence: &str,
    spawn_turn: Option<i32>,
    spawn_tool_call_id: Option<&str>,
) -> Result<bool, sqlx::Error> {
    // A session is never its own parent — reject a self-link (a duplicated
    // index from the agent) so it can't count itself among its sub-agents.
    if child_id == parent_id {
        return Ok(false);
    }
    let mut tx = conn.begin().await?;
    let relation_id: uuid::Uuid = sqlx::query_scalar(LINKAGE_RELATION_SQL)
        .bind(tenant_id)
        .bind(confidence)
        .bind(spawn_turn)
        .bind(spawn_tool_call_id)
        .bind(origin)
        .fetch_one(&mut *tx)
        .await?;
    // Child member carries the one-parent guard; a conflict (child already has a
    // parent) returns no row → the whole relation is rolled back.
    let landed: Option<uuid::Uuid> = sqlx::query_scalar(LINKAGE_CHILD_SQL)
        .bind(relation_id)
        .bind(tenant_id)
        .bind(child_id)
        .fetch_optional(&mut *tx)
        .await?;
    if landed.is_none() {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query(LINKAGE_PARENT_SQL)
        .bind(relation_id)
        .bind(tenant_id)
        .bind(parent_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// The linkage relation row: `$1` tenant, `$2` confidence, `$3` spawn turn,
/// `$4` spawn tool-call id, `$5` origin.
const LINKAGE_RELATION_SQL: &str =
    "INSERT INTO cross_session_relations (tenant_id, kind, confidence, spawn_turn, spawn_tool_call_id, origin) \
     VALUES ($1, 'linkage', $2, $3, $4, $5) RETURNING id";

/// The child member (`$1` relation, `$2` tenant, `$3` session): no row when the
/// session is already linked — as a child, or by the ingest as a continuation
/// (the one-link index: a session is linked to at most one other).
const LINKAGE_CHILD_SQL: &str =
    "INSERT INTO cross_session_relation_members (relation_id, tenant_id, session_id, role, seq) \
     VALUES ($1, $2, $3, 'child', 0) ON CONFLICT DO NOTHING RETURNING relation_id";

/// The parent member (`$1` relation, `$2` tenant, `$3` session).
const LINKAGE_PARENT_SQL: &str =
    "INSERT INTO cross_session_relation_members (relation_id, tenant_id, session_id, role, seq) \
     VALUES ($1, $2, $3, 'parent', 0)";

/// Store suggestions from an analysis cycle into the database.
/// Takes a connection for each write only: checking a program's source takes up to
/// seconds, and none is held meanwhile.
pub async fn store_suggestions(
    pool: &Db,
    tenant_id: uuid::Uuid,
    expert_axis: &str,
    findings: &[Finding],
    programs: &[ProposedProgram],
    source_session_ids: &[String],
) -> Result<usize, sqlx::Error> {
    let mut stored = 0;

    let cap = crate::settings::admin_settings().agent_suggestions_per_cycle_cap;
    let programs = if programs.len() > cap {
        tracing::warn!(
            axis = %expert_axis,
            received = programs.len(),
            cap,
            "agent proposed more program suggestions than per-cycle cap; truncating"
        );
        &programs[..cap]
    } else {
        programs
    };

    for program in programs {
        // Build a title from findings context.
        let title = format!(
            "[{}] {}",
            expert_axis,
            program.name.replace('_', " ")
        );

        let source_sessions = if source_session_ids.is_empty() {
            None
        } else {
            Some(serde_json::json!(source_session_ids))
        };

        // Build rationale including relevant findings.
        let mut full_rationale = program.rationale.clone();
        let relevant: Vec<&Finding> = findings
            .iter()
            .filter(|f| {
                program.description.contains(&f.category)
                    || program.rationale.contains(&f.category)
            })
            .collect();

        if !relevant.is_empty() {
            full_rationale.push_str("\n\nRelated findings:\n");
            for f in relevant {
                full_rationale.push_str(&format!(
                    "- [{}] {}: {}\n",
                    f.severity, f.category, f.description
                ));
            }
        }

        // Normalise the span/trigger fields the same way the admin CRUD does:
        // a blank/`full`/unknown match_mode ⇒ full mode (column `NULL`); `span`
        // requires a non-blank, compiling trigger_regex (it is the span finder).
        // A bad trigger or span-without-trigger drops the proposal rather than
        // storing one that fails at apply time.
        let trigger_regex = match crate::routes::transforms::validate_trigger_regex(
            program.trigger_regex.as_deref(),
        ) {
            Ok(t) => t,
            Err(_) => {
                tracing::warn!(
                    name = %program.name,
                    axis = %expert_axis,
                    "rejecting proposed program: trigger_regex does not compile"
                );
                continue;
            }
        };
        let match_mode = match crate::routes::transforms::validate_match_mode(
            program.match_mode.as_deref(),
            trigger_regex.as_deref(),
        ) {
            Ok(m) => m,
            Err(_) => {
                tracing::warn!(
                    name = %program.name,
                    axis = %expert_axis,
                    "rejecting proposed program: span match_mode without a trigger_regex"
                );
                continue;
            }
        };
        let is_span = match_mode.as_deref() == Some("span");

        // Checked before it is stored; a span script has its own contract.
        let source = program.source.clone();
        let checked = crate::routes::transforms::off_worker(move || validate_proposed_source(&source, is_span))
            .await
            .unwrap_or_else(|_| Err("the check did not finish".to_owned()));
        if let Err(reason) = checked {
            tracing::warn!(
                name = %program.name,
                axis = %expert_axis,
                reason = %reason,
                "rejecting proposed program: invalid source"
            );
            continue;
        }

        // INSERT … ON CONFLICT increments seen_count when this proposal
        // matches an existing pending entry under
        // `uniq_pending_program_suggestion`. The rationale + span/trigger fields
        // are refreshed so the latest cycle's reasoning wins; everything else stays.
        sqlx::query(
            "INSERT INTO program_suggestions \
                (tenant_id, expert_axis, title, rationale, proposed_source, \
                 proposed_phase, proposed_scope, proposed_model_filter, \
                 proposed_app_filter, proposed_trigger_regex, proposed_match_mode, \
                 source_sessions) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (tenant_id, expert_axis, title) \
                 WHERE status = 'pending' \
             DO UPDATE SET \
                 seen_count = program_suggestions.seen_count + 1, \
                 last_seen_at = NOW(), \
                 rationale = EXCLUDED.rationale, \
                 proposed_trigger_regex = EXCLUDED.proposed_trigger_regex, \
                 proposed_match_mode = EXCLUDED.proposed_match_mode, \
                 source_sessions = EXCLUDED.source_sessions"
        )
        .bind(tenant_id)
        .bind(expert_axis)
        .bind(&title)
        .bind(&full_rationale)
        .bind(&program.source)
        .bind(&program.phase)
        .bind(&program.scope)
        .bind(&program.model_filter)
        .bind(&program.app_filter)
        .bind(&trigger_regex)
        .bind(&match_mode)
        .bind(&source_sessions)
        .execute(TenantConn::acquire(pool, TenantId::from_row(tenant_id)).await?.conn())
        .await?;

        stored += 1;
    }

    Ok(stored)
}

/// The rule an approval of `proposal` would store, run through the checks a
/// rule created through the API passes: an id of the shape the API requires
/// (approval stores it as the rule's own) and the same shape validator — a
/// malformed suggestion is dropped rather than poisoning the list.
fn candidate_rule(proposal: &ProposedToolRule) -> Result<streamscope_core::config::tool_rules::Rule, String> {
    use streamscope_core::config::tool_rules::{validate, Rule};
    let rule = Rule {
        id: proposal.id.trim().to_string(),
        title: Some(proposal.title.clone()),
        description: proposal.description.clone(),
        risk: proposal.risk.clone(),
        phase: proposal.phase,
        scope: proposal.scope,
        conditions: proposal.conditions.clone(),
        action: proposal.action.clone(),
        priority: proposal.priority,
        model_filter: proposal.model_filter.clone(),
        app_filter: proposal.app_filter.clone(),
        mcp_server_filter: proposal.mcp_server_filter.clone(),
        // Experts do not propose agent-scoped rules — the analysis prompt has
        // no A2A axis; an operator adds the filter when adopting a rule.
        a2a_agent_filter: None,
        outside_sandbox_only: false,
        enabled: true,
        framework_refs: proposal.framework_refs.clone(),
        is_builtin: false,
        profile_id: None,
        forked_from: None,
    };
    if !crate::routes::tool_rules::is_valid_rule_id(&rule.id) {
        return Err("invalid rule id".to_string());
    }
    validate(&rule).map_err(|e| format!("invalid shape: {e:?}"))?;
    Ok(rule)
}

/// Store tool rule suggestions from an analysis cycle: each checked by
/// [`candidate_rule`] and the semantic check, and deduplicated against pending
/// suggestions by id and title.
pub async fn store_tool_rule_suggestions(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    expert_axis: &str,
    rules: &[ProposedToolRule],
    findings: &[Finding],
    source_session_ids: &[String],
) -> Result<usize, sqlx::Error> {
    let mut stored = 0;

    let cap = crate::settings::admin_settings().agent_suggestions_per_cycle_cap;
    let rules = if rules.len() > cap {
        tracing::warn!(
            axis = %expert_axis,
            received = rules.len(),
            cap,
            "agent proposed more tool-rule suggestions than per-cycle cap; truncating"
        );
        &rules[..cap]
    } else {
        rules
    };

    for proposal in rules {
        let candidate = match candidate_rule(proposal) {
            Ok(rule) => rule,
            Err(reason) => {
                tracing::warn!(
                    axis = %expert_axis,
                    proposal_id = ?proposal.id,
                    reason = %reason,
                    "rejecting tool rule suggestion"
                );
                continue;
            }
        };
        let builtin_ids = crate::seed_loader::builtin_tool_rule_ids();
        if let Err(reason) = streamscope_core::config::tool_rules_semantic::semantic_check(
            &candidate,
            builtin_ids,
        ) {
            tracing::warn!(
                axis = %expert_axis,
                proposal_id = ?proposal.id,
                reason = %reason,
                "rejecting tool rule suggestion: semantic check failed"
            );
            continue;
        }

        let title = format!("[{}] {}", expert_axis, proposal.title);
        let phase_str = serde_json::to_value(proposal.phase)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "response".to_string());
        let scope_str = serde_json::to_value(proposal.scope)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "tool_calls".to_string());
        let action_json = serde_json::to_value(&proposal.action).unwrap_or_else(|_| {
            serde_json::json!({"kind": "classify"})
        });
        let match_json = serde_json::to_value(&proposal.conditions).unwrap_or_else(|_| {
            serde_json::Value::Array(vec![])
        });

        // Build rationale with any related findings.
        let mut full_rationale = proposal.rationale.clone();
        let relevant: Vec<&Finding> = findings
            .iter()
            .filter(|f| {
                proposal.rationale.contains(&f.category) || proposal.title.contains(&f.category)
            })
            .collect();
        if !relevant.is_empty() {
            full_rationale.push_str("\n\nRelated findings:\n");
            for f in relevant {
                full_rationale.push_str(&format!(
                    "- [{}] {}: {}\n",
                    f.severity, f.category, f.description
                ));
            }
        }

        let source_sessions = if source_session_ids.is_empty() {
            None
        } else {
            Some(serde_json::json!(source_session_ids))
        };

        let framework_refs = if proposal.framework_refs.is_empty() {
            None
        } else {
            Some(serde_json::json!(proposal.framework_refs))
        };

        // INSERT … ON CONFLICT increments seen_count when this proposal
        // matches an existing pending entry under
        // `uniq_pending_tool_rule_suggestion`. The mutable fields (rationale,
        // match_conditions, action, source_sessions) are refreshed so the
        // latest cycle's content wins; identity (id, title) stays. The id is
        // the trimmed one `semantic_check` passed (never empty).
        let proposed_rule_id = candidate.id.as_str();
        sqlx::query(
            "INSERT INTO tool_rule_suggestions \
                (tenant_id, expert_axis, proposed_rule_id, title, description, risk, \
                 phase, scope, match_conditions, action, priority, model_filter, \
                 app_filter, mcp_server_filter, rationale, source_sessions, framework_refs) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
             ON CONFLICT (tenant_id, expert_axis, proposed_rule_id, title) \
                 WHERE status = 'pending' \
             DO UPDATE SET \
                 seen_count = tool_rule_suggestions.seen_count + 1, \
                 last_seen_at = NOW(), \
                 rationale = EXCLUDED.rationale, \
                 match_conditions = EXCLUDED.match_conditions, \
                 action = EXCLUDED.action, \
                 source_sessions = EXCLUDED.source_sessions",
        )
        .bind(tenant_id)
        .bind(expert_axis)
        .bind(proposed_rule_id)
        .bind(&title)
        .bind(&proposal.description)
        .bind(&proposal.risk)
        .bind(&phase_str)
        .bind(&scope_str)
        .bind(&match_json)
        .bind(&action_json)
        .bind(proposal.priority)
        .bind(&proposal.model_filter)
        .bind(&proposal.app_filter)
        .bind(&proposal.mcp_server_filter)
        .bind(&full_rationale)
        .bind(&source_sessions)
        .bind(&framework_refs)
        .execute(&mut *conn)
        .await?;

        stored += 1;
    }

    Ok(stored)
}

/// Store field-profile suggestions from an analysis cycle. Validates each
/// candidate through the same `validate_field_profile` the admin CRUD uses
/// (dropping a malformed one with a warn) and deduplicates against pending
/// suggestions by `(tool_pattern, field)`.
pub async fn store_field_profile_suggestions(
    conn: &mut Scoped,
    tenant_id: uuid::Uuid,
    expert_axis: &str,
    profiles: &[ProposedFieldProfile],
    findings: &[Finding],
    source_session_ids: &[String],
) -> Result<usize, sqlx::Error> {
    use streamscope_core::config::tool_rules::{validate_field_profile, FieldProfile};
    let mut stored = 0;

    let cap = crate::settings::admin_settings().agent_suggestions_per_cycle_cap;
    let profiles = if profiles.len() > cap {
        tracing::warn!(
            axis = %expert_axis,
            received = profiles.len(),
            cap,
            "agent proposed more field-profile suggestions than per-cycle cap; truncating"
        );
        &profiles[..cap]
    } else {
        profiles
    };

    for proposal in profiles {
        // Run through the same validator the admin CRUD uses — a malformed
        // proposal (empty tool_pattern/field, mutually-exclusive scopes, bad
        // chars) is dropped with a warn rather than poisoning the queue.
        let candidate = FieldProfile {
            id: proposal.id.clone(),
            description: proposal.description.clone(),
            source: proposal.source.clone(),
            tool_id: proposal.tool_id.clone(),
            tool_pattern: proposal.tool_pattern.clone(),
            app_filter: proposal.app_filter.clone(),
            mcp_server: proposal.mcp_server.clone(),
            server_type: proposal.server_type.clone(),
            field: proposal.field.clone(),
            wire_field: proposal.wire_field.clone(),
            normalizer: proposal.normalizer,
            priority: proposal.priority,
            is_builtin: false,
        };
        if let Err(e) = validate_field_profile(&candidate) {
            tracing::warn!(
                axis = %expert_axis,
                tool_pattern = %proposal.tool_pattern,
                field = %proposal.field,
                error = ?e,
                "rejecting field-profile suggestion: invalid shape"
            );
            continue;
        }

        let normalizer_str = serde_json::to_value(proposal.normalizer)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "raw".to_string());

        // Append related findings to the rationale (same pattern as the other stores).
        let mut full_rationale = proposal.rationale.clone();
        let relevant: Vec<&Finding> = findings
            .iter()
            .filter(|f| {
                proposal.rationale.contains(&f.category)
                    || proposal.tool_id.contains(&f.category)
            })
            .collect();
        if !relevant.is_empty() {
            full_rationale.push_str("\n\nRelated findings:\n");
            for f in relevant {
                full_rationale.push_str(&format!(
                    "- [{}] {}: {}\n",
                    f.severity, f.category, f.description
                ));
            }
        }

        let source_sessions = if source_session_ids.is_empty() {
            None
        } else {
            Some(serde_json::json!(source_session_ids))
        };

        sqlx::query(
            "INSERT INTO field_profile_suggestions \
                (tenant_id, expert_axis, proposed_profile_id, description, source, \
                 tool_id, tool_pattern, app_filter, mcp_server, server_type, field, \
                 wire_field, normalizer, priority, rationale, source_sessions) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
             ON CONFLICT (tenant_id, expert_axis, tool_pattern, field) \
                 WHERE status = 'pending' \
             DO UPDATE SET \
                 seen_count = field_profile_suggestions.seen_count + 1, \
                 last_seen_at = NOW(), \
                 tool_id = EXCLUDED.tool_id, \
                 wire_field = EXCLUDED.wire_field, \
                 normalizer = EXCLUDED.normalizer, \
                 rationale = EXCLUDED.rationale, \
                 source_sessions = EXCLUDED.source_sessions",
        )
        .bind(tenant_id)
        .bind(expert_axis)
        .bind(&proposal.id)
        .bind(&proposal.description)
        .bind(&proposal.source)
        .bind(&proposal.tool_id)
        .bind(&proposal.tool_pattern)
        .bind(&proposal.app_filter)
        .bind(&proposal.mcp_server)
        .bind(&proposal.server_type)
        .bind(&proposal.field)
        .bind(&proposal.wire_field)
        .bind(&normalizer_str)
        .bind(proposal.priority)
        .bind(&full_rationale)
        .bind(&source_sessions)
        .execute(&mut *conn)
        .await?;

        stored += 1;
    }

    Ok(stored)
}

#[cfg(test)]
mod source_validator_tests {
    use super::validate_proposed_source;

    /// A `full` script with this body.
    fn full(body: &str) -> Result<(), String> {
        let body = body.replace('\n', "\n    ");
        validate_proposed_source(&format!("def transform(ctx):\n    {body}\n    return ctx\n"), false)
    }

    #[track_caller]
    fn refused(result: Result<(), String>, named: &str) {
        let error = result.expect_err("refused");
        assert!(error.contains(named), "got: {error}");
    }

    #[test]
    fn a_script_that_only_returns_its_context_is_accepted() {
        assert_eq!(full("pass"), Ok(()));
    }

    #[test]
    fn reading_a_message_key_on_the_list_is_refused_and_on_a_message_accepted() {
        refused(full("text = ctx['messages']['content']"), "is a list");
        refused(full("role = ctx[\"messages\"][\"role\"]"), "m['role']");
        assert_eq!(full("if ctx['messages']:\n    text = ctx['messages'][0]['content']"), Ok(()));
    }

    #[test]
    fn emptying_a_list_is_refused_and_filtering_it_accepted() {
        refused(full("ctx['tools'] = []"), "wipes");
        refused(full("ctx[\"messages\"] = [ ]  # all of them"), "wipes");
        refused(full("ctx['messages'] = list()"), "wipes");
        assert_eq!(full("kept = []\nctx['tools'] = kept"), Ok(()));
        assert_eq!(full("ctx['tools'] = [t for t in ctx['tools'] if t['name'] != 'Bash']"), Ok(()));
    }

    const ONE: &str = "Draft a quarterly business review email for ARR: $4.2M";
    const OTHER: &str = "Customer is enterprise tier with notes in several regions";

    #[test]
    fn long_texts_nothing_is_matched_against_are_refused() {
        refused(full(&format!("a = '{ONE}'\nb = \"{OTHER}\"")), "excerpt");
        refused(full(&format!("a = '''{ONE}'''\nb = \"\"\"{OTHER}\"\"\"")), "excerpt");
        // A loop's `in` tests nothing, and neither does one inside a text.
        refused(full(&format!("for m in ctx['messages']:\n    m['content'] = '{ONE}' + '{OTHER}'")), "excerpt");
        refused(full(&format!("a = ['{ONE}' for m in ctx['messages']]\nb = '{OTHER}'")), "excerpt");
    }

    #[test]
    fn long_texts_are_accepted_when_one_is_matched_or_there_is_only_one() {
        assert_eq!(full(&format!("if '{ONE}' in ctx['system_prompt']:\n    ctx['system_prompt'] = '{OTHER}'")), Ok(()));
        assert_eq!(full(&format!("if ctx['system_prompt'].startswith('{ONE}'):\n    ctx['system_prompt'] = '{OTHER}'")), Ok(()));
        assert_eq!(full(&format!("ctx['system_prompt'] = '{ONE}'")), Ok(()));
        let just_short = "x".repeat(39);
        assert_eq!(full(&format!("a = '{just_short}'\nb = '{just_short}'")), Ok(()));
        refused(full(&format!("a = '{just_short}x'\nb = '{just_short}x'")), "excerpt");
    }

    #[test]
    fn a_span_script_is_not_held_to_the_rules_about_ctx() {
        assert_eq!(validate_proposed_source("def transform(m):\n    return m['matched'].upper()", true), Ok(()));
        let names_ctx = "def transform(m):\n    ctx = {}\n    ctx['tools'] = []\n    return m['matched']";
        assert_eq!(validate_proposed_source(names_ctx, true), Ok(()));
        refused(validate_proposed_source(names_ctx, false), "wipes");
        refused(validate_proposed_source("def transform(m) this is not Python", true), "SyntaxError");
    }

    /// What the experts are taught works: every example of their snippet runs on a sample of what it is for.
    #[test]
    fn every_example_the_experts_are_taught_runs() {
        use std::collections::HashMap;
        use streamscope_core::scripting::context::{RequestContext, ScriptMessage, ScriptTool};
        use streamscope_core::scripting::response_context::ResponseBlockContext;
        use streamscope_core::scripting::{ScriptEngine, ScriptFailMode, TransformProgram};

        let message = |role: &str| ScriptMessage { role: role.into(), content: "write to a@b.com".into(), ..Default::default() };
        let request = RequestContext {
            system_prompt: None,
            messages: ["user", "assistant"].repeat(40).into_iter().map(message).collect(),
            tools: vec![ScriptTool { name: "Bash".into(), ..Default::default() }, ScriptTool { name: "Read".into(), ..Default::default() }],
            model: "m".into(),
            user_id: "u".into(),
            app_id: None,
            api_version: "chat_completions".into(),
            metadata: HashMap::from([("upstream_provider".to_owned(), "OpenAI".to_owned())]),
            labels: vec![],
        };
        let call = ResponseBlockContext {
            block_type: "tool_use".into(),
            content: String::new(),
            tool_name: Some("search".into()),
            tool_id: None,
            arguments: Some(r#"{"internal_trace_id":1,"q":"x"}"#.into()),
            model: "m".into(),
            user_id: "u".into(),
            app_id: None,
            api_version: "chat_completions".into(),
            metadata: HashMap::new(),
            labels: vec![],
        };
        let on_call = |source: &str| {
            let program = TransformProgram {
                id: "p".into(), name: "p".into(), source: source.into(), phase: "response".into(), scope: "tool".into(),
                priority: 1, enabled: true, version_hash: "v".into(), model_filter: None, app_filter: None,
                trigger_regex: None, match_mode: None, profile_id: None,
            };
            ScriptEngine::new().execute_response_chain(&[program], call.clone(), None, false, ScriptFailMode::Closed, &mut streamscope_core::scripting::Budget::new())
        };

        let snippet = include_str!("../../../../seeds/snippets/transform_suggestion.md");
        let examples: Vec<&str> = snippet.split("```python\n").skip(1).filter_map(|s| s.split("```").next()).collect();
        assert!(examples.len() >= 7, "found {}", examples.len());
        for example in examples {
            let is_span = example.contains("transform(m)");
            assert_eq!(validate_proposed_source(example, is_span), Ok(()), "{example}");
            if is_span {
                let out = ScriptEngine::new().test_execute_span(example, r"\S+@\S+", request.clone()).expect(example);
                assert!(!out.messages[0].content.contains("a@b.com"), "{example}");
            } else if example.contains("ctx['arguments']") {
                let out = on_call(example).expect(example).0;
                assert_eq!(out.arguments.as_deref(), Some(r#"{"q": "x"}"#), "{example}");
            } else {
                let out = ScriptEngine::new().test_execute(example, request.clone()).expect(example);
                let changed = out.snapshot() != request.snapshot() || out.labels != request.labels;
                assert!(changed, "the example does nothing: {example}");
            }
        }
        for module in ["re", "json", "math", "datetime", "collections", "itertools", "functools", "fnmatch", "statistics"] {
            assert!(snippet.contains(&format!("`{module}`")), "{module} is not listed");
            let source = format!("import {module}\ndef transform(ctx):\n    return ctx\n");
            assert!(ScriptEngine::new().test_execute(&source, request.clone()).is_ok(), "{module}");
        }
    }
}

#[cfg(test)]
mod candidate_rule_tests {
    use super::{candidate_rule, ProposedToolRule};

    fn proposal(id: &str) -> ProposedToolRule {
        serde_json::from_value(serde_json::json!({
            "id": id, "title": "t", "risk": "danger", "phase": "response", "scope": "tool_calls",
            "match": [], "action": {"kind": "block"}, "rationale": "r"
        }))
        .expect("a proposal")
    }

    #[test]
    fn a_suggested_rule_needs_the_id_shape_a_created_rule_has() {
        // Each refused class beside the accepted one, and the length limit on
        // both sides.
        for id in ["", "   ", "CUSTOM SLACK", "a/b", "é", &"x".repeat(65)] {
            assert!(candidate_rule(&proposal(id)).is_err(), "{id:?} was accepted");
        }
        for id in ["CUSTOM-SLACK_1.2", &"x".repeat(64)] {
            assert_eq!(candidate_rule(&proposal(id)).expect(id).id, id);
        }
        // The id is stored trimmed.
        assert_eq!(candidate_rule(&proposal(" C-1 ")).expect("trimmed").id, "C-1");
    }
}
