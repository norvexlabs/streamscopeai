//! Request-phase transform chain.
//!
//! Executes transforms in order: tool policy (`phase=request,
//! scope=tool_definitions, action=block` rules — drops disallowed tool
//! definitions before forwarding), tool-result redaction (`phase=request,
//! scope=tool_results, action=replace` rules — regex/wholesale/drop rewrite
//! against the joined-text view of each tool_result body), script
//! chain (grouped by scope: global → system_prompt → messages → tools,
//! sorted by priority within each scope), stream options injection, and
//! tool name sanitization.
//! When `capture_diffs` is enabled, each step's before/after is recorded
//! as a [`TransformStepDiff`](crate::proxy::content::TransformStepDiff)
//! for the audit trail.

use crate::api::ApiRequest;
use crate::audit::{BadgeBuilder, Phase};
use crate::auth::UserContext;
use crate::config::tool_rules::{
    self, ActionKind, Rule, RuleAction, Scope, ToolDefinitionResolver, ToolResultResolver,
};
use crate::error::AppError;
use crate::guardrail::screened::Deciding;
use crate::guardrail::{
    CheckKind, Checkpoint, DetectorAction, DetectorCheck, DetectorKind, DetectorResult, GuardrailInput, GuardrailSurface, RequestChecks, MOST_RESULTS,
};
use crate::pipeline::inbound_scan::{Findings, InboundScan, Observing};
use crate::pipeline::sanitize::FitNames;
use crate::proxy::content::{TransformProgramOutcome, TransformProgramRef, TransformStepDiff};
use crate::scripting::context::{self, TextSource};
use crate::scripting::{ScriptEngine, ScriptFailMode, TransformProgram};

/// Truncate a string to at most `max` chars on char boundaries for diff previews.
fn preview(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let end = s.floor_char_boundary(max);
    format!("{}…", &s[..end])
}

/// Internal flow-control flags computed by the request-phase chain. Not surfaced
/// in the audit record directly — drives session-baseline detection (compression),
/// `transform_diff.system_prompt_modified`, and `transform_diff` effective-tools
/// capture. User-facing chips are conveyed via `TransformResult::badges`.
#[derive(Debug, Default, Clone)]
pub struct TransformFlags {
    pub compression_applied: bool,
    pub system_prompt_modified: bool,
    pub tools_modified: bool,
    pub messages_modified: bool,
}

/// Result of transform_request: typed badges + per-program outcomes + diff data.
pub struct TransformResult {
    /// User-facing audit badges (drained into `AuditRecord::badges`).
    pub badges: BadgeBuilder,
    /// Per-program outcomes (drained into `transform_diff.transform_programs`).
    pub program_outcomes: Vec<TransformProgramRef>,
    /// Internal flags driving downstream pipeline decisions.
    pub flags: TransformFlags,
    pub step_diffs: Option<Vec<TransformStepDiff>>,
    pub injection_blocks: Vec<crate::proxy::content::InjectionBlock>,
    /// The tools tool policy withheld from this request — a declaration it
    /// removed, or a tool the client lists as deferred — each with its rule.
    pub blocked_tools: Vec<crate::proxy::content::BlockedToolInfo>,
    /// The `blocked_tools` the forwarded request does not declare again (a
    /// later step — a script, a substitution — may declare a tool under a
    /// withheld name on purpose). The answer refuses a call by one of these
    /// names: the client may still run a tool it does not declare.
    pub withheld_tools: Vec<crate::proxy::content::BlockedToolInfo>,
    pub redacted_tool_results: Vec<crate::proxy::content::RedactedToolResultInfo>,
    /// Tool-definition rewrites produced by `Substitute` / `InterceptOnly`
    /// rules at `Request × ToolDefinitions`. Empty when no such rules fired.
    /// Carried to the response side so the agent loop can recognise echoes
    /// of substituted tool names and route them through the bound intercept
    /// handler instead of forwarding to the client.
    pub intercept_bindings: Vec<crate::proxy::content::InterceptBinding>,
    /// The client's tools this request sends under another name, given back in
    /// the answer.
    pub sent_names: super::sanitize::SentNames,
}

/// Apply all request-phase transforms and return a list of transform names applied.
///
/// Called AFTER routing has resolved the upstream target. The model in the request
/// body is force-set to `upstream_target.model` by the caller after this returns.
///
/// Execution order:
/// 0. Remove the gateway-owned body fields the client set
///    ([`crate::api::GATEWAY_OWNED_WIRE_FIELDS`]) — first, so no later step,
///    target or cache key sees the client's value
/// 0b. Tool policy — block tools matching name-only block rules
/// 1. script chain (active programs by scope/priority)
/// 2. Inject stream_options.include_usage for streaming ChatCompletions
/// 3. Sanitize request (tool names, etc.)
/// 4. Point the history's `tool_reference`s at the final declarations — last,
///    after every step that renames or removes one
#[expect(clippy::too_many_arguments)]
pub async fn transform_request(
    request: &mut ApiRequest,
    user: &UserContext,
    script_engine: &ScriptEngine,
    active_programs: &[TransformProgram],
    app_id: Option<&str>,
    context_window: Option<i32>,
    upstream_provider: Option<&str>,
    needs_translation: bool,
    capture_diffs: bool,
    tool_rules: &[Rule],
    tool_enforcement: crate::config::tool_enforcement::ToolEnforcement,
    field_profiles: Option<&tool_rules::FieldProfileSet>,
    mcp_config: Option<&crate::config::mcp::McpConfig>,
    fit_names: FitNames,
    script_fail_mode: ScriptFailMode,
) -> Result<TransformResult, AppError> {
    let field_profiles_arg = field_profiles;
    let declared_names = |request: &ApiRequest| -> Vec<String> {
        request.tool_definitions_with_server_type().into_iter().map(|(name, _)| name).collect()
    };
    let the_clients = declared_names(request);
    let mut badges = BadgeBuilder::new();
    let mut program_outcomes: Vec<TransformProgramRef> = Vec::new();
    let mut flags = TransformFlags::default();
    let mut step_diffs: Vec<TransformStepDiff> = Vec::new();
    let mut injection_blocks: Vec<crate::proxy::content::InjectionBlock> = Vec::new();
    let mut blocked_tools: Vec<crate::proxy::content::BlockedToolInfo> = Vec::new();
    let mut redacted_tool_results: Vec<crate::proxy::content::RedactedToolResultInfo> = Vec::new();
    let mut intercept_bindings: Vec<crate::proxy::content::InterceptBinding> = Vec::new();

    // 0. Gateway-owned fields. The caller captured the client's body for the
    //    audit before this runs, so the record keeps what was sent; the marker
    //    below says what was removed. Scripts and presets run after this, so an
    //    operator can still set one of these fields deliberately.
    for (field, value) in request.strip_gateway_owned_fields() {
        injection_blocks.push(crate::proxy::forward_body::removed_field_block(
            field,
            &crate::proxy::forward_body::capture_json(&value),
        ));
    }

    let resolved_model = request.model().to_string();

    // The tools the client declared, and every rename the steps below make to
    // a declaration, one list per step in the order they run: the history's
    // `tool_reference`s are pointed at the final declarations at the end.
    let client_declared = anthropic_declared_names(request);
    let mut rename_steps: Vec<Vec<(String, String)>> = Vec::new();

    // 0b. Tool policy — drop tool definitions matching `phase=request,
    //    scope=tool_definitions, action=block` rules. The unified evaluator
    //    walks rules ordered by `(priority, position)` and stops at the first
    //    `block` hit per tool name. Classify-only rules at this scope are
    //    surfaced via the response-phase classify path on the resulting tool
    //    calls — request-phase classify on definitions is a no-op (no audit
    //    surface for "model was offered tool X"). The answer refuses a call
    //    to any tool this step names (`TransformResult::withheld_tools`): a
    //    client can run a tool it does not declare.
    let def_rules = tool_rules::extract_for_each_tool(
        tool_rules,
        tool_rules::Phase::Request,
        Scope::ToolDefinitions,
        tool_rules::RuleAxes {
            model: Some(&resolved_model),
            app_id,
            ..Default::default()
        },
    );
    let blocking_def_rules: Vec<&Rule> = def_rules
        .iter()
        .copied()
        .filter(|r| matches!(r.action.kind(), ActionKind::Block))
        .collect();
    // The tools a block applies to but leaves offered — observing, every one
    // it would have removed; enforcing, the deferred ones it withholds.
    // Nothing else takes them over: a substitution or rewrite would hand the
    // gateway a call that the block never lets the model make.
    let mut blocked_but_declared: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !blocking_def_rules.is_empty() {
        // Resolve tool_id once per name from the per-tenant field-profile
        // registry so the rule evaluator can match `target: "tool_id"`. Tools
        // with no profile resolve to `None` and skip every tool_id rule —
        // the operator sees them as "unclassified" elsewhere.
        let field_profiles = field_profiles_arg;
        let find_block_rule = |name: &str, server_type: Option<&str>| -> Option<&Rule> {
            // A tool named by its type alone is read without the type's date.
            let name = if server_type == Some(name) { tool_rules::undated(name) } else { name };
            // Split the client's MCP naming off the name so a gateway tool
            // resolves through its upstream's profiles, and meets its
            // upstream's server filter, as it does on the MCP path
            // (`resolve_tool_name`).
            let crate::config::tool_names::ToolName { local: effective, mcp_server, .. } =
                crate::config::tool_names::resolve_tool_name(
                    name,
                    app_id,
                    mcp_config.map(|cfg| &*cfg.tool_names),
                    field_profiles,
                );
            let tool_id = field_profiles
                .and_then(|set| set.resolve_tool_id_for_definition(effective, app_id, mcp_server, server_type))
                .map(|m| m.tool_id);
            let resolver = ToolDefinitionResolver {
                tool_id: tool_id.as_deref(),
            };
            blocking_def_rules.iter().copied().find(|r| {
                tool_rules::applies_to_server(r, mcp_server) && tool_rules::evaluate(r, &resolver)
            })
        };
        // Each name's matching rule, recorded as the removal decides it, so the
        // notice and the audit below name the rule that removed it.
        let mut matched: std::collections::HashMap<String, &Rule> = std::collections::HashMap::new();
        let mut would_block = |name: &str, server_type: Option<&str>| {
            find_block_rule(name, server_type).inspect(|rule| {
                matched.insert(name.to_string(), rule);
            }).is_some()
        };
        // Observing: the declarations stay; the names a block would remove are
        // only recorded.
        let enforce = !tool_enforcement.observes();
        let mut removed = if enforce {
            request.remove_tools(&mut would_block)
        } else {
            request.tools_remove_would_take(&mut would_block)
        };
        // An Anthropic system message may add a tool by value or name one by
        // reference (`tool_addition` / `tool_removal`). A blocked tool is
        // taken out of every one of them too, so the request names it
        // nowhere and the model is never offered it — whatever order the
        // client's changes came in, and whoever runs the tool (a server tool
        // runs on the provider, before the gateway sees the answer).
        if let ApiRequest::AnthropicMessages(req) = &mut *request {
            // Also one the declarations lost by its type, which a reference here
            // does not state.
            let taken = removed.clone();
            for name in req.strip_system_tool_changes(|name| taken.iter().any(|t| t == name) || would_block(name, None), enforce) {
                if !removed.contains(&name) {
                    removed.push(name);
                }
            }
        }
        // A tool the client lists as deferred is not declared yet, so the
        // removal above cannot reach it: the notice names it too. Never in a
        // request that declares no tools, which offers the model nothing to
        // call. The answer refuses a call to any tool named here
        // (`TransformResult::withheld_tools`).
        let deferred: Vec<String> = match &*request {
            ApiRequest::AnthropicMessages(req) if !client_declared.is_empty() => req
                .deferred_tool_names()
                .into_iter()
                .filter(|name| {
                    !removed.contains(name)
                        && find_block_rule(name, None).inspect(|rule| {
                            matched.insert(name.clone(), rule);
                        }).is_some()
                })
                .collect(),
            _ => Vec::new(),
        };
        if tool_enforcement.observes() {
            for name in removed.iter().chain(&deferred) {
                let Some(rule) = matched.get(name).copied() else {
                    tracing::error!(tool = %name, "a tool observed by policy has no matching block rule");
                    continue;
                };
                badges.add_tool_block_not_applied(Phase::Request, name.clone());
                blocked_but_declared.insert(name.clone());
                blocked_tools.push(crate::proxy::content::BlockedToolInfo {
                    not_applied: true,
                    name: name.clone(),
                    title: rule.title.as_deref().unwrap_or("Blocked by policy").to_string(),
                    description: rule.description.as_deref().unwrap_or("Blocked by policy").to_string(),
                    rule_id: rule.id.clone(),
                    tool_use_id: None,
                    call_index: None,
                    arguments: None,
                });
            }
        } else if !removed.is_empty() || !deferred.is_empty() {
            blocked_but_declared.extend(deferred.iter().cloned());
            let mut notice =
                "\n\n[Tool Policy] The following tools have been blocked by your administrator:"
                    .to_string();
            for name in removed.iter().chain(&deferred) {
                // Every removed or deferred name was recorded with its rule
                // above, under the name the removal reports.
                let Some(rule) = matched.get(name).copied() else {
                    tracing::error!(tool = %name, "a tool removed by policy has no matching block rule");
                    continue;
                };
                let title = rule.title.as_deref().unwrap_or("Blocked by policy");
                let desc = rule.description.as_deref().unwrap_or("Blocked by policy");
                let rule_id = rule.id.clone();
                notice.push_str(&format!("\n- {name}: {desc}"));
                badges.add_tool_blocked(Phase::Request, name.clone());
                blocked_tools.push(crate::proxy::content::BlockedToolInfo {
                    not_applied: false,
                    name: name.clone(),
                    title: title.to_string(),
                    description: desc.to_string(),
                    rule_id,
                    tool_use_id: None,
                    call_index: None,
                    arguments: None,
                });
            }
            flags.tools_modified = true;
            request.append_system_prompt(&notice);

            if capture_diffs {
                let diff_text = removed
                    .iter()
                    .map(|n| format!("- Removed: {n}"))
                    .chain(deferred.iter().map(|n| format!("- Withheld: {n} (deferred)")))
                    .collect::<Vec<_>>()
                    .join("\n");
                step_diffs.push(TransformStepDiff {
                    name: "tool_policy".to_string(),
                    diff: format!("{diff_text}\n+ System prompt notice injected"),
                });
            }

            injection_blocks.push(crate::proxy::content::InjectionBlock {
                transform: "tool_policy".to_string(),
                scope: "system_prompt".to_string(),
                field: "system_prompt".to_string(),
                action: "append".to_string(),
                content: notice,
            });
            for content in removed.iter().cloned().chain(deferred.iter().map(|n| format!("{n} (deferred)"))) {
                injection_blocks.push(crate::proxy::content::InjectionBlock {
                    transform: "tool_policy".to_string(),
                    scope: "tools".to_string(),
                    field: "tools".to_string(),
                    action: "remove".to_string(),
                    content,
                });
            }
        }
    }

    // 0a-bis. Tool-definition substitution — `Substitute` / `InterceptOnly`
    //         rules at `Request × ToolDefinitions`. The substitute action
    //         wholesale replaces a matched tool definition with the canonical
    //         `web_search` / `web_fetch` shape (or any other ToolDefValue an
    //         operator authors), while `intercept_only` leaves the wire
    //         definition untouched. Both emit an `InterceptBinding` that
    //         tells the response-side agent loop to capture echoes of the
    //         substituted (or unchanged) tool name and route them through
    //         the bound intercept handler instead of forwarding to the
    //         client. The bindings list is the request → response contract.
    //
    //         At runtime: scoping (`model_filter`, `app_filter`,
    //         `is_builtin`, `enabled`) is enforced exactly like every other
    //         tool-policy rule via `extract_for_each_tool`, and
    //         `mcp_server_filter` per tool (`applies_to_server`). Predicates evaluate
    //         against the per-tool resolved `tool_id` from the field-profile
    //         registry, so a single seed rule covers every client variant
    //         (Claude Code `WebFetch` and Cursor `web_fetch` and Cline
    //         `fetch` all canonicalise to `tool_id="web_fetch"`).
    let rewrite_rules: Vec<&Rule> = def_rules
        .iter()
        .copied()
        .filter(|r| matches!(
            r.action.kind(),
            ActionKind::Substitute | ActionKind::InterceptOnly
        ))
        .collect();
    if !rewrite_rules.is_empty() {
        // Per-tool rule lookup pivots on (name, server_type) — server-tools
        // canonicalise to `tool_id="web_search"` via the field-profile
        // ServerType tier, while function-tools fall back through Mcp / App /
        // Generic. Captured once and reused by the substitute + intercept_only
        // passes below.
        //
        // A tool of one of the tenant's virtual servers is never rewritten:
        // the gateway already serves it, and replacing it would put a second
        // definition under the substitute's name beside the client's own tool.
        // `Some` carries the tool's `tool_id` and the MCP server its name
        // resolves to, which a rule's server filter is tested against.
        let resolve_for = |name: &str, server_type: Option<&str>| -> Option<(Option<String>, Option<String>)> {
            // As for a block: a tool named by its type, without the type's date.
            let name = if server_type == Some(name) { tool_rules::undated(name) } else { name };
            let crate::config::tool_names::ToolName { local: effective, mcp_server, gateway, .. } =
                crate::config::tool_names::resolve_tool_name(
                    name,
                    app_id,
                    mcp_config.map(|cfg| &*cfg.tool_names),
                    field_profiles_arg,
                );
            if gateway {
                return None;
            }
            let tool_id = field_profiles_arg
                .and_then(|set| {
                    set.resolve_tool_id_for_definition(effective, app_id, mcp_server, server_type)
                })
                .map(|m| m.tool_id);
            Some((tool_id, mcp_server.map(str::to_string)))
        };
        let find_rewrite_rule = |name: &str, server_type: Option<&str>| -> Option<&Rule> {
            let (tool_id, mcp_server) = resolve_for(name, server_type)?;
            let resolver = ToolDefinitionResolver {
                tool_id: tool_id.as_deref(),
            };
            rewrite_rules.iter().copied().find(|r| {
                tool_rules::applies_to_server(r, mcp_server.as_deref())
                    && tool_rules::evaluate(r, &resolver)
            })
        };

        let tool_defs = request.tool_definitions_with_server_type();
        let mut name_to_rule: std::collections::HashMap<String, (&Rule, &RuleAction)> =
            std::collections::HashMap::new();
        // Capture the wire `server_type` per tool name so substitute/intercept_only
        // bindings can carry it as the visible-mode discriminator (server-tool
        // ⇒ visible, client-tool ⇒ invisible). Built from the same walk as
        // `name_to_rule` so it sees the pre-mutation tool list.
        let mut name_to_server_type: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        for (name, server_type) in &tool_defs {
            if blocked_but_declared.contains(name) {
                continue;
            }
            if let Some(rule) = find_rewrite_rule(name, server_type.as_deref()) {
                name_to_rule.insert(name.clone(), (rule, &rule.action));
                name_to_server_type.insert(name.clone(), server_type.clone());
            }
        }
        // A tool a system message adds by value is not a declaration the
        // substitution below can replace, nor one an intercept binds: a rule
        // having the gateway run it is refused, never silently skipped
        // (a server tool there is refused before, by `unsupported`).
        if let ApiRequest::AnthropicMessages(req) = &*request
            && req.system_tool_definitions().any(|d| {
                d.get("name").and_then(serde_json::Value::as_str).is_some_and(|name| find_rewrite_rule(name, None).is_some())
            })
        {
            return Err(AppError::UnsupportedFeature {
                feature: "A tool the gateway runs for your policy, added in a system message by value (`tool_addition` with a `tool_definition`)",
                remedy: "declare the tool in `tools` and add it by reference",
            });
        }

        // First pass: SUBSTITUTE. Wholesale-replace the tool def via the wire
        // mutation primitive on `ApiRequest`.
        let substituted = request.substitute_tools_noting(|name| {
            name_to_rule
                .get(name)
                .and_then(|(_, action)| match action {
                    RuleAction::Substitute { with, .. } => Some(with.clone()),
                    _ => None,
                })
        });
        let substitutions: Vec<(String, String)> =
            substituted.iter().map(|s| (s.original.clone(), s.replaced.clone())).collect();
        rename_steps.push(substitutions.clone());
        for crate::api::ToolSubstitution { original, replaced, not_honoured, limits } in &substituted {
            // A definition the provider refuses (both domain lists, a
            // malformed entry) is refused here as it would be there: the
            // gateway runs its calls, so no upstream would see it.
            let mut client_limits = match limits {
                Ok(l) => l.clone(),
                Err(why) => return Err(AppError::BadRequest(format!("tool `{original}`: {why}"))),
            };
            if client_limits.max_uses.is_some()
                && let ApiRequest::AnthropicMessages(req) = &*request
            {
                client_limits.used_before = crate::pipeline::web_replay::calls_this_turn(&req.messages, original);
            }
            // `name_to_rule` was built from the same `tool_defs` walk that
            // `substitute_tools` mutated, so a hit must exist — but guard
            // defensively (e.g. if the closure logic above ever drifts) and
            // skip rather than panic on the request hot path.
            let Some((rule, action)) = name_to_rule.get(original).copied() else {
                tracing::warn!(
                    tool = %original,
                    "substitute_tools mutated a tool with no matching rule entry; skipping binding"
                );
                continue;
            };
            let RuleAction::Substitute { intercept, .. } = action else {
                tracing::warn!(
                    tool = %original,
                    "substitute_tools mutated a tool whose rule action is not Substitute; skipping binding"
                );
                continue;
            };
            let intercept = intercept.clone();
            let original_server_type = name_to_server_type
                .get(original)
                .cloned()
                .unwrap_or(None);
            let declares = match action {
                RuleAction::Substitute { with, .. } => crate::web::DeclaredArgs::of_schema(&with.parameters),
                _ => crate::web::DeclaredArgs::default(),
            };
            intercept_bindings.push(crate::proxy::content::InterceptBinding {
                original_name: original.clone(),
                replaced_name: replaced.clone(),
                rule_id: rule.id.clone(),
                intercept,
                action: "substitute".to_string(),
                original_server_type,
                declares,
                not_honoured: not_honoured.clone(),
                client_limits,
            });
            injection_blocks.push(crate::proxy::content::InjectionBlock {
                transform: "tool_policy".to_string(),
                scope: "tools".to_string(),
                field: "tools".to_string(),
                action: "substitute".to_string(),
                content: format!("{original} → {replaced}"),
            });
            flags.tools_modified = true;
        }
        if capture_diffs && !substitutions.is_empty() {
            let diff_text = substitutions
                .iter()
                .map(|(o, n)| format!("- Substituted: {o} → {n}"))
                .collect::<Vec<_>>()
                .join("\n");
            step_diffs.push(TransformStepDiff {
                name: "tool_policy".to_string(),
                diff: diff_text,
            });
        }

        // Second pass: INTERCEPT_ONLY. Wire definition stays intact; only the
        // response-side handler is bound. No substitute_tools call needed —
        // emit the binding from the original name directly.
        for (name, server_type) in &tool_defs {
            if let Some((rule, action)) = name_to_rule.get(name).copied()
                && let RuleAction::InterceptOnly { handler } = action
            {
                intercept_bindings.push(crate::proxy::content::InterceptBinding {
                    original_name: name.clone(),
                    replaced_name: name.clone(),
                    rule_id: rule.id.clone(),
                    intercept: handler.clone(),
                    action: "intercept_only".to_string(),
                    original_server_type: server_type.clone(),
                    // The client's own definition went out, and its schema
                    // is not read here: a cut page says only that it was
                    // cut, and a failed call names no optional argument.
                    declares: crate::web::DeclaredArgs::default(),
                    not_honoured: Vec::new(),
                    client_limits: Default::default(),
                });
            }
        }

        // Third pass: a tool the client lists as deferred and has not
        // declared yet (Claude Code declares one only once the model looks it
        // up) can still be called by name. A substitute rule matching it
        // declares the substitute, loaded, and binds the listed name, so a
        // call under either name runs through the gateway. Only a name the
        // client lists: a request that withheld the tool lists none. Never in
        // a request that declares no tools (it offers the model nothing to
        // call), nor for a name a block rule matches — a block wins over a
        // substitution, as on a declared tool, so a declared tool the block
        // removed is not brought back either.
        if let ApiRequest::AnthropicMessages(req) = request
            && !client_declared.is_empty()
        {
            for name in req.deferred_tool_names() {
                let (tool_id, mcp_server) = resolve_for(&name, None).unwrap_or_default();
                let resolver = ToolDefinitionResolver { tool_id: tool_id.as_deref() };
                if blocking_def_rules.iter().any(|r| {
                    tool_rules::applies_to_server(r, mcp_server.as_deref())
                        && tool_rules::evaluate(r, &resolver)
                }) {
                    continue;
                }
                let Some(rule) = find_rewrite_rule(&name, None) else { continue };
                let RuleAction::Substitute { with, intercept } = &rule.action else { continue };
                let tools = req.tools.get_or_insert_with(Vec::new);
                if tools.iter().any(|t| t.name == with.name) {
                    continue;
                }
                tools.push(crate::api::messages::AnthropicTool {
                    name: with.name.clone(),
                    description: with.description.clone(),
                    input_schema: Some(with.parameters.clone()),
                    cache_control: None,
                    extra: Default::default(),
                });
                intercept_bindings.push(crate::proxy::content::InterceptBinding {
                    original_name: name.clone(),
                    replaced_name: with.name.clone(),
                    rule_id: rule.id.clone(),
                    intercept: intercept.clone(),
                    action: "substitute".to_string(),
                    original_server_type: None,
                    declares: crate::web::DeclaredArgs::of_schema(&with.parameters),
                    not_honoured: Vec::new(),
                    client_limits: Default::default(),
                });
                injection_blocks.push(crate::proxy::content::InjectionBlock {
                    transform: "tool_policy".to_string(),
                    scope: "tools".to_string(),
                    field: "tools".to_string(),
                    action: "substitute".to_string(),
                    content: format!("{name} (deferred) → {}", with.name),
                });
                if capture_diffs {
                    step_diffs.push(TransformStepDiff {
                        name: "tool_policy".to_string(),
                        diff: format!("+ Declared: {} for the deferred {name}", with.name),
                    });
                }
                flags.tools_modified = true;
            }
        }

    }

    // The client's replay of server-tool calls the gateway ran for it:
    // restored as the call and result the upstream was sent, or folded
    // into marked user text — before every request-phase rule below, so
    // each reads a restored result as the tool result it is. Whatever the
    // rules: a conversation outlives the rule that made its blocks (a rule
    // turned off, a later request outside its filters), and those blocks
    // must never reach an upstream that did not issue them.
    let replay = match request {
        ApiRequest::AnthropicMessages(req) => Some(crate::pipeline::web_replay::restore(
            req,
            crate::crypto::get_encryption_key().as_ref(),
            user.tenant(),
            user.user(),
            &intercept_bindings,
        )),
        ApiRequest::Responses(req) => Some(crate::pipeline::web_replay::fold_responses(&mut req.input)),
        _ => None,
    };
    if let Some(replay) = replay.filter(|r| !r.is_empty()) {
        // The forwarded history is no longer the one the client sent:
        // its content keys are read again from it (the inbound
        // guardrail), and the row is marked modified.
        flags.messages_modified = true;
        badges.add_modified();
        if !replay.folded.is_empty() {
            badges.add(crate::audit::badge::AuditBadge::WebReplayFolded {
                count: u32::try_from(replay.folded.len()).unwrap_or(u32::MAX),
            });
        }
        if capture_diffs {
            let diff = replay
                .restored
                .iter()
                .map(|id| format!("~ Restored: {id}"))
                .chain(replay.folded.iter().map(|id| format!("~ Folded: {id}")))
                .chain(replay.dropped.iter().map(|id| format!("~ Dropped: {id}")))
                .collect::<Vec<_>>()
                .join("\n");
            step_diffs.push(TransformStepDiff { name: "web_replay".to_string(), diff });
        }
        injection_blocks.extend(replay.injection_blocks());
    }

    // 0b. Tool-result redaction — rewrite tool_result blocks on the request
    // side before the scripts and upstream forwarding. The unified evaluator walks
    // `phase=request, scope=tool_results, action=replace` rules and runs each
    // hit's `Replace` payload (regex + with, wholesale, or drop) against the
    // joined-text view of the result body. scripts running next see
    // already-redacted content. Matching is done by the per-protocol walker
    // in `ApiRequest::redact_tool_results`, which produces the
    // `(tool_name, tool_use_id, content_text)` triples that drive the
    // resolver — same code path for all four inbound protocols including
    // Gemini (no longer a silent no-op).
    let result_rules = tool_rules::extract_for_each_tool(
        tool_rules,
        tool_rules::Phase::Request,
        Scope::ToolResults,
        tool_rules::RuleAxes {
            model: Some(&resolved_model),
            app_id,
            ..Default::default()
        },
    );
    let replace_result_rules: Vec<&Rule> = result_rules
        .iter()
        .copied()
        .filter(|r| matches!(r.action.kind(), ActionKind::Replace))
        .collect();
    if !replace_result_rules.is_empty() {
        let rules_for_walk = replace_result_rules.clone();
        // Observing: every result is left as sent, and what a rewrite would
        // have made of it is recorded, marked not applied.
        let observe = tool_enforcement.observes();
        let mut observed: Vec<crate::proxy::content::RedactedToolResultInfo> = Vec::new();
        let find_redaction = |name_hint: &str, content: &str, args: Option<&serde_json::Value>| {
            // Try each rule in order — stop at the first hit that produces
            // an actual rewrite (regex non-match returns None and lets a
            // later rule have a shot).
            let opened = crate::config::tool_names::opened_arguments(name_hint, args, app_id);
            let call = crate::config::tool_names::resolve_tool_call(
                name_hint,
                opened.as_deref(),
                app_id,
                mcp_config.map(|cfg| &*cfg.tool_names),
                field_profiles_arg,
            );
            let crate::config::tool_names::ToolName { local: effective_name, mcp_server, .. } = call.tool;
            let args = call.arguments.as_deref();
            let tool_id = field_profiles_arg
                .and_then(|set| set.resolve_tool_id(effective_name, app_id, mcp_server))
                .map(|s| s.to_string());
            for rule in &rules_for_walk {
                if !tool_rules::applies_to_server(rule, mcp_server) {
                    continue;
                }
                let resolver = ToolResultResolver {
                    name: effective_name,
                    arguments: args,
                    content,
                    field_profiles: field_profiles_arg,
                    app_id,
                    mcp_server,
                    tool_id: tool_id.as_deref(),
                };
                if !tool_rules::evaluate(rule, &resolver) {
                    continue;
                }
                let new_content = match tool_rules::apply_replacement(&rule.action, content) {
                    Some(s) => s,
                    None => continue,
                };
                let title = rule
                    .title
                    .clone()
                    .unwrap_or_else(|| "Redacted by policy".to_string());
                let description = rule.description.clone().unwrap_or_else(|| {
                    "Tool result redacted by administrator policy".to_string()
                });
                return Some((new_content, title, description, rule.id.clone()));
            }
            None
        };
        let redactions = request.redact_tool_results(|name_hint, id, content, args| {
            let hit = find_redaction(name_hint, content, args)?;
            if !observe {
                return Some(hit);
            }
            let (redacted_content, rule_name, reason, rule_id) = hit;
            observed.push(crate::proxy::content::RedactedToolResultInfo {
                tool_use_id: id.to_string(),
                tool_name: (!name_hint.is_empty()).then(|| name_hint.to_string()),
                original_content: content.to_string(),
                redacted_content,
                rule_name,
                reason,
                rule_id,
                not_applied: true,
            });
            None
        });
        if !observed.is_empty() {
            badges.add(crate::audit::AuditBadge::ModifiedNotApplied);
            redacted_tool_results.extend(observed);
        }
        if !redactions.is_empty() {
            // Redaction is a "content rewritten by a transform" event — use
            // the umbrella `Modified` badge. Per-rule detail lives in
            // `transform_diff.redacted_tool_results` + `injection_blocks[]`.
            badges.add_modified();
            flags.messages_modified = true;
            // Emit injection_blocks for each redaction so the audit UI surfaces
            // the change alongside existing transform records.
            for info in &redactions {
                injection_blocks.push(crate::proxy::content::InjectionBlock {
                    transform: "tool_result_redact".to_string(),
                    scope: "messages".to_string(),
                    field: format!("tool_result[{}]", info.tool_use_id),
                    action: "redact".to_string(),
                    content: format!(
                        "{} → {}",
                        preview(&info.original_content, 80),
                        preview(&info.redacted_content, 80)
                    ),
                });
            }
            if capture_diffs {
                let diff_text = redactions
                    .iter()
                    .map(|r| {
                        format!(
                            "- {} ({}): {} → {}",
                            r.tool_name.as_deref().unwrap_or("?"),
                            r.rule_name,
                            preview(&r.original_content, 60),
                            preview(&r.redacted_content, 60)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                step_diffs.push(TransformStepDiff {
                    name: "tool_result_redact".to_string(),
                    diff: diff_text,
                });
            }
            redacted_tool_results.extend(redactions);
        }
    }

    // Model alias for script filtering (original name before routing resolved the upstream).
    let requested_model = request.model().to_string();

    // 1. script chain (if any program runs on this request). The
    // projection converts the conversation only when a running program reads
    // it: a chain of `tools` and `system_prompt` programs is handed a context
    // without the conversation's messages, so a long history is not converted
    // on every request for it.
    let running: Vec<&TransformProgram> = active_programs
        .iter()
        .filter(|p| p.runs_on_request(Some(&requested_model), app_id))
        .collect();
    if !running.is_empty() {
        // Tool defs the request-phase Substitute pass rewrote — wire-side
        // tool name is now the *replaced* name. Pass through to the script
        // projection so scripts can gate on `tool.is_gateway_substituted`
        // instead of inferring from schema presence.
        let substituted_tool_names: std::collections::HashSet<String> = intercept_bindings
            .iter()
            .filter(|b| b.action == "substitute")
            .map(|b| b.replaced_name.clone())
            .collect();
        let project = if running.iter().any(|p| p.reads_conversation()) {
            context::from_api_request
        } else {
            context::without_conversation
        };
        let ctx = project(
            request,
            user,
            app_id,
            context_window,
            upstream_provider,
            needs_translation,
            &substituted_tool_names,
        );

        // Snapshot the script messages before script execution to detect actual changes.
        // The domain conversion may produce more messages than the native request
        // (e.g. Anthropic ToolResult splitting), so we compare against the script
        // projection — not the native count — to avoid spurious diffs.
        // Include tool_calls in the snapshot so scripts that mutate only the
        // `tool_calls` array (drop/rename/rewrite args) still trigger message sync.
        let snapshot_msgs = |msgs: &[crate::scripting::context::ScriptMessage]| {
            msgs.iter()
                .map(|m| {
                    let tcs: Vec<(String, String, String)> = m
                        .tool_calls
                        .iter()
                        .map(|t| (t.id.clone(), t.name.clone(), t.arguments_json.clone()))
                        .collect();
                    // The answered result and the origin say which message
                    // it is: a script changing either changed the messages.
                    (m.role.clone(), m.content.clone(), tcs, m.tool_call_id.clone(), m.origin)
                })
                .collect::<Vec<_>>()
        };
        let original_msg_snapshot = snapshot_msgs(&ctx.messages);
        let original_system_prompt = ctx.system_prompt.clone();
        let original_tools = ctx.tools.clone();

        let (modified_ctx, script_program_outcomes, script_step_diffs, script_injection_blocks) =
            script_engine.execute_chain(active_programs, ctx, capture_diffs, Some(&requested_model), script_fail_mode)?;

        let changed = context::ChangedFields {
            system_prompt: modified_ctx.system_prompt != original_system_prompt,
            messages: snapshot_msgs(&modified_ctx.messages) != original_msg_snapshot,
            tools: modified_ctx.tools != original_tools,
        };

        // Apply modifications back to the request
        // A script edits the tool list as a whole and keeps no identity, so
        // a tool in the same place, the same in all but a name no tool had
        // before, is read as renamed: a reference follows it rather than
        // being dropped as a removal. Anything else that changed name is a
        // removal, so a reference never lands on a different tool.
        if changed.tools && modified_ctx.tools.len() == original_tools.len() {
            rename_steps.push(
                original_tools
                    .iter()
                    .zip(&modified_ctx.tools)
                    .filter(|(before, after)| {
                        before.name != after.name
                            && !original_tools.iter().any(|t| t.name == after.name)
                            && before.description == after.description
                            && before.parameters_json == after.parameters_json
                            && before.kind == after.kind
                            && before.config_json == after.config_json
                    })
                    .map(|(before, after)| (before.name.clone(), after.name.clone()))
                    .collect(),
            );
        }
        let change_descriptions = context::apply_to_api_request(&modified_ctx, request, changed);

        // Convert per-program outcomes into ScriptError badges (errored-only)
        // and accumulate them in `program_outcomes` for the trace viewer.
        for outcome in &script_program_outcomes {
            if matches!(outcome.outcome, TransformProgramOutcome::Errored) {
                badges.add_script_error(Phase::Request, outcome.name.clone());
            }
        }
        program_outcomes.extend(script_program_outcomes);
        step_diffs.extend(script_step_diffs);
        injection_blocks.extend(script_injection_blocks);

        // Translate ctx-level change descriptions into typed flags. A script
        // edit with no place on the wire (`…_not_applied`) changed nothing it
        // claims to: the row says not applied, never a modification.
        for change in change_descriptions {
            match change.as_str() {
                c if c.ends_with("_not_applied") => badges.add(crate::audit::AuditBadge::ModifiedNotApplied),
                "system_prompt" | "system_prompt_removed" => flags.system_prompt_modified = true,
                "tools" => flags.tools_modified = true,
                c if c.starts_with("message") => flags.messages_modified = true,
                _ => {}
            }
        }

        // Check if compression was applied (for session detection)
        if modified_ctx
            .metadata
            .get("compression")
            .is_some_and(|v| v == "applied")
        {
            flags.compression_applied = true;
            badges.add_compressed();
        }
    }

    // 2. Ask a streaming ChatCompletions upstream for the usage chunk — the
    // gateway reads it for the audit and the budgets. Only `include_usage` is
    // set: every other member the client sent (`include_obfuscation`) travels
    // as it is, and what the client itself asked is honoured on the way back
    // (`EventEmitter::with_chat_usage`). Internal-only — not surfaced as a
    // badge (operator-irrelevant).
    if request.is_streaming()
        && let ApiRequest::ChatCompletions(req) = request
    {
        match req.stream_options.as_mut().and_then(serde_json::Value::as_object_mut) {
            Some(options) => {
                options.insert("include_usage".to_string(), serde_json::Value::Bool(true));
            }
            None => req.stream_options = Some(serde_json::json!({"include_usage": true})),
        }
    }

    // Read before a name is changed: the rules name a tool by its own.
    let offered = declared_names(request);

    // 3. Sanitize request (tool names, etc.)
    let introduced = |name: &str| offered.iter().any(|o| o == name) && !the_clients.iter().any(|c| c == name);
    let sanitize_result = super::sanitize::sanitize_request(request, fit_names, introduced, capture_diffs);
    if sanitize_result.renamed_count > 0 {
        badges.add_sanitized_tool_names(sanitize_result.renamed_count);
        flags.tools_modified = true;
    }
    if let Some(diff) = sanitize_result.step_diff {
        step_diffs.push(diff);
    }
    // Capture tool name renames as injection blocks
    for (original, sanitized) in &sanitize_result.renames {
        injection_blocks.push(crate::proxy::content::InjectionBlock {
            transform: "sanitize_tool_names".to_string(),
            scope: "tools".to_string(),
            field: "tools".to_string(),
            action: "rename".to_string(),
            content: format!("{original} → {sanitized}"),
        });
    }

    // Re-validate intercept bindings against the post-script / post-sanitize tool
    // set. Rules earlier in this function may have emitted a binding whose
    // `replaced_name` was the wire name at that moment; subsequent steps (a script
    // scripts removing or renaming a tool def, sanitize_tool_names rewriting
    // the wire name) can leave the binding pointing at a name the upstream
    // will never echo, breaking the substitution invariant. Three adjustments:
    // (1) apply sanitize_request's known rename map to bindings — single-pass
    // lookup via a HashMap, so a `(a,b),(b,c)` rename list can't chain a
    // binding from `a` through `b` to `c`; (2) drop any binding whose
    // `replaced_name` no longer appears in the request's tool set (a script
    // removal or rename-without-mapping); (3) when two rules put their tool
    // under the same name, the second binding
    // would be silently shadowed by `intercept_binding_for`'s first-match
    // lookup — dedup on `replaced_name` and drop the later-positioned ones
    // with a `post_rewrite_collision` reason. Each drop emits one
    // `InjectionBlock` so audit surfaces *which* call was orphaned/shadowed
    // rather than silently letting the upstream's echo flow to the client.
    if !intercept_bindings.is_empty() {
        let rename_map: std::collections::HashMap<&str, &str> = sanitize_result
            .renames
            .iter()
            .map(|(o, s)| (o.as_str(), s.as_str()))
            .collect();
        for binding in &mut intercept_bindings {
            if let Some(sanitized) = rename_map.get(binding.replaced_name.as_str()) {
                binding.replaced_name = (*sanitized).to_string();
            }
        }
        let current_tool_names: std::collections::HashSet<String> = request
            .tool_definitions_with_server_type()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        // Pass 1: drop orphans (binding's `replaced_name` no longer in wire).
        let mut dropped: Vec<(crate::proxy::content::InterceptBinding, &'static str)> = Vec::new();
        intercept_bindings.retain(|b| {
            if current_tool_names.contains(&b.replaced_name) {
                true
            } else {
                dropped.push((b.clone(), "post_rewrite_orphan"));
                false
            }
        });
        // Pass 2: dedup on `replaced_name` — keep the first occurrence,
        // drop the rest with `post_rewrite_collision`. `intercept_binding_for`
        // returns the first match, so a shadowed binding is silently
        // unreachable; surface it in audit.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        intercept_bindings.retain(|b| {
            if seen.insert(b.replaced_name.clone()) {
                true
            } else {
                dropped.push((b.clone(), "post_rewrite_collision"));
                false
            }
        });
        for (b, reason) in &dropped {
            tracing::warn!(
                original = %b.original_name,
                replaced = %b.replaced_name,
                rule_id = ?b.rule_id,
                binding_action = %b.action,
                reason = %reason,
                tool_count = current_tool_names.len(),
                "intercept binding dropped by post-emission revalidation"
            );
            let payload = serde_json::json!({
                "original_name": b.original_name,
                "replaced_name": b.replaced_name,
                "rule_id": b.rule_id,
                "binding_action": b.action,
                "reason": reason,
            });
            injection_blocks.push(crate::proxy::content::InjectionBlock {
                transform: "tool_policy".to_string(),
                scope: "tools".to_string(),
                field: "intercept_binding".to_string(),
                action: "drop".to_string(),
                content: payload.to_string(),
            });
        }
    }

    // 4. The history's tool references, against the tools as now declared:
    //    one pass, after every step that renames or removes a declaration.
    rename_steps.push(sanitize_result.renames.clone());
    for edit in retarget_tool_references(request, &client_declared, &rename_steps) {
        let (action, content, diff) = match &edit.renamed_to {
            Some(to) => ("rename", format!("{} → {to}", edit.name), format!("~ Tool reference: {} → {to}", edit.name)),
            None => ("remove", edit.name.clone(), format!("- Tool reference: {}", edit.name)),
        };
        injection_blocks.push(crate::proxy::content::InjectionBlock {
            transform: "tool_policy".to_string(),
            scope: "messages".to_string(),
            field: "tool_reference".to_string(),
            action: action.to_string(),
            content,
        });
        if capture_diffs {
            step_diffs.push(TransformStepDiff { name: "tool_policy".to_string(), diff });
        }
        flags.messages_modified = true;
    }

    // Emit unified Modified badge once if any setter recorded a content change
    // through `injection_blocks`.
    if !injection_blocks.is_empty() {
        badges.add_modified();
    }

    // A tool an observing policy would have removed is still offered: never withheld.
    let withheld_tools: Vec<crate::proxy::content::BlockedToolInfo> =
        blocked_tools
            .iter()
            .filter(|b| !b.not_applied && !offered.contains(&b.name))
            .cloned()
            .collect();
    let sent_names = sanitize_result
        .sent_names
        .run_by_the_gateway(|sent| intercept_bindings.iter().any(|b| b.replaced_name == sent))
        .withholding(withheld_tools.iter().map(|b| b.name.as_str()));

    Ok(TransformResult {
        badges,
        program_outcomes,
        flags,
        step_diffs: if capture_diffs && !step_diffs.is_empty() {
            Some(step_diffs)
        } else {
            None
        },
        injection_blocks,
        blocked_tools,
        withheld_tools,
        redacted_tool_results,
        intercept_bindings,
        sent_names,
    })
}

/// The tools an Anthropic request declares, by name; empty on any other
/// protocol, which carries no `tool_reference`.
fn anthropic_declared_names(request: &ApiRequest) -> std::collections::HashSet<String> {
    match request {
        ApiRequest::AnthropicMessages(req) => req.tools.iter().flatten().map(|t| t.name.clone()).collect(),
        _ => std::collections::HashSet::new(),
    }
}

/// Point the history's `tool_reference`s at the tools as declared now. A name
/// still declared, or one the client never declared (its own reference, not
/// the gateway's to repair), is kept; any other follows `rename_steps` — one
/// lookup per step, so `(a, b), (b, c)` within one step does not chain — to
/// the name it is declared under, or is removed when it is declared under none.
fn retarget_tool_references(
    request: &mut ApiRequest,
    client_declared: &std::collections::HashSet<String>,
    rename_steps: &[Vec<(String, String)>],
) -> Vec<crate::api::messages::ReferenceEdit> {
    use crate::api::messages::ReferenceFate;
    let declared = anthropic_declared_names(request);
    let ApiRequest::AnthropicMessages(req) = request else { return Vec::new() };
    if client_declared.is_subset(&declared) {
        return Vec::new();
    }
    let steps: Vec<std::collections::HashMap<&str, &str>> = rename_steps
        .iter()
        .map(|step| step.iter().map(|(from, to)| (from.as_str(), to.as_str())).collect())
        .collect();
    req.retarget_tool_references(
        |name| {
            if declared.contains(name) || !client_declared.contains(name) {
                return ReferenceFate::Keep;
            }
            let now = steps.iter().fold(name, |n, step| step.get(n).copied().unwrap_or(n));
            if now != name && declared.contains(now) {
                ReferenceFate::Rename(now.to_string())
            } else {
                ReferenceFate::Remove
            }
        },
        |removed| {
            format!(
                "[Tool Policy] No longer available, so not loaded: {}.",
                removed.join(", ")
            )
        },
    )
}

/// Outcome of the inbound-prompt guardrail hop ([`scan_inbound_request`]).
#[derive(Debug, Default)]
pub struct InboundGuardrailOutcome {
    /// Audit badges to merge onto the request-side row — a `Guardrail`
    /// aggregate when content flagged, and/or a `GuardrailError` on a detector
    /// outage. Empty when the hop was inert or nothing flagged.
    pub badges: Vec<crate::audit::badge::AuditBadge>,
    /// Whether enforce mode mutated the request (a flagged input was replaced
    /// with a placeholder). The caller stamps a `Modified` chip when set.
    pub messages_modified: bool,
    /// One trace step per flagged/errored inbound message, anchored by the
    /// **domain message index** (`tool_use_id`) so the session / audit trace can
    /// render a guardrail banner on the exact flagged message. Empty when the
    /// hop was inert or every input scanned clean. A tool's step is anchored by
    /// [`super::tool_descriptions::STEP_PREFIX`] instead.
    pub steps: Vec<crate::proxy::content::GuardrailStepDiff>,
    /// Why each item an enforce check withheld is withheld, those withheld on
    /// an earlier request and sent back as history included.
    pub withheld: Vec<crate::guardrail::Withheld>,
    /// Set when what is left to forward is not what was asked, so the proxy
    /// refuses it: the text of the user's latest message is among them, or
    /// some of them no detector answered for. A document or a tool's result
    /// that was flagged is a third party's text, and does not set it.
    pub refuse: Option<crate::guardrail::Withheld>,
    /// The results that withheld the text of the user's latest message: what the
    /// request is refused for, when it is refused for that text.
    pub refused_by: Vec<crate::guardrail::ResultKey>,
    /// How long the classifier held the request, and whether it read all it
    /// was sent of the texts the request waited for; `None` when it was asked nothing, or nobody waited for it.
    pub scan: Option<(std::time::Duration, bool)>,
    /// The injection check nobody waited for ([`Observing::Beside`]): the
    /// request's row does.
    pub beside: Option<InboundScan>,
    /// What the request waited for that check all the same, for want of
    /// memory to hold its texts beside it.
    pub waited: std::time::Duration,
    /// All that was found in the tools' descriptions, reported before or not: for
    /// an answer that is the verdict.
    pub described: Vec<crate::audit::badge::AuditBadge>,
    /// The items recorded with a finding this request reports.
    pub reported: Vec<crate::guardrail::screened::Reported>,
}

impl InboundGuardrailOutcome {
    /// Whether the request, which is refused, is refused for `said`: it withheld the
    /// user's latest message, or it is no answer of a check that had to give one.
    pub(super) fn is_refused_for(&self, said: &DetectorResult) -> bool {
        use crate::guardrail::{Unchecked, Withheld};
        let unanswered = self.refuse == Some(Withheld::Unavailable);
        self.refused_by.contains(&said.key()) || (unanswered && said.unchecked.is_some_and(|why| why != Unchecked::TooLong))
    }

    /// Adds what the check of the request's tools found. The two were read side
    /// by side, so the request waited for the longer one, never for their sum.
    pub(super) fn join(&mut self, tools: super::tool_descriptions::ToolsRead) {
        use std::time::Duration;
        let held = |scan: Option<(Duration, bool)>| scan.map_or(Duration::ZERO, |(took, _)| took);
        let waited = (held(self.scan) + self.waited).max(held(tools.scan) + tools.waited);
        self.scan = match (self.scan, tools.scan) {
            (Some(a), Some(b)) => Some((a.0.max(b.0), a.1 && b.1)),
            (one, other) => one.or(other),
        };
        self.waited = waited.saturating_sub(held(self.scan));
        self.beside = match (self.beside.take(), tools.beside) {
            (Some(one), Some(other)) => Some(one.with(other)),
            (one, other) => one.or(other),
        };
        if !tools.told.is_empty() {
            let told = InboundScan::of_told(tools.told);
            self.beside = Some(match self.beside.take() {
                Some(scan) => scan.with(told),
                None => told,
            });
        }
        self.described = tools.found;
        self.badges.extend(tools.badges);
        self.steps.extend(tools.steps);
        self.withheld.extend(tools.withheld);
        // The user's own message withheld for what it is comes first: sent
        // again, it is refused again.
        self.refuse = self.refuse.or(tools.refuse);
    }
}

/// The conversation item of the user's latest message
/// ([`context::is_user_message`]).
fn latest_user_item(request: &ApiRequest) -> Option<usize> {
    let items = crate::api::domain_request::DomainRequest::conversation_len(request);
    (0..items).rev().find(|&item| context::is_user_message(request, item))
}

/// Why the request is refused, if it is. The user's own message withheld for
/// what it is (`own`) comes first: sent again, it is refused again. Else no
/// detector answered for some of the request: the model would answer from
/// placeholders, and it may pass in a moment.
fn refusal(own: Option<crate::guardrail::Withheld>, unanswered: bool) -> Option<crate::guardrail::Withheld> {
    use crate::guardrail::Withheld;
    own.filter(|why| *why != Withheld::Unavailable).or(unanswered.then_some(Withheld::Unavailable))
}

/// The order the classifier reads the messages `to_read` in; how many of them,
/// at its head, are the text of the user's latest message (item `latest`),
/// and how many that message's in all, its documents with it. That text is
/// read first and alone, so neither its documents, the history's length nor
/// the wait for either decides whether it was read; then the newest, so what a
/// slow detector leaves unread is old.
fn reading_order(mut to_read: Vec<usize>, messages: &[context::ScanMessage], latest: Option<usize>) -> (Vec<usize>, usize, usize) {
    let is_latest = |i: usize| Some(messages[i].item) == latest;
    let is_own = |i: usize| messages[i].source == TextSource::UserText;
    to_read.sort_by_key(|&i| if is_latest(i) { (0, usize::from(!is_own(i)), i) } else { (1, 0, usize::MAX - i) });
    let prose = to_read.partition_point(|&i| is_latest(i) && is_own(i));
    let own = to_read.partition_point(|&i| is_latest(i));
    (to_read, prose, own)
}

/// The batches `inputs`, in [`reading_order`], go to the classifier in, and how
/// many of them are read before the others start. A `guardrail_check` detector
/// takes them all in one call and reads them in order itself, and so does what
/// stands before a decision model (no `protocol`), which counts its calls. For another, the
/// text of the user's latest message (the first `prose`), its documents (up to
/// `own`) and the history never share a batch, and that text goes first; the
/// others run `INBOUND_BATCHES_IN_FLIGHT` at a time, so a conversation screened
/// whole waits a few round-trips, not one per batch.
fn inbound_batches(
    protocol: Option<crate::guardrail::ClassifierProtocol>,
    inputs: &[GuardrailInput],
    prose: usize,
    own: usize,
) -> (Vec<&[GuardrailInput]>, usize) {
    if matches!(protocol, None | Some(crate::guardrail::ClassifierProtocol::GuardrailCheck)) {
        let batches: Vec<_> = (!inputs.is_empty()).then_some(inputs).into_iter().collect();
        let first = batches.len();
        return (batches, first);
    }
    let parts = [&inputs[..prose], &inputs[prose..own], &inputs[own..]];
    (parts.into_iter().flat_map(|part| part.chunks(INBOUND_BATCH)).collect(), prose.div_ceil(INBOUND_BATCH))
}

/// How many texts one round-trip to a detector the gateway batches for carries.
const INBOUND_BATCH: usize = 32;

/// How many inbound classifier round-trips one request has in flight.
const INBOUND_BATCHES_IN_FLIGHT: usize = 4;

/// The texts of a request one reading takes, in [`reading_order`], each once
/// for every check of its checkpoint.
struct ToRead {
    inputs: Vec<GuardrailInput>,
    /// Aligned 1:1 with `inputs`.
    of: Vec<DetectorCheck>,
    /// How many of the inputs are of the latest message's text, and of all of
    /// it.
    latest_of: (usize, usize),
}

impl ToRead {
    /// Those of `unread` (their places in `messages`) that a check enforces, or
    /// those that one observes, each with those checks. A text no check reads is
    /// in neither, and one that has checks of both modes is in both.
    ///
    /// INVARIANT: a request is read in one part for each *mode*, never one for
    /// each checkpoint: what observes neither delays, fails nor takes time from
    /// what enforces, and a request whose checks share a mode is one reading.
    fn of_mode(enforces: bool, checks: &RequestChecks, unread: &[usize], messages: &[context::ScanMessage], latest: Option<usize>) -> Self {
        let checks_of = |i: usize| {
            let at = messages[i].source.checkpoint(CheckKind::Classifier(uuid::Uuid::nil()));
            let of_it = at.map(|at| checks.reads(at)).unwrap_or_default();
            of_it.iter().filter(move |check| check.enforces() == enforces)
        };
        let mine = unread.iter().copied().filter(|&i| checks_of(i).next().is_some()).collect();
        let (order, prose, own) = reading_order(mine, messages, latest);
        let input = |i: usize| GuardrailInput { id: i.to_string(), classifiable: messages[i].to_read().into_owned(), target: String::new() };
        // From texts to a text for each of its checks.
        let count = |texts: &[usize]| -> usize { texts.iter().map(|&i| checks_of(i).count()).sum() };
        let (prose, own) = (count(&order[..prose]), count(&order[..own]));
        let (inputs, of) = order.into_iter().flat_map(|i| checks_of(i).map(move |check| (input(i), check.clone()))).unzip();
        Self { inputs, of, latest_of: (prose, own) }
    }

    fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    /// The same texts, those of each detector apart, in the order they were in.
    fn by_detector(self) -> Vec<Self> {
        let (prose, own) = self.latest_of;
        let mut parts: Vec<Self> = Vec::new();
        for (i, (input, check)) in self.inputs.into_iter().zip(self.of).enumerate() {
            let same = |part: &Self| part.of.first().is_some_and(|first| first.asks_as(&check));
            let at = parts.iter().position(same);
            let at = at.unwrap_or_else(|| {
                parts.push(Self { inputs: Vec::new(), of: Vec::new(), latest_of: (0, 0) });
                parts.len() - 1
            });
            let part = &mut parts[at];
            part.inputs.push(input);
            part.of.push(check);
            part.latest_of.0 += usize::from(i < prose);
            part.latest_of.1 += usize::from(i < own);
        }
        parts
    }

    /// What its detectors say when the row leaves before they have read: no more
    /// than a row carries. Of the first of them, each is read by then, and on the
    /// row, or is put there as not read, so the row is full without the rest.
    fn unread(&self) -> Vec<DetectorResult> {
        let mut unread: Vec<DetectorResult> = Vec::new();
        let mut before: std::collections::HashMap<(uuid::Uuid, Checkpoint), i32> = std::collections::HashMap::new();
        for check in self.of.iter().take(MOST_RESULTS) {
            let mut result = check.unread(crate::guardrail::Unchecked::Timeout);
            let item = before.entry((result.detector_id, result.place)).or_default();
            result.item = *item;
            *item += 1;
            unread.push(result);
        }
        unread
    }

    /// The places its texts have among the request's messages.
    fn places(&self) -> impl Iterator<Item = usize> + '_ {
        self.inputs.iter().filter_map(|input| input.id.parse().ok())
    }

    /// Leaves out the texts whose place `keep` refuses.
    fn keep(&mut self, keep: impl Fn(usize) -> bool) {
        let kept: Vec<bool> = self.inputs.iter().map(|input| input.id.parse::<usize>().is_ok_and(&keep)).collect();
        let among = |n: usize| kept.iter().take(n).filter(|kept| **kept).count();
        self.latest_of = (among(self.latest_of.0), among(self.latest_of.1));
        let mut at = kept.iter();
        self.inputs.retain(|_| at.next().is_some_and(|kept| *kept));
        let mut at = kept.iter();
        self.of.retain(|_| at.next().is_some_and(|kept| *kept));
    }
}

/// What a classifier said of a request's texts, each finding under its text's
/// place in the request's messages.
#[derive(Default)]
struct TextsRead {
    /// What replaces each withheld text.
    strips: std::collections::HashMap<usize, String>,
    steps: Vec<crate::proxy::content::GuardrailStepDiff>,
    badges: Vec<crate::audit::badge::AuditBadge>,
    /// The texts a detector failed on with their batch: read by nothing.
    failed: Vec<usize>,
    /// What the detectors each text was withheld for said of it.
    withheld_by: Vec<(usize, DetectorResult)>,
    /// How long each detector was at it, by a check that asks it.
    took: Vec<(DetectorCheck, std::time::Duration)>,
}

impl TextsRead {
    /// When the time of `check`'s detector would have begun, for it to have left
    /// `now` what this reading did not use: all of it, for a detector that was
    /// not asked. A detector that ended first is not charged for the wait for
    /// the others.
    fn began(&self, check: &DetectorCheck, now: tokio::time::Instant) -> tokio::time::Instant {
        let took = self.took.iter().find(|(asked, _)| asked.asks_as(check)).map(|(_, took)| *took);
        took.and_then(|took| now.checked_sub(took)).unwrap_or(now)
    }
}

/// Read a request's texts, in the time each detector has since `began`. Two
/// detectors read at the same time: neither waits for the other, nor takes its
/// time.
///
/// `began` says of a check when the time of its detector began: a detector asked
/// twice for one request has one time for both ([`TextsRead::began`]).
async fn read_texts(texts: ToRead, reader: &crate::guardrail::Reader, began: impl Fn(&DetectorCheck) -> tokio::time::Instant) -> TextsRead {
    let parts = texts.by_detector();
    let mut read = TextsRead::default();
    for part in futures::future::join_all(parts.iter().map(|part| read_part(part, reader, &began))).await {
        for (i, notice) in part.strips {
            crate::guardrail::scan::withhold(&mut read.strips, i, notice);
        }
        read.steps.extend(part.steps);
        read.badges.extend(part.badges);
        read.failed.extend(part.failed);
        read.withheld_by.extend(part.withheld_by);
        read.took.extend(part.took);
    }
    read
}

/// Read the texts of one detector.
async fn read_part(texts: &ToRead, reader: &crate::guardrail::Reader, began: impl Fn(&DetectorCheck) -> tokio::time::Instant) -> TextsRead {
    use futures::StreamExt;
    let mut read = TextsRead::default();
    let Some(check) = texts.of.first() else { return read };
    let deadline = check.deadline_from(began(check));
    let asked_at = tokio::time::Instant::now();
    let (prose, own) = texts.latest_of;
    let (batches, first_batches) = inbound_batches(check.protocol(), &texts.inputs, prose, own);
    let mut calls = Vec::with_capacity(batches.len());
    let mut from = 0;
    for batch in &batches {
        // The batches follow one another over the inputs.
        let of = &texts.of[from..from + batch.len()];
        from += batch.len();
        calls.push(crate::guardrail::run_checks_by(of, batch, GuardrailSurface::Inbound, reader, deadline));
    }
    let after = calls.split_off(first_batches);
    let mut outcomes: Vec<_> = futures::stream::iter(calls).buffered(INBOUND_BATCHES_IN_FLIGHT).collect().await;
    outcomes.extend(futures::stream::iter(after).buffered(INBOUND_BATCHES_IN_FLIGHT).collect::<Vec<_>>().await);
    for (batch, outcome) in batches.iter().zip(outcomes) {
        let Some(outcome) = outcome else { continue };
        if outcome.nothing_read {
            read.failed.extend(batch.iter().filter_map(|input| input.id.parse::<usize>().ok()));
        }
        for (id, notice) in outcome.strips {
            if let Ok(i) = id.parse() {
                crate::guardrail::scan::withhold(&mut read.strips, i, notice);
            }
        }
        read.withheld_by.extend(outcome.said.into_iter().filter(|(_, said)| said.action == DetectorAction::Replaced).filter_map(|(id, said)| Some((id.parse().ok()?, said))));
        read.steps.extend(outcome.steps);
        read.badges.extend(outcome.badges);
    }
    read.took.push((check.clone(), asked_at.elapsed()));
    read
}

/// Whether these badges, the classifier's, say it read all it was sent.
pub(super) fn all_read(badges: &[crate::audit::badge::AuditBadge]) -> bool {
    !badges.iter().any(|b| {
        matches!(b, crate::audit::badge::AuditBadge::GuardrailError { reason, .. } if reason != crate::guardrail::INCOMPLETE_SCAN_REASON)
    })
}

/// Where each message's finding is shown.
///
/// A recorded step is anchored by its **reverse** index — distance from the
/// end of the system-free domain message list — not by a forward one. The
/// admin's session-conversation view rebuilds each turn from a dedup-filtered
/// message subset (leading history + response echoes dropped), so a forward
/// index would point at the wrong row there; a message's distance from the end
/// survives that filtering and resolves correctly in both the full single-turn
/// trace and the filtered session view. An input's id is its index in the
/// request's messages. INVARIANT: keep this reverse-anchor in lockstep with the
/// `n - 1 - reverse` resolution in `build_events`.
/// A finding about a tool output held in an assistant turn also names the call
/// it answers: that turn may hold several.
struct Anchors(Vec<(usize, Option<String>)>);

impl Anchors {
    fn place(&self, steps: Vec<crate::proxy::content::GuardrailStepDiff>) -> Vec<crate::proxy::content::GuardrailStepDiff> {
        let place = |mut s: crate::proxy::content::GuardrailStepDiff| {
            if let Some((r, held_call)) = s.tool_use_id.parse::<usize>().ok().and_then(|i| self.0.get(i)) {
                s.tool_use_id = r.to_string();
                s.call_id.clone_from(held_call);
            }
            s
        };
        steps.into_iter().map(place).collect()
    }
}

/// The texts of a request that does not wait for them.
struct Beside {
    texts: ToRead,
    deciding: Deciding,
    reader: crate::guardrail::Reader,
    began: tokio::time::Instant,
    fingerprint: String,
    classifier_known: bool,
    anchors: Anchors,
    /// Each message's item.
    item_of: Vec<usize>,
    /// The items claimed, each with what the other checks found in it.
    items: Vec<(std::sync::Arc<crate::guardrail::screened::Claim>, usize, Findings)>,
}

impl Beside {
    async fn read(self) -> crate::pipeline::inbound_scan::Outcome {
        let Self { texts, deciding, reader, began, fingerprint, classifier_known, anchors, item_of, items } = self;
        let read = read_texts(texts, &reader, |_| began).await;
        let is_of = |i: usize, item: usize| item_of.get(i) == Some(&item);
        // The classifier's first answer names its model.
        let fingerprint = if classifier_known { fingerprint } else { deciding.fingerprint() };
        let items = items
            .into_iter()
            .map(|(claim, item, mut findings)| {
                findings.failed |= read.failed.iter().any(|&i| is_of(i, item));
                let steps = read.steps.iter().filter(|s| s.tool_use_id.parse().is_ok_and(|i| is_of(i, item)));
                findings.steps.extend(steps.cloned());
                (claim, findings.verdict())
            })
            .collect();
        crate::pipeline::inbound_scan::Outcome {
            scan: Some((began.elapsed(), all_read(&read.badges))),
            steps: anchors.place(read.steps),
            badges: read.badges,
            items,
            fingerprint,
            ..Default::default()
        }
    }
}

/// How many bytes of text the in-process PII detector reads on the request's
/// own worker; more runs on a blocking thread.
const PII_INLINE_BYTES: usize = 64 * 1024;

/// Inbound-prompt guardrail — the request-phase injection classifier hop
/// (P1/P2, the sibling of the web surface in
/// [`response_pipeline`](crate::pipeline::response_pipeline)) and the PII hop
/// (P5).
///
/// Screens the conversation's untrusted text — the user's messages (P2: direct
/// injection / jailbreak; P5: the user's own data leaving) and the tool-result
/// content the client folds in (P1: indirect injection via RAG / tool output,
/// the output of a Responses built-in tool the client ran included) —
/// each by the checks of its checkpoint ([`TextSource::checkpoint`]).
///
/// **What is screened.** Every message the hop has not screened before,
/// wherever it sits — a client resends its whole conversation, and only the
/// record of what was screened ([`crate::guardrail::screened`], keyed by
/// `screen_keys`, one per conversation item) decides what is new; nothing the
/// client controls in the conversation's shape does. The items from the first
/// unscreened one on are converted ([`context::scan_messages`]); the history
/// before it is not. An item an enforce check edited is recorded with what it
/// wrote, and the client's own copy of it, sent back as history, goes out with
/// that edit written again, not read again. `screen_keys` is `None` when no
/// key names the items as they now stand, and every item is screened.
///
/// **Two readings.** The texts a detector's check enforces are read first, and
/// the verdict settles before the forward: a flagged one is replaced with a
/// placeholder, and its check's `on_error` decides for one that was not read.
/// The texts a check only observes change nothing in what is forwarded, so
/// under [`Observing::Beside`] they are read on after this returns
/// ([`InboundGuardrailOutcome::beside`]), as the client sent them, whatever the
/// PII pass masks. Under [`Observing::Waits`] they are read after the enforced
/// ones: by the same detector, in the time those left; by another, in its own.
/// A request that is refused reads none of them.
///
/// INVARIANT: an item is recorded once every text of it settled, by one writer:
/// this request when it waited for all of them, else the reading beside it
/// through the item's [`Claim`](crate::guardrail::screened::Claim), which holds what was already
/// done to the item for a request that comes meanwhile.
///
/// The PII pass runs in this process, before the forward in either mode; an
/// enforcing one masks. A `guardrail_check` classifier reads each reading's
/// texts in one request; another in batches of `INBOUND_BATCH`,
/// `INBOUND_BATCHES_IN_FLIGHT` at a time. Where the user's messages and the
/// tools' results have a detector each, the two read at the same time in one
/// reading. Each reading is bounded by the longest `timeout_ms` of its
/// detectors. A request waits for one, or under [`Observing::Waits`] for both:
/// with one detector they share its `timeout_ms`, and with two the bound is the
/// sum of theirs.
pub async fn scan_inbound_request(
    request: &mut ApiRequest,
    guardrail: &crate::guardrail::GuardrailSettings,
    reader: &crate::guardrail::Reader,
    conversation: Option<uuid::Uuid>,
    screen_keys: Option<&[String]>,
    observing: Observing,
) -> Result<InboundGuardrailOutcome, AppError> {
    use crate::guardrail::screened;

    let tenant = reader.tenant;
    let mut out = InboundGuardrailOutcome::default();
    // A request no check reads leaves as it came. The Agent workspace's always
    // does: what it analyses may legitimately hold an injection or personal
    // data, and the settings it is given have every check off.
    let checks = guardrail.request_checks();
    if !checks.any() {
        return Ok(out);
    }

    let items = crate::api::domain_request::DomainRequest::conversation_len(request);
    // A web search's result is not read as the same text of another tool is
    // ([`context::ScanMessage::to_read`]), so its item is another item.
    let searches = context::web_search_items(request);
    let keys: Option<Vec<String>> = screen_keys.filter(|k| k.len() == items).map(|keys| {
        let of = |(item, key): (usize, &String)| match searches.get(&item) {
            Some(calls) => format!("{key}+search{calls:?}"),
            None => key.clone(),
        };
        keys.iter().enumerate().map(of).collect()
    });
    let keys = keys.as_deref();
    // Told before any edit is written.
    let latest = latest_user_item(request);
    let began = std::time::Instant::now();
    let deciding = Deciding::of(guardrail, reader);
    let mut fingerprint = deciding.fingerprint();
    let mut classifier_known = deciding.model_known();
    let claims = deciding.claims();
    let protocol = request.api_version().as_str();
    let mut verdicts: Vec<Option<std::sync::Arc<screened::Screened>>> = Vec::with_capacity(items);
    for item in 0..items {
        verdicts.push(match keys {
            Some(k) => screened::get(tenant, &fingerprint, protocol, &k[item], conversation)
                .or_else(|| screened::get(tenant, &claims, protocol, &k[item], conversation)),
            None => None,
        });
    }
    // An item screened and edited before is edited again — the client sends
    // back its own original — with the badges its edit carries.
    // (The request's badges are merged into one per kind where the row is
    // built.)
    for (item, verdict) in verdicts.iter().enumerate() {
        if let Some(screened) = verdict.as_deref() {
            for (part, text) in &screened.texts {
                context::set_item_text(request, item, *part, text);
            }
            out.badges.extend(screened.badges.iter().cloned());
            out.messages_modified |= !screened.texts.is_empty();
            // The user's latest message is refused for it anew: `refuse` below.
            let anew = screened.own && latest == Some(item);
            let again = |said: &DetectorResult| !anew || said.detector_kind == DetectorKind::Pii;
            for said in &screened.results {
                let action = if again(said) { said.action } else { DetectorAction::Replaced };
                let mut said = DetectorResult { action, ..said.clone() };
                said.item = reader.results().add_placed(said.clone());
                if anew && said.detector_kind != DetectorKind::Pii && said.place == Checkpoint::UserMessages {
                    out.refused_by.push(said.key());
                }
            }
            if let Some(why) = screened.withheld {
                out.withheld.push(why);
                if anew {
                    out.refuse = Some(why);
                }
            }
        }
    }
    let Some(start) = verdicts.iter().position(Option::is_none) else {
        return Ok(out);
    };
    let is_screened = |item: usize| verdicts[item].is_some();
    let Some(mut messages) = context::scan_messages(request, start) else {
        // The conversation cannot be read message by message: a detector that
        // read nothing, as each check says of that.
        tracing::warn!("the inbound guardrail could not pair the conversation's messages with its items — not screened");
        checks.unread(crate::guardrail::Unchecked::Incomplete).for_each(|said| reader.results().add(said));
        // The PII check, in process, has no fail mode of its own: it fails
        // open.
        if checks.withholds_unread() {
            return Err(AppError::Internal("the inbound guardrail could not read the request".to_string()));
        }
        out.badges.push(crate::audit::badge::AuditBadge::GuardrailError { reason: "unreadable".to_string(), withheld: false });
        return Ok(out);
    };
    // A message of an item screened before is not screened again.
    let unscreened = |m: &context::ScanMessage| !is_screened(m.item);

    let anchors = Anchors(messages.iter().map(|m| (m.reverse, m.held_call.clone())).collect());
    // Each step by the message it is about — what decides what is recorded.
    let mut steps_of: std::collections::HashMap<usize, Vec<crate::proxy::content::GuardrailStepDiff>> =
        std::collections::HashMap::new();
    let mut note = |steps: &[crate::proxy::content::GuardrailStepDiff]| {
        for s in steps {
            if let Ok(i) = s.tool_use_id.parse::<usize>() {
                steps_of.entry(i).or_default().push(s.clone());
            }
        }
    };
    // The messages a detector failed on as a batch — read by nothing.
    let mut failed: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut edited: Vec<usize> = Vec::new();
    let mut withheld: std::collections::HashMap<usize, crate::guardrail::Withheld> = std::collections::HashMap::new();
    let mut withheld_by: Vec<(usize, DetectorResult)> = Vec::new();
    // What is read beside the request, once it left: the texts, when their
    // reading began, and whether the request is over its limit.
    let mut beside: Option<(ToRead, tokio::time::Instant, bool)> = None;

    // --- Injection pass (P1/P2) — the user's messages + folded tool-results,
    // each text by its own check. Both parts are taken from the texts as they
    // came, before any edit. ---
    let unread: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter(|(_, m)| unscreened(m) && !m.message.content.trim().is_empty())
        .map(|(i, _)| i)
        .collect();
    let enforced = ToRead::of_mode(true, &checks, &unread, &messages, latest);
    let observed = ToRead::of_mode(false, &checks, &unread, &messages, latest);
    let earlier = out.badges.len();
    let reading_began = tokio::time::Instant::now();
    let mut first = TextsRead::default();
    let mut waited = false;
    if !enforced.is_empty() {
        waited = true;
        let mut read = read_texts(enforced, reader, |_| reading_began).await;
        first.took = std::mem::take(&mut read.took);
        failed.extend(read.failed);
        withheld_by = read.withheld_by;
        // Replace each withheld text with its placeholder before the forward.
        for (i, placeholder) in read.strips {
            if let Some(m) = messages.get_mut(i) {
                m.message.content = placeholder;
                edited.push(i);
                if let Some(why) = crate::guardrail::Withheld::of_input(&read.steps, &i.to_string()) {
                    withheld.insert(i, why);
                }
            }
        }
        note(&read.steps);
        out.steps.extend(anchors.place(read.steps));
        out.badges.extend(read.badges);
    }

    let unanswered = withheld.values().any(|why| *why == crate::guardrail::Withheld::Unavailable);
    // What was withheld, by item: a user message's own text before a document
    // or a tool's result the same item carries.
    let mut withheld_items: std::collections::BTreeMap<usize, (crate::guardrail::Withheld, bool)> =
        std::collections::BTreeMap::new();
    for (i, why) in withheld {
        let own = messages[i].source == TextSource::UserText;
        let entry = withheld_items.entry(messages[i].item).or_insert((why, own));
        if own && !entry.1 {
            *entry = (why, true);
        }
    }
    out.withheld.extend(withheld_items.values().map(|(why, _)| *why));
    let own = latest.and_then(|item| withheld_items.get(&item)).filter(|(_, own)| *own).map(|(why, _)| *why);
    // Only a detector's checks withhold, so nothing below adds to it.
    out.refuse = refusal(out.refuse.or(own), unanswered);
    let own_text = |i: usize| Some(messages[i].item) == latest && messages[i].source == TextSource::UserText;
    out.refused_by.extend(withheld_by.iter().filter(|(i, _)| own_text(*i)).map(|(_, said)| said.key()));

    if out.refuse.is_some() && matches!(observing, Observing::Beside { .. }) {
        // No model gets this request: what would only be recorded of it is
        // read with the request that is forwarded. One that waits is refused
        // by nobody here: its caller forwards what this pass leaves of it.
        failed.extend(observed.places());
    } else if let Observing::Beside { over_limit } = observing
        && !observed.is_empty()
    {
        beside = Some((observed, tokio::time::Instant::now(), over_limit));
    } else if !observed.is_empty() {
        waited = true;
        let now = tokio::time::Instant::now();
        let read = read_texts(observed, reader, |check| first.began(check, now)).await;
        failed.extend(read.failed);
        note(&read.steps);
        out.steps.extend(anchors.place(read.steps));
        out.badges.extend(read.badges);
    }
    if waited {
        // The classifier's first answer names its model, which what it read
        // is recorded under. A model that changed is not taken here: what
        // this request recorded is then read again.
        if !classifier_known {
            fingerprint = deciding.fingerprint();
            classifier_known = deciding.model_known();
        }
        out.scan = Some((began.elapsed(), all_read(&out.badges[earlier..])));
    }

    // --- PII pass (P5 — DLP egress). Scans ONLY the user's own messages, never
    // folded tool-results / RAG (those are third-party content, not the user's
    // data leaving the tenant). Framework-injected volatile blocks inside a
    // message (Claude Code's `<system-reminder>`, etc.) are excluded — the user
    // did not author them, so PII there is not their disclosure (the exclusion
    // is offset-aware, so prose PII still redacts while the injected block is
    // forwarded intact). Reads `messages` after the injection pass, so a
    // message the injection hop already withheld scans as its placeholder (no
    // PII) rather than the original. ---
    if let Some(pii) = checks.pii() {
        let inputs: Vec<GuardrailInput> = messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.source.checkpoint(CheckKind::Pii).is_some() && unscreened(m) && !m.message.content.trim().is_empty())
            .map(|(i, m)| GuardrailInput { id: i.to_string(), classifiable: m.message.content.clone(), target: String::new() })
            .collect();
        if !inputs.is_empty() {
            // The detector runs in this process: a large read — a conversation
            // screened whole — runs off the async workers.
            let ids: Vec<usize> = inputs.iter().filter_map(|inp| inp.id.parse().ok()).collect();
            let large = inputs.iter().map(|inp| inp.classifiable.len()).sum::<usize>() > PII_INLINE_BYTES;
            let check = pii.clone();
            let run = move || crate::guardrail::run_pii(&check, &inputs, GuardrailSurface::Inbound);
            let outcome = if large {
                match tokio::task::spawn_blocking(run).await {
                    Ok(outcome) => Some(outcome),
                    Err(e) => {
                        tracing::warn!(error = %e, "the PII detector did not finish — its inputs are not screened");
                        None
                    }
                }
            } else {
                Some(run())
            };
            match outcome {
                None => {
                    ids.iter().for_each(|_| reader.results().add(pii.unread(crate::guardrail::Unchecked::Failed)));
                    failed.extend(ids);
                    out.badges.push(crate::audit::badge::AuditBadge::GuardrailError { reason: "pii_unfinished".to_string(), withheld: false });
                }
                Some(Some(found)) => {
                    for (id, redacted) in found.redactions {
                        if let Ok(i) = id.parse::<usize>()
                            && let Some(m) = messages.get_mut(i)
                        {
                            m.message.content = redacted;
                            edited.push(i);
                        }
                    }
                    note(&found.steps);
                    out.steps.extend(anchors.place(found.steps));
                    out.badges.extend(found.badges);
                    for (id, said) in found.said {
                        reader.results().add(said.clone());
                        if said.action == DetectorAction::Replaced
                            && let Ok(i) = id.parse()
                        {
                            withheld_by.push((i, said));
                        }
                    }
                }
                Some(None) => {}
            }
        }
    }

    // Each edited text lands on the item it came from; the rest of the request
    // goes out as sent.
    edited.sort_unstable();
    edited.dedup();
    for &i in &edited {
        let m = &messages[i];
        context::set_item_text(request, m.item, m.part, &m.message.content);
    }
    out.messages_modified |= !edited.is_empty();

    // What was found in each item from `start` on that was not screened
    // before, by the item.
    let mut found: std::collections::BTreeMap<usize, Findings> = std::collections::BTreeMap::new();
    for (i, m) in messages.iter().enumerate().filter(|(_, m)| unscreened(m)) {
        let of_item = found.entry(m.item).or_default();
        of_item.steps.extend(steps_of.remove(&i).into_iter().flatten());
        of_item.failed |= failed.contains(&i);
        if edited.contains(&i) {
            of_item.texts.push((m.part, m.message.content.clone()));
        }
        of_item.withheld = withheld_items.get(&m.item).copied();
    }
    for (i, said) in withheld_by {
        found.entry(messages[i].item).or_default().results.push(said);
    }
    let read_later: std::collections::BTreeSet<usize> =
        beside.iter().flat_map(|(texts, ..)| texts.places()).map(|i| messages[i].item).collect();
    // Record each to its verdict — clean, or the texts an enforce check wrote,
    // with the badge the steps that edited it make — but one a detector failed
    // on, alone or with its batch, and one still to be read.
    if let Some(keys) = keys {
        for (item, key) in keys.iter().enumerate().skip(start) {
            if is_screened(item) || read_later.contains(&item) {
                continue;
            }
            if let Some(verdict) = found.remove(&item).unwrap_or_default().verdict() {
                out.reported.extend(screened::record(tenant, &fingerprint, protocol, key, conversation, verdict));
            }
        }
    }
    if let Some((mut texts, began, over_limit)) = beside {
        // Claimed until they are read, each key once. An item another request
        // claimed since the look-up above, or claimed and read, is that one's
        // to read and report.
        let mut items = Vec::new();
        let mut claimed: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut theirs: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let read_under = deciding.fingerprint();
        for &item in &read_later {
            let (Some(keys), Some(conversation)) = (keys, conversation) else { break };
            let key = keys[item].as_str();
            let findings = found.remove(&item).unwrap_or_default();
            // What a check that ran could not read is read again next time, so
            // it is not said to be screened now.
            let Some(so_far) = findings.verdict().filter(|_| !claimed.contains(key)) else { continue };
            let claim = screened::claim(tenant, &claims, protocol, key, conversation, so_far)
                .filter(|_| screened::get(tenant, &read_under, protocol, key, Some(conversation)).is_none());
            match claim {
                Some(claim) => {
                    claimed.insert(key);
                    items.push((std::sync::Arc::new(claim), item, findings));
                }
                None => {
                    theirs.insert(item);
                }
            }
        }
        texts.keep(|i| !theirs.contains(&messages[i].item));
        if !texts.is_empty() {
            // The texts, and the call that carries them.
            let bytes = 2 * texts.inputs.iter().map(|i| i.classifiable.len() as u64).sum::<u64>();
            let item_of = messages.iter().map(|m| m.item).collect();
            let claimed = items.iter().map(|(claim, ..)| std::sync::Arc::clone(claim)).collect();
            let unread = texts.unread();
            let reading = Beside { texts, deciding, reader: reader.clone(), began, fingerprint, classifier_known, anchors, item_of, items };
            let started = std::time::Instant::now();
            let budgets = crate::proxy::request_memory::RequestMemory::beside(over_limit);
            out.beside = Some(InboundScan::start(&budgets, bytes, claimed, reading.read()).await.or_unread(unread));
            out.waited = started.elapsed();
        }
    }

    Ok(out)
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
