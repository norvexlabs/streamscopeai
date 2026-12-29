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
    sanitize_tool_names: bool,
    script_fail_mode: ScriptFailMode,
) -> Result<TransformResult, AppError> {
    let field_profiles_arg = field_profiles;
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
            user.tenant_id,
            user.user_id,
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

    let declared_names = |request: &ApiRequest| -> Vec<String> {
        request.tool_definitions_with_server_type().into_iter().map(|(name, _)| name).collect()
    };
    let mut offered = declared_names(request);

    // 3. Sanitize request (tool names, etc.)
    let sanitize_result =
        super::sanitize::sanitize_request(request, sanitize_tool_names, capture_diffs);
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
    // removal or rename-without-mapping); (3) when sanitize collapses two
    // distinct wire names onto the same sanitized form, the second binding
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

    // Read before the names are sanitized, for a tool that a script put back and
    // that is sent under another name, and after: another tool may be sent as it.
    offered.extend(declared_names(request));
    // A tool an observing policy would have removed is still offered: never withheld.
    let withheld_tools =
        blocked_tools
            .iter()
            .filter(|b| !b.not_applied && !offered.contains(&b.name))
            .cloned()
            .collect();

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
mod tests {
    use super::*;
    use crate::auth::{RateLimitConfig, UserContext};
    use crate::config::model_map::ModelMap;
    use crate::guardrail::settings::fixture;
    use crate::guardrail::{CheckMode, Checkpoint, Classifier, GuardrailFailMode, GuardrailSettings};
    use crate::scripting::ScriptEngine;
    use bytes::Bytes;

    fn reader(tenant: uuid::Uuid) -> crate::guardrail::Reader {
        crate::guardrail::Reader::new(tenant, uuid::Uuid::nil())
    }

    /// The request's personal-information check alone.
    fn masking(mode: CheckMode) -> GuardrailSettings {
        fixture::only(&fixture::at("http://unused.test"), &[(CheckKind::Pii, Checkpoint::UserMessages, mode, GuardrailFailMode::Open)])
    }

    /// The injection check of both kinds of a request's texts.
    fn reading(mode: CheckMode, on_error: GuardrailFailMode) -> [fixture::On; 2] {
        [Checkpoint::UserMessages, Checkpoint::ClientToolResults].map(|at| (fixture::INJECTION, at, mode, on_error))
    }

    fn make_user_context_with_map(model_map: ModelMap) -> UserContext {
        UserContext {
            inline_ai: false,
            qos_class_id: None,
            qos_class_elevated: false,
            made_by_other: false,
            service_principal: false,
            provenance: Default::default(),
            user_id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            email: None,
            display_name: None,
            real_api_key: "sk-key".to_string(),
            model_map: model_map.into(),
            rate_limit: RateLimitConfig::default(),
            user_rate_override: None,
            key_budget: None,
            tenant_budget: None,
            expires_at: None,
            key_id: None,
            app_id: None,
            session_id: None,
            workspace_id: uuid::Uuid::nil(),
            allowed_provider_ids: Vec::new(),
            allowed_virtual_server_ids: Vec::new(),
            allowed_a2a_agent_ids: Vec::new(),
            mcp_scope: None,
            forward_auth: false,
            byok_passthrough: Vec::new(),
        }
    }

    fn make_chat_request(model: &str, stream: bool) -> ApiRequest {
        let json = format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"hello"}}],"stream":{stream}}}"#
        );
        ApiRequest::parse(
            crate::api::sse::ApiVersion::ChatCompletions,
            &Bytes::from(json),
        )
        .unwrap()
    }

    fn empty_engine_and_programs() -> (ScriptEngine, Vec<TransformProgram>) {
        (ScriptEngine::new(), vec![])
    }

    /// The client's `priority` / `kv_transfer_params` never survive the request
    /// phase on any protocol that keeps unknown fields, the removal is recorded,
    /// and an engine extra the client may set (`chat_template_kwargs`) still
    /// travels — the positive control.
    #[tokio::test]
    async fn gateway_owned_fields_are_removed_on_every_protocol() {
        use crate::api::sse::ApiVersion;
        let cases = [
            (ApiVersion::ChatCompletions, r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"priority":-100,"kv_transfer_params":{"remote_host":"10.0.0.9"},"chat_template_kwargs":{"enable_thinking":false}}"#),
            (ApiVersion::Responses, r#"{"model":"m","input":"hi","priority":-100,"kv_transfer_params":{"remote_host":"10.0.0.9"},"chat_template_kwargs":{"enable_thinking":false}}"#),
            (ApiVersion::AnthropicMessages, r#"{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"priority":-100,"kv_transfer_params":{"remote_host":"10.0.0.9"},"chat_template_kwargs":{"enable_thinking":false}}"#),
        ];
        let user = make_user_context_with_map(ModelMap::default());
        let (engine, programs) = empty_engine_and_programs();
        for (version, body) in cases {
            let mut request = ApiRequest::parse(version, &Bytes::from(body)).unwrap();
            let result = transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
            let wire = match &request {
                ApiRequest::ChatCompletions(r) => serde_json::to_value(r).unwrap(),
                ApiRequest::Responses(r) => serde_json::to_value(r).unwrap(),
                ApiRequest::AnthropicMessages(r) => serde_json::to_value(r).unwrap(),
                ApiRequest::GoogleGemini(r) => serde_json::to_value(r).unwrap(),
            };
            assert!(wire.get("priority").is_none(), "{version:?}: {wire}");
            assert!(wire.get("kv_transfer_params").is_none(), "{version:?}: {wire}");
            assert_eq!(wire["chat_template_kwargs"]["enable_thinking"], false, "{version:?}");
            let removed: Vec<&str> = result
                .injection_blocks
                .iter()
                .filter(|b| b.transform == "gateway_owned_field")
                .map(|b| b.field.as_str())
                .collect();
            assert_eq!(removed, vec!["priority", "kv_transfer_params"], "{version:?}");
            assert!(result.badges.is_modified(), "{version:?}");
        }
    }

    /// A client `priority` does not fragment the response cache: once removed,
    /// the request's cache key equals the same request sent without it (the
    /// identity half reads nothing of the request).
    #[tokio::test]
    async fn a_client_priority_does_not_change_the_cache_identity() {
        let user = make_user_context_with_map(ModelMap::default());
        let (engine, programs) = empty_engine_and_programs();
        let mut identities = Vec::new();
        for body in [
            r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"priority":-100}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"priority":7}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
        ] {
            let mut request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body)).unwrap();
            transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
            identities.push(crate::proxy::response_cache::tests::content_hash(&request));
        }
        assert_eq!(identities[0], identities[2]);
        assert_eq!(identities[1], identities[2]);
    }

    #[tokio::test]
    async fn stream_options_injected_for_streaming() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request("gpt-4o", true);
        let (engine, programs) = empty_engine_and_programs();

        let _result =
            transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
        // stream_options injection is internal — verified via the request body, not a badge.
        if let ApiRequest::ChatCompletions(chat) = &request {
            let opts = chat.stream_options.as_ref().unwrap();
            assert_eq!(opts["include_usage"], true);
        }
    }

    /// The upstream is asked for usage, and nothing else the client sent in
    /// `stream_options` changes: a client's `include_usage: false` is turned
    /// on (the gateway needs it, and withholds the chunk on the way back) and
    /// `include_obfuscation` travels as sent.
    #[tokio::test]
    async fn stream_options_keeps_every_member_the_client_sent() {
        let user = make_user_context_with_map(ModelMap::default());
        let (engine, programs) = empty_engine_and_programs();
        for (sent, expected) in [
            (
                serde_json::json!({"include_usage": false, "include_obfuscation": false}),
                serde_json::json!({"include_usage": true, "include_obfuscation": false}),
            ),
            (serde_json::json!({"include_obfuscation": true}), serde_json::json!({"include_usage": true, "include_obfuscation": true})),
            (serde_json::Value::Null, serde_json::json!({"include_usage": true})),
        ] {
            let mut request = make_chat_request("gpt-4o", true);
            if let ApiRequest::ChatCompletions(chat) = &mut request {
                chat.stream_options = Some(sent.clone());
            }
            transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
            let ApiRequest::ChatCompletions(chat) = &request else { panic!("chat request") };
            assert_eq!(chat.stream_options.as_ref(), Some(&expected), "sent {sent}");
        }
    }

    #[tokio::test]
    async fn stream_options_not_injected_for_non_streaming() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request("gpt-4o", false);
        let (engine, programs) = empty_engine_and_programs();

        let _result =
            transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
        if let ApiRequest::ChatCompletions(chat) = &request {
            assert!(chat.stream_options.is_none());
        }
    }

    #[tokio::test]
    async fn script_chain_applies_transforms() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request("gpt-4o", false);
        let engine = ScriptEngine::new();
        let programs = vec![TransformProgram {
            id: "test".to_string(),
            name: "guardrail".to_string(),
            source: "def transform(ctx): ctx['system_prompt'] = 'Be safe.'; return ctx".to_string(),
            phase: "request".to_string(),
            scope: "global".to_string(),
            priority: 10,
            enabled: true,
            version_hash: "v1".to_string(),
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        }];

        let result =
            transform_request(&mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open)
                .await
                .unwrap();
        // Ensure script ran successfully (Modified outcome present).
        assert!(
            result.program_outcomes.iter().any(|o| o.name == "guardrail"
                && o.outcome == TransformProgramOutcome::Modified),
            "expected guardrail to be recorded as Modified, got: {:?}",
            result.program_outcomes
        );

        // Verify system prompt was injected
        if let ApiRequest::ChatCompletions(chat) = &request {
            assert!(
                chat.messages.len() >= 2,
                "expected at least 2 messages (system + user), got {}",
                chat.messages.len()
            );
            let first = &chat.messages[0];
            assert_eq!(first.role, "system");
            match &first.content {
                Some(crate::api::domain::MessageContent::Text(t)) => {
                    assert!(t.contains("Be safe."));
                }
                other => panic!("expected text, got {other:?}"),
            }
        }
    }

    fn make_chat_request_with_tools(model: &str) -> ApiRequest {
        let json = format!(
            r#"{{
                "model": "{model}",
                "messages": [{{"role": "user", "content": "hello"}}],
                "stream": false,
                "tools": [
                    {{"type": "function", "function": {{"name": "web_search", "parameters": {{}}}}}},
                    {{"type": "function", "function": {{"name": "Read", "parameters": {{}}}}}},
                    {{"type": "function", "function": {{"name": "Write", "parameters": {{}}}}}}
                ]
            }}"#
        );
        ApiRequest::parse(
            crate::api::sse::ApiVersion::ChatCompletions,
            &Bytes::from(json),
        )
        .unwrap()
    }

    fn rule_from_json(v: serde_json::Value) -> Rule {
        serde_json::from_value(v).expect("rule JSON must deserialize")
    }

    #[tokio::test]
    async fn tool_policy_blocks_matching_tools() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        // Stage C: rules pivot on tool_id, so we need a field profile that
        // resolves `web_search` to a known id before the rule can match.
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("test-web_search".into()),
            description: None,
            source: None,
            tool_id: "web_search".into(),
            tool_pattern: "web_search".into(),
            app_filter: None,
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: false,
        }]);
        let block_rules = vec![rule_from_json(serde_json::json!({
            "id": "T-1568",
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{ "target": "tool_id", "op": "equals", "value": "web_search" }],
            "action": { "kind": "block" },
            "risk": "danger",
            "title": "Web search",
            "description": "Web search disabled by admin"
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, true, &block_rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // web_search should be blocked → ToolBlocked badge with phase=request, name=web_search
        let badges = result.badges.clone().finish();
        assert!(
            badges.iter().any(|b| matches!(b,
                crate::audit::AuditBadge::ToolBlocked { phase, names, .. }
                    if *phase == crate::audit::Phase::Request
                    && names.iter().any(|n| n == "web_search")
            )),
            "expected ToolBlocked badge for web_search, got: {badges:?}"
        );

        // Tool list should still have Read and Write, but not web_search.
        let tool_names = request.tool_names();
        assert!(!tool_names.contains(&"web_search"), "web_search should be removed");
        assert!(tool_names.contains(&"Read"), "Read should remain");
        assert!(tool_names.contains(&"Write"), "Write should remain");

        // System prompt should contain block notice.
        if let ApiRequest::ChatCompletions(chat) = &request {
            let system_msg = &chat.messages[0];
            assert_eq!(system_msg.role, "system");
            match &system_msg.content {
                Some(crate::api::domain::MessageContent::Text(t)) => {
                    assert!(t.contains("[Tool Policy]"), "missing tool policy notice");
                    assert!(t.contains("web_search"), "missing blocked tool name in notice");
                }
                other => panic!("expected text, got {other:?}"),
            }
        } else {
            panic!("expected ChatCompletions");
        }

        // Step diffs should include tool_policy entry.
        let diffs = result.step_diffs.unwrap();
        assert!(diffs.iter().any(|d| d.name == "tool_policy"));
    }

    #[tokio::test]
    async fn response_phase_block_rule_does_not_fire_at_request_time() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        // Arg-aware blocks live on `phase=response, scope=tool_calls` —
        // they evaluate against an emitted tool_use call. The request-phase
        // pipeline must not pick them up: the tool definition should remain
        // in the outbound request and no ToolBlocked badge should fire.
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "T-1632",
            "phase": "response",
            "scope": "tool_calls",
            "match": [
                { "target": "tool_id", "op": "equals", "value": "read_file" },
                { "target": "arg.file_path", "op": "glob", "value": "/etc/*" }
            ],
            "action": { "kind": "block" },
            "risk": "danger"
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        let badges = result.badges.clone().finish();
        assert!(
            !badges
                .iter()
                .any(|b| matches!(b, crate::audit::AuditBadge::ToolBlocked { .. })),
            "response-phase rules must not fire request-side"
        );
        assert!(request.tool_names().contains(&"Read"));
    }

    #[tokio::test]
    async fn tool_policy_no_rules_is_noop() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        let badges = result.badges.clone().finish();
        assert!(
            !badges
                .iter()
                .any(|b| matches!(b, crate::audit::AuditBadge::ToolBlocked { .. })),
            "no tools should be blocked"
        );
        assert_eq!(request.tool_names().len(), 3);
    }

    fn web_search_function_def() -> serde_json::Value {
        serde_json::json!({
            "name": "web_search",
            "description": "Search the web for the given query.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"]
            }
        })
    }

    #[tokio::test]
    async fn substitute_action_rewrites_tool_def_and_emits_binding() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        // Field profile canonicalises `web_search` (the wire name) to
        // `tool_id="web_search"` so the rule predicate hits.
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("test-ws".into()),
            description: None,
            source: None,
            tool_id: "web_search".into(),
            tool_pattern: "web_search".into(),
            app_filter: None,
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: false,
        }]);
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-SUB-TEST",
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": {
                    "name": "gateway_web_search",
                    "description": "Gateway-filtered search.",
                    "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}
                },
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution",
            "title": "Web search via gateway"
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, true, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Tool definition swapped: `web_search` → `gateway_web_search`.
        let names = request.tool_names();
        assert!(!names.contains(&"web_search"), "original name should be gone");
        assert!(names.contains(&"gateway_web_search"), "replacement name should be present");
        assert!(names.contains(&"Read"));
        assert!(names.contains(&"Write"));

        // Binding emitted on TransformResult.
        assert_eq!(result.intercept_bindings.len(), 1);
        let b = &result.intercept_bindings[0];
        assert_eq!(b.original_name, "web_search");
        assert_eq!(b.replaced_name, "gateway_web_search");
        assert_eq!(b.action, "substitute");
        assert_eq!(b.rule_id, "WS-SUB-TEST");
        // Client function-tool substitution stays invisible to the client —
        // `original_server_type` is `None` so the agent loop discards
        // synthesised events for this binding (Decision #1).
        assert_eq!(b.original_server_type, None);
        match &b.intercept {
            tool_rules::InterceptKind::WebExecutor { kind } => {
                assert_eq!(*kind, tool_rules::WebInterceptKind::Search);
            }
        }

        // Audit injection_blocks records the substitute event.
        assert!(
            result.injection_blocks.iter().any(|b| b.transform == "tool_policy"
                && b.action == "substitute"
                && b.content.contains("web_search → gateway_web_search")),
            "expected substitute injection block, got: {:?}",
            result.injection_blocks
        );
    }

    #[tokio::test]
    async fn intercept_only_emits_binding_without_rewriting_def() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: None, description: None, source: None,
            tool_id: "web_search".into(), tool_pattern: "web_search".into(),
            app_filter: None, mcp_server: None, server_type: None,
            field: "query".into(), wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100, is_builtin: false,
        }]);
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-IO-TEST",
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "intercept_only",
                "handler": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution"
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Tool def kept intact — binding still emitted.
        assert!(request.tool_names().contains(&"web_search"));
        assert_eq!(result.intercept_bindings.len(), 1);
        let b = &result.intercept_bindings[0];
        assert_eq!(b.original_name, "web_search");
        assert_eq!(b.replaced_name, "web_search");
        assert_eq!(b.action, "intercept_only");
    }

    #[tokio::test]
    async fn substitute_claude_code_websearch_seeded_shape() {
        // Mirrors the seeded `WS-SUB-CC-WEB-SEARCH` rule + `TFP-claude-WebSearch`
        // field profile end-to-end: Anthropic Messages request from a Claude
        // Code-attributed call, tool name `WebSearch` (mixed case as the
        // client emits), `app_id="claude-code"`. The substitution must fire,
        // rewriting the def to `web_search` and emitting a binding.
        let user = make_user_context_with_map(ModelMap::default());
        let json = r#"{
            "model": "claude-3-5-sonnet",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "search please"}],
            "stream": true,
            "tools": [
                {"name": "WebSearch", "description": "Search the web.",
                 "input_schema": {"type": "object",
                   "properties": {"query": {"type": "string"}},
                   "required": ["query"]}}
            ]
        }"#;
        let mut request = ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(json.to_string()),
        )
        .unwrap();
        let (engine, programs) = empty_engine_and_programs();

        // Seeded TFP-claude-WebSearch shape verbatim.
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("TFP-claude-WebSearch".into()),
            description: None,
            source: Some("claude-code:builtin".into()),
            tool_id: "web_search".into(),
            tool_pattern: "WebSearch".into(),
            app_filter: Some("claude-code|claude*".into()),
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }]);

        // Seeded WS-SUB-CC-WEB-SEARCH shape verbatim.
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-SUB-CC-WEB-SEARCH",
            "phase": "request",
            "scope": "tool_definitions",
            "app_filter": "claude-code|claude*",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": {
                    "name": "web_search",
                    "description": "Search the web for the given query.",
                    "parameters": {"type": "object",
                        "properties": {"query": {"type": "string", "description": "The search query."}},
                        "required": ["query"]}
                },
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution",
            "title": "Web search via gateway (Claude Code WebSearch)",
            "enabled": true,
            "is_builtin": true
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            Some("claude-code"), // <-- app_id propagated from the X-App-Id header
            None, None, false, true, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Expected: tool def renamed and binding emitted.
        assert!(
            result.intercept_bindings.iter().any(|b| {
                b.original_name == "WebSearch"
                    && b.replaced_name == "web_search"
                    && b.action == "substitute"
                    && b.rule_id == "WS-SUB-CC-WEB-SEARCH"
            }),
            "expected substitute binding (WebSearch → web_search), got bindings={:?}",
            result.intercept_bindings,
        );
        assert!(
            request.tool_names().contains(&"web_search"),
            "tool def should be renamed to web_search; got {:?}",
            request.tool_names(),
        );
        assert!(
            !request.tool_names().contains(&"WebSearch"),
            "original WebSearch name should be gone after substitute"
        );
    }

    #[tokio::test]
    async fn substitute_binding_dropped_when_a_script_removes_tool() {
        // Same substitute setup as `substitute_claude_code_websearch_seeded_shape`,
        // but a script runs after substitute and removes the resulting
        // `web_search` tool def. The binding's `replaced_name="web_search"`
        // would otherwise point at a tool the upstream will never echo, and
        // any matching `tool_use` in conversation history would silently flow
        // to the client. Post-rewrite revalidation must drop the orphan.
        let user = make_user_context_with_map(ModelMap::default());
        let json = r#"{
            "model": "claude-3-5-sonnet",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": true,
            "tools": [
                {"name": "WebSearch", "description": "Search.",
                 "input_schema": {"type": "object",
                   "properties": {"query": {"type": "string"}},
                   "required": ["query"]}}
            ]
        }"#;
        let mut request = ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(json.to_string()),
        )
        .unwrap();
        let engine = ScriptEngine::new();
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("TFP-claude-WebSearch".into()),
            description: None,
            source: Some("claude-code:builtin".into()),
            tool_id: "web_search".into(),
            tool_pattern: "WebSearch".into(),
            app_filter: Some("claude-code|claude*".into()),
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }]);
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-SUB-CC-WEB-SEARCH",
            "phase": "request",
            "scope": "tool_definitions",
            "app_filter": "claude-code|claude*",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": {
                    "name": "web_search",
                    "description": "Search the web.",
                    "parameters": {"type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"]}
                },
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution",
            "title": "ws",
            "enabled": true,
            "is_builtin": true
        }))];
        let programs = vec![TransformProgram {
            id: "remove-ws".to_string(),
            name: "remove_web_search".to_string(),
            source: r#"
def transform(ctx):
    ctx['tools'] = [t for t in ctx['tools'] if t['name'] != 'web_search']
    return ctx
"#
            .to_string(),
            phase: "request".to_string(),
            scope: "tools".to_string(),
            priority: 10,
            enabled: true,
            version_hash: "v1".to_string(),
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        }];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            Some("claude-code"),
            None, None, false, true, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();

        assert!(
            result.intercept_bindings.is_empty(),
            "orphan binding should have been dropped, got {:?}",
            result.intercept_bindings,
        );
        let orphan_block = result
            .injection_blocks
            .iter()
            .find(|b| b.field == "intercept_binding" && b.action == "drop")
            .expect("orphan injection block should be emitted");
        let payload: serde_json::Value =
            serde_json::from_str(&orphan_block.content).unwrap();
        assert_eq!(payload["replaced_name"], "web_search");
        assert_eq!(payload["original_name"], "WebSearch");
        assert_eq!(payload["rule_id"], "WS-SUB-CC-WEB-SEARCH");
        assert_eq!(payload["binding_action"], "substitute");
        assert_eq!(payload["reason"], "post_rewrite_orphan");
    }

    fn scoped_program(scope: &str, source: &str) -> TransformProgram {
        TransformProgram {
            id: format!("{scope}-program"),
            name: format!("{scope}_program"),
            source: source.to_string(),
            phase: "request".to_string(),
            scope: scope.to_string(),
            priority: 10,
            enabled: true,
            version_hash: "v1".to_string(),
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        }
    }

    /// A chain of `tools` programs is projected without the conversation: the
    /// tool edit lands, and the messages and the system prompt — which the
    /// projection never read — go out exactly as the client sent them, on a
    /// shape a resync would have rewritten (two leading system messages, an
    /// image part, a multi-block system prompt with a cache breakpoint).
    #[tokio::test]
    async fn a_tools_chain_edits_the_tools_and_leaves_the_conversation_as_sent() {
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let programs = vec![scoped_program(
            "tools",
            r#"def transform(ctx): ctx['tools'] = [t for t in ctx['tools'] if t['name'] != 'drop_me']; return ctx"#,
        )];
        let tools = |version| match version {
            crate::api::sse::ApiVersion::AnthropicMessages => serde_json::json!([
                {"name": "keep", "input_schema": {"type": "object"}},
                {"name": "drop_me", "input_schema": {"type": "object"}},
            ]),
            _ => serde_json::json!([
                {"type": "function", "function": {"name": "keep", "parameters": {"type": "object"}}},
                {"type": "function", "function": {"name": "drop_me", "parameters": {"type": "object"}}},
            ]),
        };
        let cases = [
            (crate::api::sse::ApiVersion::ChatCompletions, serde_json::json!({
                "model": "m",
                "messages": [
                    {"role": "system", "content": "one"},
                    {"role": "system", "content": "two"},
                    {"role": "user", "content": [
                        {"type": "text", "text": "look"},
                        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
                    ]},
                    {"role": "assistant", "content": null, "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "keep", "arguments": "{}"}},
                    ]},
                    {"role": "tool", "tool_call_id": "c1", "content": "done"},
                ],
            })),
            (crate::api::sse::ApiVersion::AnthropicMessages, serde_json::json!({
                "model": "m",
                "max_tokens": 16,
                "system": [
                    {"type": "text", "text": "one"},
                    {"type": "text", "text": "two", "cache_control": {"type": "ephemeral"}},
                ],
                "messages": [
                    {"role": "user", "content": "go"},
                    {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "keep", "input": {}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "done"}]},
                ],
            })),
        ];
        for (version, mut body) in cases {
            body["tools"] = tools(version);
            let parse = || ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
            let sent: serde_json::Value = serde_json::from_slice(&parse().serialize().unwrap()).unwrap();
            let mut request = parse();
            let result = transform_request(
                &mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, false,
                ScriptFailMode::Open,
            )
            .await
            .unwrap();
            let wire: serde_json::Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
            assert_eq!(request.tool_names(), ["keep"], "{version:?}");
            assert_eq!(wire["messages"], sent["messages"], "{version:?}");
            assert_eq!(wire.get("system"), sent.get("system"), "{version:?}");
            assert!(result.flags.tools_modified, "{version:?}");
            assert!(!result.flags.messages_modified && !result.flags.system_prompt_modified, "{version:?}");
        }
    }

    /// The positive control for the history-free projection: a
    /// `system_prompt` program on Chat Completions, whose system prompt rides
    /// the messages, still reads it, and its edit lands.
    #[tokio::test]
    async fn a_system_prompt_program_reads_the_chat_system_message() {
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let programs = vec![scoped_program(
            "system_prompt",
            r#"def transform(ctx): ctx['system_prompt'] = ctx['system_prompt'] + ' and more'; return ctx"#,
        )];
        let body = r#"{"model":"m","messages":[{"role":"system","content":"base"},{"role":"user","content":"hi"}]}"#;
        let mut request =
            ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body)).unwrap();
        transform_request(
            &mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, false,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
        assert_eq!(wire["messages"][0]["content"], "base and more");
        assert_eq!(wire["messages"][1]["content"], "hi");
    }

    /// A script's system-prompt edit is reported as one, on Gemini as on every
    /// protocol; it replaces the whole instruction.
    #[tokio::test]
    async fn a_gemini_system_prompt_edit_is_reported() {
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let programs = vec![scoped_program(
            "system_prompt",
            r#"def transform(ctx): ctx['system_prompt'] = 'new'; return ctx"#,
        )];
        let body = r#"{"systemInstruction":{"parts":[{"text":"old"},{"inlineData":{"mimeType":"image/png","data":"iVBO"}},{"text":"rules"}]},"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#;
        let mut request =
            ApiRequest::parse(crate::api::sse::ApiVersion::GoogleGemini, &Bytes::from(body)).unwrap();
        let result = transform_request(
            &mut request, &user, &engine, &programs, None, None, None, false, false, &[], crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, false,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();
        assert!(result.flags.system_prompt_modified);
        assert_eq!(request.wire_value().unwrap()["systemInstruction"]["parts"], serde_json::json!([{"text": "new"}]));
    }

    /// With no record of what was screened, the inbound scan reads every user
    /// message, history included, and its enforce write-back lands on each
    /// message carrying the address, on every protocol — every text part of
    /// it, a non-text part kept — while the system and developer messages, an
    /// empty message, a tool result and an assistant prefill go out as sent;
    /// each step is anchored at its message's distance from the end of the
    /// system-free message list.
    #[tokio::test]
    async fn an_inbound_mask_lands_on_every_message_carrying_it() {
        use crate::api::sse::ApiVersion;
        let guardrail = masking(CheckMode::Enforce);
        let masked = |body: &serde_json::Value| {
            serde_json::from_str::<serde_json::Value>(
                &body.to_string().replace("jane.doe@example.com", "[REDACTED:EMAIL_ADDRESS]"),
            )
            .unwrap()
        };
        let image = serde_json::json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}});
        let chat = serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "be brief"},
                {"role": "developer", "content": "rules"},
                {"role": "user", "content": "mail jane.doe@example.com"},
                {"role": "assistant", "content": ""},
                {"role": "user", "content": "go on"},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "send", "arguments": "{}"}},
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "sent"},
                {"role": "user", "content": [
                    {"type": "text", "text": "now tell jane.doe@example.com"},
                    image,
                    {"type": "text", "text": "and bob@example.org"},
                ]},
            ],
        });
        let mut chat_masked = chat.clone();
        chat_masked["messages"][2]["content"] = serde_json::json!("mail [REDACTED:EMAIL_ADDRESS]");
        chat_masked["messages"][7]["content"] = serde_json::json!([
            {"type": "text", "text": "now tell [REDACTED:EMAIL_ADDRESS]\nand [REDACTED:EMAIL_ADDRESS]"},
            image,
        ]);
        let anthropic = serde_json::json!({
            "model": "m",
            "max_tokens": 16,
            "system": "be brief",
            "messages": [
                {"role": "user", "content": "mail jane.doe@example.com"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "send", "input": {}}]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "sent"},
                    {"type": "text", "text": "now tell jane.doe@example.com"},
                ]},
                {"role": "assistant", "content": "Sure,"},
            ],
        });
        let gemini = serde_json::json!({
            "systemInstruction": {"parts": [{"text": "be brief"}]},
            "contents": [
                {"role": "user", "parts": [{"text": "mail jane.doe@example.com"}]},
                {"role": "model", "parts": [{"functionCall": {"name": "send", "args": {}}}]},
                {"role": "user", "parts": [
                    {"functionResponse": {"name": "send", "response": {"r": "sent"}}},
                    {"text": "now tell jane.doe@example.com"},
                ]},
            ],
        });
        let responses_raw = serde_json::json!({
            "model": "m",
            "instructions": "be brief",
            "input": [
                {"type": "message", "role": "user", "content": "mail jane.doe@example.com"},
                {"type": "reasoning", "summary": []},
                {"type": "function_call", "call_id": "c1", "name": "send", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "sent"},
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "now tell jane.doe@example.com"}]},
            ],
        });
        let responses_messages = serde_json::json!({
            "model": "m",
            "input": [
                {"role": "user", "content": "mail jane.doe@example.com"},
                {"role": "assistant", "content": "done"},
                {"role": "user", "content": "now tell jane.doe@example.com"},
            ],
        });
        let responses_text = serde_json::json!({"model": "m", "input": "now tell jane.doe@example.com"});
        // A blank user message after the one carrying the address hides nothing.
        let mut chat_blank = chat.clone();
        chat_blank["messages"].as_array_mut().unwrap().push(serde_json::json!({"role": "user", "content": " "}));
        let mut chat_blank_masked = chat_masked.clone();
        chat_blank_masked["messages"].as_array_mut().unwrap().push(serde_json::json!({"role": "user", "content": " "}));
        let cases = [
            (ApiVersion::ChatCompletions, chat, chat_masked, vec!["4", "0"]),
            (ApiVersion::ChatCompletions, chat_blank, chat_blank_masked, vec!["5", "1"]),
            (ApiVersion::AnthropicMessages, anthropic.clone(), masked(&anthropic), vec!["4", "1"]),
            // A content's function response goes before its text.
            (ApiVersion::GoogleGemini, gemini.clone(), masked(&gemini), vec!["3", "0"]),
            (ApiVersion::Responses, responses_raw.clone(), masked(&responses_raw), vec!["3", "0"]),
            (ApiVersion::Responses, responses_messages.clone(), masked(&responses_messages), vec!["2", "0"]),
            (ApiVersion::Responses, responses_text.clone(), masked(&responses_text), vec!["0"]),
        ];
        let wire = |version, body: &serde_json::Value| -> serde_json::Value {
            let request = ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
            serde_json::from_slice(&request.serialize().unwrap()).unwrap()
        };
        for (version, body, expected, anchor) in cases {
            let mut request = ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
            let out = scan_inbound_request(&mut request, &guardrail, &reader(uuid::Uuid::nil()), None, None, Observing::Waits).await.unwrap();
            assert!(out.messages_modified, "{version:?}: {body}");
            let sent: serde_json::Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
            assert_eq!(sent, wire(version, &expected), "{version:?}");
            let anchors: Vec<&str> = out.steps.iter().map(|s| s.tool_use_id.as_str()).collect();
            assert_eq!(anchors, anchor, "{version:?}: each masked message's distance from the end");
        }
    }

    /// What the scan screened is not screened again, and what it masked is
    /// masked again: a resent conversation is read only for its new messages,
    /// while the message it masked, sent back as the client keeps it, goes out
    /// masked from the record; a change of settings screens everything again;
    /// another conversation finds the masked message, and reports it, anew.
    #[tokio::test]
    async fn the_scan_reads_what_is_new_and_masks_again_what_it_masked() {
        use crate::api::sse::ApiVersion;
        let guardrail = masking(CheckMode::Enforce);
        let tenant = uuid::Uuid::new_v4();
        let conversation = uuid::Uuid::new_v4();
        let body = |items: serde_json::Value| serde_json::json!({"model": "m", "max_tokens": 16, "messages": items});
        let scan = |items: serde_json::Value, guardrail: crate::guardrail::GuardrailSettings| async move {
            let mut request = ApiRequest::parse(ApiVersion::AnthropicMessages, &Bytes::from(body(items).to_string())).unwrap();
            let keys = crate::proxy::content::extract_request_content(&request, 0).screen_keys();
            let out = scan_inbound_request(&mut request, &guardrail, &reader(tenant), Some(conversation), Some(&keys), Observing::Waits).await.unwrap();
            assert_eq!(
                out.messages_modified,
                String::from_utf8(request.serialize().unwrap().to_vec()).unwrap().contains("REDACTED"),
                "a mask written is a mask reported"
            );
            let anchors: Vec<String> = out.steps.iter().map(|s| s.tool_use_id.clone()).collect();
            let wire: serde_json::Value = serde_json::from_slice(&request.serialize().unwrap()).unwrap();
            let blocks = out
                .badges
                .iter()
                .filter(|b| matches!(b, crate::audit::badge::AuditBadge::Guardrail { action: crate::audit::badge::GuardrailAction::Block, .. }))
                .count();
            (anchors, wire, blocks)
        };
        let first = serde_json::json!([{"role": "user", "content": "mail jane.doe@example.com"}]);
        let (anchors, wire, _) = scan(first.clone(), guardrail.clone()).await;
        assert_eq!(anchors, ["0"]);
        assert_eq!(wire["messages"][0]["content"], "mail [REDACTED:EMAIL_ADDRESS]");

        let second = serde_json::json!([
            {"role": "user", "content": "mail jane.doe@example.com"},
            {"role": "assistant", "content": "done"},
            {"role": "user", "content": "thanks"},
        ]);
        let (anchors, wire, blocks) = scan(second.clone(), guardrail.clone()).await;
        assert!(anchors.is_empty(), "nothing read again, the clean new message gives nothing: {anchors:?}");
        assert_eq!(blocks, 1, "the replayed edit carries its badge");
        assert_eq!(wire["messages"][0]["content"], "mail [REDACTED:EMAIL_ADDRESS]", "masked again from the record");

        let third = serde_json::json!([
            {"role": "user", "content": "mail jane.doe@example.com"},
            {"role": "assistant", "content": "done"},
            {"role": "user", "content": "thanks"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "and bob@example.org"},
        ]);
        let (anchors, wire, blocks) = scan(third.clone(), guardrail.clone()).await;
        assert_eq!(anchors, ["0"], "only the new address is read");
        assert_eq!(blocks, 2, "the replayed edit's badge and the new mask's");
        assert_eq!(wire["messages"][0]["content"], "mail [REDACTED:EMAIL_ADDRESS]");
        assert_eq!(wire["messages"][4]["content"], "and [REDACTED:EMAIL_ADDRESS]");

        // Observe under other settings: everything is read again, and a
        // finding observe only records is not read a second time.
        let observe = masking(CheckMode::Observe);
        let (anchors, wire, _) = scan(third.clone(), observe.clone()).await;
        assert_eq!(anchors, ["4", "0"]);
        assert_eq!(wire["messages"][0]["content"], "mail jane.doe@example.com", "observe leaves it");
        let (anchors, _, _) = scan(third, observe).await;
        assert!(anchors.is_empty(), "{anchors:?}");

        // The masked message sent again in another conversation is found, and
        // reported, there again; the clean one is a fact of its text.
        let mut request = ApiRequest::parse(
            ApiVersion::AnthropicMessages,
            &Bytes::from(body(second).to_string()),
        )
        .unwrap();
        let keys = crate::proxy::content::extract_request_content(&request, 0).screen_keys();
        let out = scan_inbound_request(&mut request, &guardrail, &reader(tenant), Some(uuid::Uuid::new_v4()), Some(&keys), Observing::Waits)
            .await
            .unwrap();
        let anchors: Vec<&str> = out.steps.iter().map(|s| s.tool_use_id.as_str()).collect();
        assert_eq!(anchors, ["2"], "found again in a new conversation; \"thanks\" not read again");
    }

    /// The latest user message is the last item in the user's role that says
    /// something and answers no tool, whatever its text looks like.
    #[test]
    fn the_latest_user_message_is_told_by_its_place() {
        use crate::api::sse::ApiVersion;
        let user = |content: serde_json::Value| serde_json::json!({"role": "user", "content": content});
        let call = serde_json::json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "f", "input": {}}]});
        let result = serde_json::json!([{"type": "tool_result", "tool_use_id": "t", "content": "out"}, {"type": "text", "text": "a reminder"}]);
        for (messages, latest) in [
            (vec![user("a".into())], Some(0)),
            (vec![user("a".into()), user("  ".into())], Some(0)),
            (vec![user("a".into()), user("<system-reminder>x</system-reminder>".into())], Some(1)),
            (vec![user("a".into()), call.clone(), user(result.clone())], Some(0)),
            (vec![call, user(result)], None),
        ] {
            let body = serde_json::json!({"model": "m", "max_tokens": 16, "messages": messages});
            let request = ApiRequest::parse(ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap();
            assert_eq!(latest_user_item(&request), latest, "{body}");
        }
        // Chat's legacy function result is a tool's answer, not a user's words.
        let body = serde_json::json!({"model": "m", "messages": [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": null, "function_call": {"name": "f", "arguments": "{}"}},
            {"role": "function", "name": "f", "content": "a page"},
        ]});
        let request = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        assert_eq!(latest_user_item(&request), Some(0));
        let scanned = context::scan_messages(&request, 0).unwrap();
        let sources: Vec<(&str, TextSource)> = scanned.iter().map(|m| (m.message.content.as_str(), m.source)).collect();
        assert_eq!(sources, [("a", TextSource::UserText), ("a page", TextSource::UserDocument)]);
    }

    #[test]
    fn a_withheld_user_message_is_told_before_a_detector_away() {
        use crate::guardrail::Withheld::{Incomplete, Injection, Unavailable};
        for (own, unanswered, told) in [
            (Some(Injection), true, Some(Injection)),
            (Some(Injection), false, Some(Injection)),
            (Some(Incomplete), true, Some(Incomplete)),
            (Some(Unavailable), true, Some(Unavailable)),
            (None, true, Some(Unavailable)),
            (None, false, None),
        ] {
            assert_eq!(refusal(own, unanswered), told, "{own:?} {unanswered}");
        }
    }

    /// The user's latest message is read before the tool results after it and
    /// the history before it, their words before their attachment.
    #[test]
    fn the_latest_user_message_is_read_first_and_alone() {
        let message = |item: usize, source: TextSource| context::ScanMessage {
            item,
            part: 0,
            reverse: 0,
            message: crate::scripting::context::ScriptMessage {
                role: "user".to_string(),
                content: "text".to_string(),
                tool_call_id: None,
                tool_calls: Vec::new(),
                origin: None,
            },
            held_call: None,
            source,
            web_search: false,
        };
        // Items: 0 history, 2 the latest (its document scanned before its
        // words here), 3 and 4 tool results after it.
        let messages = [
            message(0, TextSource::UserText),
            message(2, TextSource::UserDocument),
            message(2, TextSource::UserText),
            message(3, TextSource::ToolResult),
            message(4, TextSource::ToolResult),
        ];
        let all = || (0..messages.len()).collect::<Vec<_>>();
        assert_eq!(reading_order(all(), &messages, Some(2)), (vec![2, 1, 4, 3, 0], 1, 2));
        assert_eq!(reading_order(all(), &messages, None), (vec![4, 3, 2, 1, 0], 0, 0));
        assert_eq!(reading_order(vec![0, 3], &messages, Some(2)), (vec![3, 0], 0, 0), "the latest was read before");
    }

    /// A `guardrail_check` detector is asked once, whatever the conversation's
    /// length; another in bounded batches, the user's latest text first and alone.
    #[test]
    fn inbound_texts_are_batched_only_for_the_detectors_that_need_it() {
        use crate::guardrail::ClassifierProtocol;
        let inputs: Vec<GuardrailInput> =
            (0..100).map(|i| GuardrailInput { id: i.to_string(), classifiable: String::new(), target: String::new() }).collect();
        let sizes = |protocol, n: usize, prose, own| {
            let (batches, first) = inbound_batches(Some(protocol), &inputs[..n], prose, own);
            assert!(batches.iter().flat_map(|b| b.iter()).map(|i| &i.id).eq(inputs[..n].iter().map(|i| &i.id)), "all, in order");
            (batches.iter().map(|b| b.len()).collect::<Vec<_>>(), first)
        };
        assert_eq!(sizes(ClassifierProtocol::GuardrailCheck, 100, 1, 3), (vec![100], 1));
        assert_eq!(sizes(ClassifierProtocol::GuardrailCheck, 0, 0, 0), (vec![], 0));
        assert_eq!(sizes(ClassifierProtocol::AwsBedrockGuardrails, 100, 1, 3), (vec![1, 2, 32, 32, 32, 1], 1));
        assert_eq!(sizes(ClassifierProtocol::OpenaiModerations, 32, 0, 0), (vec![32], 0));
    }

    /// Checks of a tenant and conversation of its own.
    struct Observed {
        guardrail: GuardrailSettings,
        tenant: uuid::Uuid,
        conversation: uuid::Uuid,
    }

    impl Observed {
        /// An injection check that observes every text of a request.
        fn new() -> Self {
            Self::with("http://observed.test", &reading(CheckMode::Observe, GuardrailFailMode::Open))
        }

        fn with(url: &str, on: &[fixture::On]) -> Self {
            let detector = Classifier { timeout_ms: 20_000, ..fixture::at(url) };
            Self { guardrail: fixture::only(&detector, on), tenant: uuid::Uuid::new_v4(), conversation: uuid::Uuid::new_v4() }
        }

        fn held(&self, text: &str) -> crate::guardrail::HeldReading {
            crate::guardrail::HeldReading::of(self.tenant, &self.guardrail, text)
        }

        /// Scan `turns`, a user's and an assistant's in turn; the request as it
        /// is then forwarded.
        async fn scan(&self, turns: &[&str], observing: Observing) -> (InboundGuardrailOutcome, serde_json::Value) {
            let role = |i: usize| if i.is_multiple_of(2) { "user" } else { "assistant" };
            let messages: Vec<_> =
                turns.iter().enumerate().map(|(i, t)| serde_json::json!({"role": role(i), "content": t})).collect();
            self.send(crate::api::sse::ApiVersion::ChatCompletions, messages, observing).await
        }

        /// Scan a request of `messages`; those it is then forwarded with.
        async fn send(
            &self,
            version: crate::api::sse::ApiVersion,
            messages: Vec<serde_json::Value>,
            observing: Observing,
        ) -> (InboundGuardrailOutcome, serde_json::Value) {
            let (mut request, keys) = self.request(version, messages);
            let out = scan_inbound_request(&mut request, &self.guardrail, &reader(self.tenant), Some(self.conversation), Some(&keys), observing)
                .await
                .unwrap();
            (out, serde_json::from_slice::<serde_json::Value>(&request.serialize().unwrap()).unwrap()["messages"].clone())
        }

        fn request(&self, version: crate::api::sse::ApiVersion, messages: Vec<serde_json::Value>) -> (ApiRequest, Vec<String>) {
            let body = serde_json::json!({"model": "m", "max_tokens": 16, "messages": messages}).to_string();
            let request = ApiRequest::parse(version, &Bytes::from(body)).unwrap();
            let keys = crate::proxy::content::extract_request_content(&request, 0).screen_keys();
            (request, keys)
        }
    }

    /// The row a scan ends on, content logged.
    async fn row_of(scan: Option<InboundScan>) -> crate::audit::AuditRecord {
        let error = AppError::Internal("x".to_string());
        let id = uuid::Uuid::new_v4();
        let mut record = crate::audit::AuditRecord::error_record(id, id, id, id, None, crate::pricing::Currency::USD, &error);
        record.badges.clear();
        record.conversation_session_id = Some(id);
        if let Some(scan) = scan {
            scan.take().unwrap().write_on(&mut record, &crate::proxy::NoopStats, &Default::default()).await;
        }
        record
    }

    fn anchors_of(record: &crate::audit::AuditRecord) -> Vec<String> {
        let steps = record.transform_diff.as_ref().and_then(|d| d["inbound_guardrail_steps"].as_array().cloned());
        steps.unwrap_or_default().iter().map(|s| s["tool_use_id"].as_str().unwrap().to_string()).collect()
    }

    const PROMPTLY: std::time::Duration = std::time::Duration::from_secs(5);

    /// The request leaves while its text is read, and its row says what was
    /// found; an answer that is the verdict waits for it.
    #[tokio::test]
    async fn observe_returns_before_the_reading_ends() {
        let on = Observed::new();
        let held = on.held("an attack");
        let (out, _) = tokio::time::timeout(PROMPTLY, on.scan(&["an attack"], Observing::Beside { over_limit: false })).await.expect("it left");
        assert!(out.badges.is_empty() && out.steps.is_empty() && out.scan.is_none());
        let writing = tokio::spawn(row_of(out.beside));
        while held.waited_for() == 0 {
            tokio::task::yield_now().await;
        }
        assert!(!writing.is_finished(), "its row waits");
        held.answer(true);
        let record = writing.await.unwrap();
        assert!(matches!(record.badges[..], [crate::audit::AuditBadge::Guardrail { .. }]), "{:?}", record.badges);
        assert_eq!(anchors_of(&record), ["0"]);

        let on = Observed::new();
        let held = on.held("an attack");
        let waits = async { tokio::time::timeout(std::time::Duration::from_millis(200), on.scan(&["an attack"], Observing::Waits)).await };
        assert!(waits.await.is_err(), "its answer is the verdict");
        held.answer(true);
        let (out, _) = on.scan(&["an attack"], Observing::Waits).await;
        assert!(out.beside.is_none());
        assert_eq!((out.badges.len(), out.steps.len()), (1, 1));
    }

    /// A request sent before the last one's verdict neither reads nor reports
    /// its text again, and reports its own; once no row carried a verdict, the
    /// text is read again.
    #[tokio::test]
    async fn an_item_being_read_is_not_read_or_reported_again() {
        let on = Observed::new();
        let (one, two) = (on.held("an attack"), on.held("another attack"));
        let (first, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        let (second, _) = on.scan(&["an attack", "ok", "another attack"], Observing::Beside { over_limit: false }).await;
        two.answer(true);
        let second = tokio::time::timeout(PROMPTLY, row_of(second.beside)).await.expect("it waits for its own text alone");
        assert_eq!(anchors_of(&second), ["0"], "its own finding");
        one.answer(true);
        assert_eq!(anchors_of(&row_of(first.beside).await), ["0"]);
        let (third, _) = on.scan(&["an attack", "ok", "another attack"], Observing::Beside { over_limit: false }).await;
        assert!(third.beside.is_none(), "all recorded");

        // The row of a request that failed is no turn: the next try, which is
        // one, reports the text again.
        for tried_before_the_verdict in [true, false] {
            let on = Observed::new();
            let held = on.held("an attack");
            let beside = Observing::Beside { over_limit: false };
            let (failed, _) = on.scan(&["an attack"], beside).await;
            let scan = failed.beside.unwrap().take().unwrap().of_a_failed_request();
            let mut again = None;
            if tried_before_the_verdict {
                again = Some(on.scan(&["an attack"], beside).await.0);
            }
            held.answer(true);
            let mut record = row_of(None).await;
            scan.write_on(&mut record, &crate::proxy::NoopStats, &Default::default()).await;
            assert_eq!(record.badges.len(), 1);
            let again = match again {
                Some(again) => again,
                None => on.scan(&["an attack"], beside).await.0,
            };
            assert_eq!(anchors_of(&row_of(again.beside).await), ["0"], "{tried_before_the_verdict}");
            assert!(on.scan(&["an attack"], beside).await.0.beside.is_none(), "reported");
        }

        let on = Observed::new();
        on.held("an attack").answer(true);
        let (lost, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        drop(lost);
        let (again, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        assert_eq!(anchors_of(&row_of(again.beside).await), ["0"], "no row carried it");
    }

    /// The first answer anyone gets names the classifier's model, which changes
    /// what verdicts are looked up under: an item still being read, or waiting
    /// for its row, is not read again.
    #[tokio::test]
    async fn an_item_read_as_the_model_is_named_stays_claimed() {
        let url = "http://named-meanwhile.test";
        let on = Observed::with(url, &reading(CheckMode::Observe, GuardrailFailMode::Open));
        let held = on.held("an attack");
        let (first, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        while held.waited_for() == 0 {
            tokio::task::yield_now().await;
        }
        crate::guardrail::HeldReading::names_its_model(url, "m");
        let (meanwhile, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        assert!(meanwhile.beside.is_none(), "it is being read");
        held.answer(true);
        // The reading ends; its row is not written yet.
        while !first.beside.as_ref().unwrap().has_read() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let (second, _) = on.scan(&["an attack"], Observing::Beside { over_limit: false }).await;
        assert!(second.beside.is_none(), "it is the first request's to report");
        std::assert_matches!(&row_of(first.beside).await.badges[..], [crate::audit::badge::AuditBadge::Guardrail { .. }]);
        assert!(on.scan(&["an attack"], Observing::Beside { over_limit: false }).await.0.beside.is_none(), "reported");
    }

    /// The whole request phase, on a request with one tool.
    async fn phase(on: &Observed, says: &str, tool_says: &str, observing: Observing) -> (super::super::RequestPhaseOutcome, serde_json::Value) {
        let body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": says}], "tools": [
            {"type": "function", "function": {"name": "a", "description": tool_says, "parameters": {"type": "object"}}}]});
        let mut request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let user = UserContext { tenant_id: on.tenant, ..make_user_context_with_map(ModelMap::default()) };
        let out = super::super::run_request_phase(
            &mut request, &user, &reader(on.tenant), &ScriptEngine::new(), &[], &on.guardrail, None, None, None, false, true, &[],
            crate::config::tool_enforcement::ToolEnforcement::Enforce, None, None, true, ScriptFailMode::Open, None,
            Some(on.conversation), &Default::default(), observing,
        )
        .await
        .unwrap();
        (out, serde_json::from_slice(&request.serialize().unwrap()).unwrap())
    }

    /// A description withheld is an edit of the request's tools, not of its
    /// messages, on this request and on the next.
    #[tokio::test]
    async fn a_withheld_description_is_an_edit_of_the_tools() {
        use crate::audit::badge::AuditBadge;
        let on = Observed::with(
            "http://descriptions-phase.test",
            &[(fixture::INJECTION, Checkpoint::ToolDescriptions, CheckMode::Enforce, GuardrailFailMode::Open)],
        );
        on.held("an attack").answer(true);
        on.held("fine").answer(false);
        for (says, withheld) in [("an attack", true), ("an attack", true), ("fine", false)] {
            let (mut out, sent) = phase(&on, "an attack", says, Observing::Beside { over_limit: false }).await;
            assert_eq!(sent["tools"][0]["function"]["description"] != says, withheld, "{sent}");
            assert_eq!(sent["messages"][0]["content"], "an attack", "its messages have no check here");
            assert_eq!((out.transform.flags.tools_modified, out.guardrail.messages_modified), (withheld, false));
            assert_eq!(out.guardrail.withheld.len(), usize::from(withheld));
            let badges = out.merged_badges(false).finish();
            assert_eq!(badges.iter().any(|b| matches!(b, AuditBadge::Modified)), withheld, "{badges:?}");
            assert_eq!(badges.len(), if withheld { 2 } else { 0 }, "{badges:?}");
        }
    }

    /// Who waits for the answer is given what was replaced in the user's own
    /// message, and only who refuses it has changed nothing.
    #[tokio::test]
    async fn what_was_replaced_is_a_change_except_of_a_refused_request() {
        use crate::audit::badge::AuditBadge;
        let on = Observed::with(
            "http://waits-phase.test",
            &[(fixture::INJECTION, Checkpoint::UserMessages, CheckMode::Enforce, GuardrailFailMode::Open)],
        );
        on.held("an attack").answer(true);
        for refused in [false, true] {
            let (mut out, sent) = phase(&on, "an attack", "fine", Observing::Waits).await;
            assert_ne!(sent["messages"][0]["content"], "an attack");
            assert!(out.guardrail.refuse.is_some(), "the control: it is one the proxy refuses");
            let badges = out.merged_badges(refused).finish();
            assert_eq!(badges.iter().any(|b| matches!(b, AuditBadge::Modified)), !refused, "{badges:?}");
        }
    }

    /// In observe a request's messages and its tools are read beside it, each
    /// on its own, and its one row waits for both.
    #[tokio::test]
    async fn messages_and_tools_read_beside_are_on_one_row() {
        let observe = |at| (fixture::INJECTION, at, CheckMode::Observe, GuardrailFailMode::Open);
        let on = Observed::with(
            "http://descriptions-beside.test",
            &[observe(Checkpoint::UserMessages), observe(Checkpoint::ToolDescriptions)],
        );
        let (message, tool) = (on.held("an attack"), on.held("another attack"));
        let beside = Observing::Beside { over_limit: false };
        let (out, sent) = tokio::time::timeout(PROMPTLY, phase(&on, "an attack", "another attack", beside)).await.expect("it left");
        assert_eq!(sent["tools"][0]["function"]["description"], "another attack");
        assert!(out.guardrail.badges.is_empty() && out.guardrail.scan.is_none());
        let writing = tokio::spawn(row_of(out.guardrail.beside));
        message.answer(true);
        while tool.waited_for() == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!writing.is_finished(), "one of the two is still read");
        tool.answer(true);
        let record = writing.await.unwrap();
        assert_eq!(record.badges.len(), 1, "one finding on the row: {:?}", record.badges);
        assert_eq!(anchors_of(&record), ["0", "tool:0"]);

        // The message is recorded, the description reported: nothing is left
        // to read or to say.
        let (again, _) = phase(&on, "an attack", "another attack", beside).await;
        assert!(again.guardrail.beside.is_none() && again.guardrail.badges.is_empty());
    }

    /// The same text twice in one request is one reading and two findings.
    #[tokio::test]
    async fn both_ways_find_the_same() {
        let turns = ["an attack", "ok", "fine", "ok", "an attack"];
        let mut found = Vec::new();
        for observing in [Observing::Waits, Observing::Beside { over_limit: false }] {
            let on = Observed::new();
            for text in ["an attack", "fine", "ok"] {
                on.held(text).answer(text == "an attack");
            }
            let (out, _) = on.scan(&turns, observing).await;
            let mut anchors: Vec<String> = out.steps.iter().map(|s| s.tool_use_id.clone()).collect();
            let mut badges = out.badges.len();
            if observing != Observing::Waits {
                assert!(anchors.is_empty());
                let record = row_of(out.beside).await;
                anchors = anchors_of(&record);
                badges = record.badges.len();
            }
            anchors.sort();
            found.push((anchors, badges.min(1)));
            assert!(on.scan(&turns, observing).await.0.beside.is_none(), "recorded: nothing is read again");
        }
        assert_eq!(found[0], (vec!["0".to_string(), "4".to_string()], 1));
        assert_eq!(found[0], found[1]);
    }

    /// An address is masked in what is forwarded, at once; the detector reads
    /// what the client sent, and the next request masks it again meanwhile.
    #[tokio::test]
    async fn pii_masks_at_once_and_the_detector_reads_the_original() {
        let [user, tools] = reading(CheckMode::Observe, GuardrailFailMode::Open);
        let pii = (CheckKind::Pii, Checkpoint::UserMessages, CheckMode::Enforce, GuardrailFailMode::Open);
        let on = Observed::with("http://observed.test", &[user, tools, pii]);
        let text = "mail jane.doe@example.com";
        let held = on.held(text);
        for turns in [&[text][..], &[text, "ok", "go on"][..]] {
            on.held("go on").answer(false);
            let (out, wire) = tokio::time::timeout(PROMPTLY, on.scan(turns, Observing::Beside { over_limit: false })).await.expect("it left");
            assert_eq!(wire[0]["content"], "mail [REDACTED:EMAIL_ADDRESS]");
            assert!(out.messages_modified);
            if turns.len() == 1 {
                held.answer(true);
                // Kept from its row until the second request came.
                std::mem::forget(out.beside);
            }
        }
        // Read under its original text: nothing listens at the detector's address.
        let fresh = Observed { conversation: uuid::Uuid::new_v4(), ..on };
        let (out, _) = fresh.scan(&[text], Observing::Beside { over_limit: false }).await;
        let record = row_of(out.beside).await;
        assert!(matches!(record.badges[..], [crate::audit::AuditBadge::Guardrail { .. }]), "{:?}", record.badges);
    }

    /// What a question withheld comes back in every later request, the client's own
    /// copy: it is replaced again unread, and each row says the same finding of the
    /// same question, never a guardrail badge. One text the model refuses, or cannot
    /// read whole, is withheld alone: the conversation goes on.
    #[tokio::test]
    async fn what_a_question_withheld_is_its_finding_on_every_later_request() {
        use crate::guardrail::question::testing::Scripted;
        use crate::guardrail::Withheld;
        use crate::decision::NoReading;
        use crate::proxy::decide::Undecided;
        let judge = Scripted::new(|_, _, text| match text {
            _ if text.contains("legal") => Ok(0.9),
            _ if text.contains("endless") => Err(Undecided::NoAnswer(NoReading::TooLong)),
            _ if text.contains("garbled") => Err(Undecided::NoAnswer(NoReading::Rejected(422))),
            _ => Ok(0.1),
        });
        let question = |at| (CheckKind::Question(uuid::Uuid::from_u128(1)), at, CheckMode::Enforce, GuardrailFailMode::Closed);
        let guardrail = fixture::only(&fixture::at("http://again.test"), &[question(Checkpoint::UserMessages), question(Checkpoint::ClientToolResults)]);
        let of = async |conversation, messages: Vec<serde_json::Value>| {
            let reader = judge.reader(uuid::Uuid::from_u128(77), uuid::Uuid::nil());
            let body = serde_json::json!({"model": "m", "messages": messages}).to_string();
            let mut request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body)).unwrap();
            let keys = crate::proxy::content::extract_request_content(&request, 0).screen_keys();
            let out = scan_inbound_request(&mut request, &guardrail, &reader, Some(conversation), Some(&keys), BESIDE).await.unwrap();
            assert!(out.badges.is_empty(), "{:?}", out.badges);
            let withheld = reader.results().all().into_iter().filter(|r| r.action != DetectorAction::Passed).collect::<Vec<_>>();
            (out, withheld, String::from_utf8(request.serialize().unwrap().to_vec()).unwrap())
        };
        let next = || serde_json::json!({"role": "user", "content": "and now?"});
        for (page, why, read_again) in [("a legal page", Withheld::Policy, false), ("an endless page", Withheld::Incomplete, false), ("a garbled page", Withheld::Incomplete, true)] {
            let conversation = uuid::Uuid::new_v4();
            let mut messages = from_a_tool("words", page);
            let (out, first, wire) = of(conversation, messages.clone()).await;
            assert_eq!((out.refuse, &out.withheld[..], wire.contains(page)), (None, &[why][..], false), "{page}");
            assert_eq!(first.iter().map(|r| r.action).collect::<Vec<_>>(), [DetectorAction::Replaced], "{page}");
            for _ in 0..2 {
                messages.push(next());
                let asked = judge.asked().len();
                let (out, again, wire) = of(conversation, messages.clone()).await;
                assert_eq!((out.refuse, &out.withheld[..], wire.contains(page)), (None, &[why][..], false), "{page}");
                let action = if read_again { DetectorAction::Replaced } else { DetectorAction::ReplacedAgain };
                assert_eq!(again.len(), 1, "{page}");
                assert_eq!((again[0].action, again[0].level, again[0].flagged, again[0].unchecked), (action, first[0].level, first[0].flagged, first[0].unchecked), "{page}");
                assert_eq!(judge.asked()[asked..].iter().any(|(_, _, text)| text.contains(page)), read_again, "{page}");
            }
        }
        // The user's own words, sent again as their latest, are refused anew.
        let conversation = uuid::Uuid::new_v4();
        let own = serde_json::json!({"role": "user", "content": "legal words"});
        for _ in 0..2 {
            let (out, said, _) = of(conversation, vec![own.clone()]).await;
            assert_eq!((out.refuse, said.len(), said[0].action), (Some(Withheld::Policy), 1, DetectorAction::Replaced));
        }
        let (out, said, _) = of(conversation, vec![own, next()]).await;
        assert_eq!((out.refuse, said.len(), said[0].action), (None, 1, DetectorAction::ReplacedAgain));
    }

    /// What a row says of texts not read in time is no more than it carries, each
    /// numbered among those of its detector.
    #[test]
    fn texts_not_read_in_time_are_no_more_than_a_row_carries() {
        let checks = with_two_questions("http://many.test").request_checks();
        let messages: Vec<_> = (0..MOST_RESULTS + 10).map(|n| serde_json::json!({"role": "user", "content": format!("text {n}")})).collect();
        let body = serde_json::json!({"model": "m", "messages": messages}).to_string();
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body)).unwrap();
        let read = context::scan_messages(&request, 0).unwrap();
        let places: Vec<usize> = (0..read.len()).collect();
        let unread = ToRead::of_mode(false, &checks, &places, &read, None).unread();
        assert!(read.len() > MOST_RESULTS);
        assert_eq!(unread.len(), MOST_RESULTS);
        let mut next = std::collections::HashMap::new();
        for said in &unread {
            let at = next.entry(said.detector_id).or_insert(0);
            assert_eq!(said.item, *at);
            *at += 1;
        }
        assert_eq!(next.len(), 2, "the classifier and the question");
    }

    const BESIDE: Observing = Observing::Beside { over_limit: false };

    /// The user's words and what tools answered, each with a check of its own.
    fn apart(user: (CheckMode, GuardrailFailMode), tools: (CheckMode, GuardrailFailMode)) -> [fixture::On; 2] {
        [
            (fixture::INJECTION, Checkpoint::UserMessages, user.0, user.1),
            (fixture::INJECTION, Checkpoint::ClientToolResults, tools.0, tools.1),
        ]
    }

    /// The user's `words`, answered from a tool's `page`.
    fn from_a_tool(words: &str, page: &str) -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({"role": "user", "content": words}),
            serde_json::json!({"role": "assistant", "content": null, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}},
            ]}),
            serde_json::json!({"role": "tool", "tool_call_id": "c1", "content": page}),
        ]
    }

    /// Checks of one mode are one reading, whatever each does on an error; of
    /// two, two. A text whose check is off is read by neither.
    #[test]
    fn one_mode_is_one_call_and_two_modes_are_two() {
        use CheckMode::{Enforce, Observe, Off};
        use GuardrailFailMode::{Closed, Open};
        let body = serde_json::json!({"model": "m", "messages": from_a_tool("words", "a page")});
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let messages = context::scan_messages(&request, 0).unwrap();
        let unread: Vec<usize> = (0..messages.len()).collect();
        assert_eq!(unread.len(), 2);
        for (user, tools, enforced, observed) in [
            ((Enforce, Open), (Enforce, Open), vec![2], vec![]),
            ((Enforce, Closed), (Enforce, Open), vec![2], vec![]),
            ((Observe, Open), (Observe, Closed), vec![], vec![2]),
            ((Enforce, Open), (Observe, Open), vec![1], vec![1]),
            ((Observe, Open), (Enforce, Open), vec![1], vec![1]),
            ((Enforce, Open), (Off, Open), vec![1], vec![]),
            ((Off, Open), (Observe, Open), vec![], vec![1]),
        ] {
            let settings = fixture::only(&fixture::at("http://calls.test"), &apart(user, tools));
            let checks = settings.request_checks();
            let calls = [true, false].map(|enforces| {
                let part = ToRead::of_mode(enforces, &checks, &unread, &messages, Some(0));
                assert_eq!(part.inputs.len(), part.of.len());
                for (i, check) in part.places().zip(&part.of) {
                    let own = if messages[i].source == TextSource::UserText { user } else { tools };
                    assert_eq!((check.enforces(), check.on_error()), (own.0 == Enforce, own.1), "each text has its own check");
                }
                let protocol = Some(crate::guardrail::ClassifierProtocol::GuardrailCheck);
                let (batches, _) = inbound_batches(protocol, &part.inputs, part.latest_of.0, part.latest_of.1);
                batches.iter().map(|batch| batch.len()).collect::<Vec<_>>()
            });
            assert_eq!(calls, [enforced, observed], "{user:?} {tools:?}");
        }
    }

    /// The user's words read by two questions, one enforced and one observed, and
    /// for prompt injection.
    fn with_two_questions(url: &str) -> GuardrailSettings {
        use GuardrailFailMode::Open;
        let question = |n: u128, mode| (CheckKind::Question(uuid::Uuid::from_u128(n)), Checkpoint::UserMessages, mode, Open);
        let injection = (fixture::INJECTION, Checkpoint::UserMessages, CheckMode::Observe, Open);
        fixture::only(&fixture::at(url), &[question(1, CheckMode::Enforce), question(2, CheckMode::Observe), injection])
    }

    #[test]
    fn a_text_is_in_a_reading_once_for_each_of_its_checks() {
        let mut messages = from_a_tool("old", "a page");
        messages.push(serde_json::json!({"role": "user", "content": "new"}));
        let body = serde_json::json!({"model": "m", "messages": messages});
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let messages = context::scan_messages(&request, 0).unwrap();
        let checks = with_two_questions("http://pairs.test").request_checks();
        let part = |enforces| ToRead::of_mode(enforces, &checks, &[0, 1, 2], &messages, Some(3));
        let kinds = |part: &ToRead| part.of.iter().map(|c| c.question().map(|e| e.name().to_string())).collect::<Vec<_>>();
        let (enforced, mut observed) = (part(true), part(false));
        assert_eq!((enforced.places().collect::<Vec<_>>(), enforced.latest_of), (vec![2, 0], (1, 1)));
        assert_eq!((observed.places().collect::<Vec<_>>(), observed.latest_of), (vec![2, 2, 0, 0], (2, 2)));
        let two = Some("Question 2".to_string());
        assert_eq!(kinds(&observed), [None, two.clone(), None, two.clone()]);
        let batches = inbound_batches(None, &observed.inputs, 2, 2);
        assert_eq!((batches.0.len(), batches.1), (1, 1), "a decision model counts its calls over all of them");
        let unread: Vec<_> = observed.unread().iter().map(|r| (r.detector.clone(), r.place, r.item)).collect();
        let own = Checkpoint::UserMessages;
        assert_eq!(unread, [("Classifier", own, 0), ("Question 2", own, 0), ("Classifier", own, 1), ("Question 2", own, 1)].map(|(who, at, item)| (who.to_string(), at, item)));
        observed.keep(|i| i != 2);
        assert_eq!((kinds(&observed), observed.latest_of), (vec![None, two], (0, 0)));
    }

    /// A request is refused for what withheld the user's latest message, never for
    /// what was withheld or masked in an earlier one.
    #[tokio::test]
    async fn a_refusal_names_only_what_refused_the_latest_message() {
        use crate::guardrail::HeldReading;
        let question = CheckKind::Question(uuid::Uuid::from_u128(1));
        let on = [question, CheckKind::Pii].map(|kind| (kind, Checkpoint::UserMessages, CheckMode::Enforce, GuardrailFailMode::Open));
        let on = Observed::with("http://refused-for.test", &on);
        let reader = reader(on.tenant);
        let checks = on.guardrail.reads(Checkpoint::UserMessages);
        let check = checks.iter().find(|c| c.question().is_some()).unwrap();
        for (words, found) in [("an old bill", true), ("write to bob@example.com", false), ("a new bill", true)] {
            HeldReading::of_check(&reader, check, words).answer(found);
        }
        let turn = |role: &str, words: &str| serde_json::json!({ "role": role, "content": words });
        let messages = vec![
            turn("user", "an old bill"), turn("assistant", "no"), turn("user", "write to bob@example.com"), turn("assistant", "yes"), turn("user", "a new bill"),
        ];
        // Read now, then known from before.
        for known in [false, true] {
            let me = crate::guardrail::Reader::new(on.tenant, uuid::Uuid::nil());
            let (mut request, keys) = on.request(crate::api::sse::ApiVersion::ChatCompletions, messages.clone());
            let out = scan_inbound_request(&mut request, &on.guardrail, &me, Some(on.conversation), Some(&keys), BESIDE).await.unwrap();
            assert_eq!(out.refuse, Some(crate::guardrail::Withheld::Policy));
            me.results().refused(|said| out.is_refused_for(said));
            let count = |kind, action| me.results().all().iter().filter(|r| (r.detector_kind, r.action) == (kind, action)).map(|r| r.times).sum::<i32>();
            let earlier = if known { DetectorAction::ReplacedAgain } else { DetectorAction::Replaced };
            assert_eq!((count(DetectorKind::Question, DetectorAction::Refused), count(DetectorKind::Question, earlier)), (1, 1), "{known}: {:?}", me.results().all());
            assert_eq!((count(DetectorKind::Pii, DetectorAction::Refused), count(DetectorKind::Pii, earlier)), (0, 1), "{known}");
        }
    }

    /// What a rule finds in the user's words withholds them and refuses the
    /// request for that rule, and says nothing of prompt injection.
    #[tokio::test]
    async fn a_question_enforced_on_the_users_words_refuses_them() {
        use crate::guardrail::{screened, GuardrailCategory, HeldReading, Withheld};
        let guardrail = with_two_questions("http://two-questions.test");
        let on = Observed { guardrail, tenant: uuid::Uuid::new_v4(), conversation: uuid::Uuid::new_v4() };
        let [injection, enforced, observed] = &on.guardrail.reads(Checkpoint::UserMessages)[..] else { panic!("three checks") };
        let held = |check: &DetectorCheck, words: &str| match check.question() {
            Some(_) => HeldReading::of_check(&reader(on.tenant), check, words),
            None => on.held(words),
        };
        let chat = crate::api::sse::ApiVersion::ChatCompletions;
        let say = |words: &str| vec![serde_json::json!({ "role": "user", "content": words })];
        let recorded = |words: &str| {
            let (_, keys) = on.request(chat, say(words));
            screened::get(on.tenant, &Deciding::of(&on.guardrail, &reader(on.tenant)).fingerprint(), chat.as_str(), &keys[0], Some(on.conversation)).is_some()
        };

        held(enforced, "a bill").answer(true);
        let unread = held(injection, "a bill");
        let (out, wire) = on.send(chat, say("a bill"), BESIDE).await;
        assert_eq!((out.refuse, &out.withheld[..]), (Some(Withheld::Policy), &[Withheld::Policy][..]));
        assert!(wire[0]["content"].as_str().unwrap().contains("a rule of this organization"), "{wire}");
        let [step] = &out.steps[..] else { panic!("{:?}", out.steps) };
        assert_eq!((step.category, step.expert.as_deref()), (Some(GuardrailCategory::Policy), Some("Question 1")));
        assert_eq!(unread.waited_for(), 0, "what is only observed is not read of a request nobody gets");

        // The control: other words go on as they are, and are recorded once
        // every check read them.
        for check in [injection, enforced, observed] {
            held(check, "a joke").answer(false);
        }
        let (out, wire) = on.send(chat, say("a joke"), BESIDE).await;
        assert_eq!((out.refuse, wire[0]["content"].as_str()), (None, Some("a joke")));
        assert!(!recorded("a joke"));
        assert!(row_of(out.beside).await.badges.is_empty());
        assert!(recorded("a joke"));

        // One question left without an answer: there is nobody to ask.
        held(enforced, "a poem").answer(false);
        held(injection, "a poem").answer(false);
        let (out, _) = on.send(chat, say("a poem"), BESIDE).await;
        let row = row_of(out.beside).await;
        assert!(row.badges.is_empty(), "a guardrail badge is a detector's: {:?}", row.badges);
        let steps = &row.transform_diff.as_ref().expect("its steps")["inbound_guardrail_steps"];
        assert_eq!((&steps[0]["expert"], &steps[0]["outcome"]), (&"Question 2".into(), &"error".into()), "{steps}");
        assert!(!recorded("a poem"), "it is asked again next time");
    }

    /// Leaving texts out keeps each of the others with its own check, and the
    /// latest message's text first.
    #[test]
    fn a_text_left_out_takes_its_check_with_it() {
        use CheckMode::Observe;
        use GuardrailFailMode::{Closed, Open};
        let mut messages = from_a_tool("old", "a page");
        messages.push(serde_json::json!({"role": "user", "content": "new"}));
        let body = serde_json::json!({"model": "m", "messages": messages});
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let messages = context::scan_messages(&request, 0).unwrap();
        let checks = fixture::only(&fixture::at("http://kept.test"), &apart((Observe, Open), (Observe, Closed))).request_checks();
        let mut part = ToRead::of_mode(false, &checks, &[0, 1, 2], &messages, Some(3));
        assert_eq!((part.places().collect::<Vec<_>>(), part.latest_of), (vec![2, 1, 0], (1, 1)));
        part.keep(|i| i != 2);
        assert_eq!((part.places().collect::<Vec<_>>(), part.latest_of), (vec![1, 0], (0, 0)));
        assert_eq!(part.of.iter().map(DetectorCheck::on_error).collect::<Vec<_>>(), [Closed, Open]);
    }

    /// The words and the page are read by a detector each: two calls at once, each
    /// in its own time, and each finding says who made it.
    #[tokio::test]
    async fn two_detectors_read_one_request_side_by_side() {
        use crate::guardrail::{HeldReading, Withheld};
        use CheckMode::Enforce;
        use GuardrailFailMode::{Closed, Open};
        let slow = Classifier { timeout_ms: 80, name: "Slow".into(), ..fixture::at("http://slow.test") };
        let quick = Classifier { timeout_ms: 20_000, name: "Quick".into(), ..fixture::at("http://quick.test") };
        let [words, page] = apart((Enforce, Open), (Enforce, Closed));
        let on = Observed {
            guardrail: fixture::each(&[(words, &quick), (page, &slow)]),
            tenant: uuid::Uuid::new_v4(),
            conversation: uuid::Uuid::new_v4(),
        };

        // Split in the order they were in, the latest message's text still first.
        let mut messages = from_a_tool("old", "a page");
        messages.push(serde_json::json!({"role": "user", "content": "new"}));
        let body = serde_json::json!({"model": "m", "messages": messages});
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let messages = context::scan_messages(&request, 0).unwrap();
        let checks = on.guardrail.request_checks();
        let parts = ToRead::of_mode(true, &checks, &[0, 1, 2], &messages, Some(3)).by_detector();
        let split: Vec<_> = parts.iter().map(|part| (part.places().collect::<Vec<_>>(), part.latest_of)).collect();
        assert_eq!(split, [(vec![2, 0], (1, 1)), (vec![1], (0, 0))]);

        // The slow one never answers; the other's verdict stands.
        let held = HeldReading::with(on.tenant, &slow.config(), "a page");
        HeldReading::with(on.tenant, &quick.config(), "an attack").answer(true);
        let chat = crate::api::sse::ApiVersion::ChatCompletions;
        let (out, wire) = tokio::time::timeout(PROMPTLY, on.send(chat, from_a_tool("an attack", "a page"), BESIDE)).await.expect("in the slow one's time");
        assert!(wire[0]["content"].as_str().unwrap().contains("prompt-injection attempt"), "{wire}");
        assert!(wire[2]["content"].as_str().unwrap().contains("could not be screened"), "{wire}");
        assert_eq!(out.withheld, [Withheld::Injection, Withheld::Unavailable]);
        let mut said: Vec<_> = out.steps.iter().map(|s| (s.detector.as_deref().unwrap(), s.category.is_some())).collect();
        said.sort_unstable();
        assert_eq!(said, [("Quick", true), ("Slow", false)]);
        drop(held);
    }

    /// A caller that waits for both readings: a slow detector takes no time from
    /// the other, asked after it; one detector has one time for the two.
    #[tokio::test(start_paused = true)]
    async fn an_observed_text_has_its_own_detectors_time() {
        use crate::guardrail::HeldReading;
        use CheckMode::{Enforce, Observe};
        use GuardrailFailMode::Open;
        let ms = std::time::Duration::from_millis;
        let chat = crate::api::sse::ApiVersion::ChatCompletions;
        let slow = Classifier { timeout_ms: 400, name: "Slow".into(), ..fixture::at("http://slow-first.test") };
        let other = Classifier { timeout_ms: 300, name: "Other".into(), ..fixture::at("http://asked-second.test") };
        let [words, page] = apart((Enforce, Open), (Observe, Open));
        let on = |detectors: [&Classifier; 2]| Observed {
            guardrail: fixture::each(&[(words, detectors[0]), (page, detectors[1])]),
            tenant: uuid::Uuid::new_v4(),
            conversation: uuid::Uuid::new_v4(),
        };

        let two = on([&slow, &other]);
        let _silent = HeldReading::with(two.tenant, &slow.config(), "words");
        let held = HeldReading::with(two.tenant, &other.config(), "an attack");
        let began = tokio::time::Instant::now();
        // The other answers 200 ms after the slow one gave up.
        let answers = async {
            tokio::time::sleep(ms(600)).await;
            held.answer(true);
            std::future::pending::<()>().await;
        };
        let (out, _) = tokio::select! {
            read = two.send(chat, from_a_tool("words", "an attack"), Observing::Waits) => read,
            () = answers => unreachable!("it never ends"),
        };
        let mut said: Vec<_> = out.steps.iter().map(|s| (s.detector.as_deref().unwrap(), s.category.is_some())).collect();
        said.sort_unstable();
        assert_eq!(said, [("Other", true), ("Slow", false)]);
        assert!(began.elapsed() < ms(700), "within the two times: {:?}", began.elapsed());

        // Neither text is answered: the detector is given up on once.
        let one = on([&slow, &slow]);
        let _silent = ["words", "a page"].map(|text| HeldReading::with(one.tenant, &slow.config(), text));
        let began = tokio::time::Instant::now();
        let (out, _) = one.send(chat, from_a_tool("words", "a page"), Observing::Waits).await;
        assert_eq!(out.steps.iter().filter(|s| s.category.is_none()).count(), 2, "{:?}", out.steps);
        assert!(began.elapsed() < ms(500), "one time for both: {:?}", began.elapsed());
    }

    /// A detector asked again has the time it did not use, whoever it was read
    /// beside.
    #[tokio::test(start_paused = true)]
    async fn a_detector_is_not_charged_for_the_wait_for_another() {
        use crate::guardrail::HeldReading;
        use CheckMode::Enforce;
        use GuardrailFailMode::Open;
        let slow = Classifier { timeout_ms: 400, name: "Slow".into(), ..fixture::at("http://slow-beside.test") };
        let quick = Classifier { timeout_ms: 300, name: "Quick".into(), ..fixture::at("http://quick-beside.test") };
        let [words, page] = apart((Enforce, Open), (Enforce, Open));
        let checks = fixture::each(&[(words, &slow), (page, &quick)]).request_checks();
        let body = serde_json::json!({"model": "m", "messages": from_a_tool("words", "a page")});
        let request = ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
        let messages = context::scan_messages(&request, 0).unwrap();
        let tenant = uuid::Uuid::new_v4();
        let _silent = HeldReading::with(tenant, &slow.config(), "words");
        HeldReading::with(tenant, &quick.config(), "a page").answer(false);

        let texts = ToRead::of_mode(true, &checks, &[0, 1], &messages, Some(0));
        let asked = texts.of.clone();
        let began = tokio::time::Instant::now();
        let read = read_texts(texts, &reader(tenant), |_| began).await;
        let now = tokio::time::Instant::now();
        let [of_words, of_page] = &asked[..] else { panic!("one check each") };
        let used = |check: &DetectorCheck| now - read.began(check, now);
        assert!(used(of_words) >= std::time::Duration::from_millis(400), "{:?}", used(of_words));
        assert!(used(of_page) < std::time::Duration::from_millis(100), "{:?}", used(of_page));
    }

    /// What a check only observes holds nothing of the request: neither its
    /// departure, nor the verdict on the texts another enforces.
    #[tokio::test]
    async fn an_observed_text_takes_no_time_from_an_enforced_one() {
        use CheckMode::{Enforce, Observe};
        use GuardrailFailMode::{Closed, Open};
        let chat = crate::api::sse::ApiVersion::ChatCompletions;
        let on = Observed::with("http://observed.test", &apart((Observe, Open), (Enforce, Closed)));
        let words = on.held("words");
        on.held("an attack").answer(true);
        let (out, wire) = tokio::time::timeout(PROMPTLY, on.send(chat, from_a_tool("words", "an attack"), BESIDE)).await.expect("it left");
        assert!(wire[2]["content"].as_str().unwrap().contains("withheld"), "{wire}");
        assert_eq!(wire[0]["content"], "words");
        assert_eq!(out.withheld, [crate::guardrail::Withheld::Injection]);
        assert_eq!(out.refuse, None, "a tool's answer is not the user's");
        assert!(matches!(out.scan, Some((_, true))), "what it waited for was read");
        words.answer(true);
        let record = row_of(out.beside).await;
        assert_eq!(anchors_of(&record), ["2"], "the words are reported by the reading beside it");

        // A request no model gets reads nothing more: the next one does.
        let on = Observed::with("http://observed.test", &apart((Enforce, Open), (Observe, Open)));
        on.held("an attack").answer(true);
        let page = on.held("a page");
        let (out, _) = tokio::time::timeout(PROMPTLY, on.send(chat, from_a_tool("an attack", "a page"), BESIDE)).await.expect("refused");
        assert_eq!(out.refuse, Some(crate::guardrail::Withheld::Injection));
        assert!(out.beside.is_none());
        assert_eq!(page.waited_for(), 0);
        page.answer(true);
        let mut next = from_a_tool("an attack", "a page");
        next.extend([serde_json::json!({"role": "assistant", "content": "no"}), serde_json::json!({"role": "user", "content": "go on"})]);
        on.held("go on").answer(false);
        let (out, _) = on.send(chat, next, BESIDE).await;
        assert_eq!(out.refuse, None);
        assert_eq!(anchors_of(&row_of(out.beside).await), ["2"], "the page was not taken as read");

        // Nobody refuses the one that waits: its answer says all there is.
        let on = Observed::with("http://observed.test", &apart((Enforce, Open), (Observe, Open)));
        on.held("an attack").answer(true);
        on.held("a page").answer(true);
        let (out, _) = on.send(chat, from_a_tool("an attack", "a page"), Observing::Waits).await;
        assert_eq!(out.steps.len(), 2, "{:?}", out.steps);
    }

    /// One text under one call id is two items to the record when a web search
    /// brought it and when another tool did: only of the first is the client's own
    /// sentence left out.
    #[tokio::test]
    async fn a_web_search_read_clean_clears_no_other_tools_text() {
        use CheckMode::{Enforce, Observe};
        use GuardrailFailMode::Open;
        let anthropic = crate::api::sse::ApiVersion::AnthropicMessages;
        let page = format!("a page {}", context::WEB_SEARCH_REMINDER);
        let answered = |tools: [&str; 2]| {
            let call = |n: usize| serde_json::json!({"type": "tool_use", "id": format!("call_{n}"), "name": tools[n], "input": {}});
            let result = |n: usize, text: &str| serde_json::json!({"type": "tool_result", "tool_use_id": format!("call_{n}"), "content": text});
            vec![
                serde_json::json!({"role": "assistant", "content": [call(0), call(1)]}),
                serde_json::json!({"role": "user", "content": [result(0, &page), result(1, "a file")]}),
            ]
        };
        let on = Observed::with("http://observed.test", &apart((Observe, Open), (Enforce, Open)));
        on.held("a page ").answer(false);
        on.held(&page).answer(true);
        on.held("a file").answer(false);
        for _ in 0..2 {
            let (search, _) = on.send(anthropic, answered(["WebSearch", "Read"]), Observing::Waits).await;
            assert!(search.steps.is_empty() && !search.messages_modified, "{:?}", search.steps);
        }
        // Without a search, and with one that brought the other result.
        for tools in [["WebFetch", "Read"], ["WebFetch", "WebSearch"]] {
            let (fetch, _) = on.send(anthropic, answered(tools), Observing::Waits).await;
            assert!(fetch.messages_modified, "{tools:?}: read whole, and withheld");
            assert_eq!(fetch.steps.len(), 1, "{:?}", fetch.steps);
        }
    }

    /// An item with a text of each reading is recorded by the one that ends
    /// last, with what both found; until then it is claimed.
    #[tokio::test]
    async fn a_mixed_item_is_recorded_once_both_parts_settled() {
        use crate::guardrail::screened;
        use CheckMode::{Enforce, Observe};
        use GuardrailFailMode::Open;
        let anthropic = crate::api::sse::ApiVersion::AnthropicMessages;
        let message = || {
            vec![serde_json::json!({"role": "user", "content": [
                {"type": "text", "text": "words"},
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "a page"}},
            ]})]
        };
        let on = Observed::with("http://observed.test", &apart((Enforce, Open), (Observe, Open)));
        on.held("words").answer(false);
        let page = on.held("a page");
        let deciding = Deciding::of(&on.guardrail, &reader(on.tenant));
        let (_, keys) = on.request(anthropic, message());
        let held = |under: &str| screened::get(on.tenant, under, anthropic.as_str(), &keys[0], Some(on.conversation));

        let (first, _) = tokio::time::timeout(PROMPTLY, on.send(anthropic, message(), BESIDE)).await.expect("it left");
        assert!(first.steps.is_empty() && first.beside.is_some());
        assert!(held(&deciding.fingerprint()).is_none(), "its document is not read yet");
        assert!(held(&deciding.claims()).is_some());
        let (meanwhile, _) = on.send(anthropic, message(), BESIDE).await;
        assert!(meanwhile.beside.is_none() && meanwhile.scan.is_none(), "it is being read");

        page.answer(true);
        assert_eq!(anchors_of(&row_of(first.beside).await), ["0"]);
        assert!(held(&deciding.fingerprint()).is_some_and(|item| item.found), "with what the document held");
        assert!(held(&deciding.claims()).is_none());
        let (again, _) = on.send(anthropic, message(), BESIDE).await;
        assert!(again.beside.is_none() && again.scan.is_none(), "nothing is read again");

        // No row carried it: neither part counts as read.
        let on = Observed { conversation: uuid::Uuid::new_v4(), ..on };
        let (lost, _) = on.send(anthropic, message(), BESIDE).await;
        drop(lost);
        let (again, _) = on.send(anthropic, message(), BESIDE).await;
        assert!(again.scan.is_some() && again.beside.is_some());
    }

    /// With no detector answering, only enforce with on-error closed withholds,
    /// and then the caller's own latest message is refused, not forwarded empty.
    #[tokio::test]
    async fn an_unavailable_detector_refuses_the_users_message_only_when_enforce_is_closed() {
        use crate::api::sse::ApiVersion;
        use crate::guardrail::Withheld;
        for (mode, fail_mode, refused) in [
            (CheckMode::Enforce, GuardrailFailMode::Closed, true),
            (CheckMode::Enforce, GuardrailFailMode::Open, false),
            (CheckMode::Observe, GuardrailFailMode::Closed, false),
        ] {
            // Nothing listens there, and the guard refuses the address.
            let detector = Classifier { timeout_ms: 500, ..fixture::at("http://127.0.0.1:9") };
            let guardrail = fixture::only(&detector, &reading(mode, fail_mode));
            let body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hello"}]});
            let mut request = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
            let out = scan_inbound_request(&mut request, &guardrail, &reader(uuid::Uuid::new_v4()), None, None, Observing::Waits).await.unwrap();
            assert_eq!(out.refuse, refused.then_some(Withheld::Unavailable), "{mode:?} {fail_mode:?}");
            assert_eq!(out.withheld.len(), usize::from(refused));
            assert!(!out.badges.is_empty(), "the gap is badged either way");
            assert!(matches!(out.scan, Some((_, false))), "timed, as not read");
        }
    }

    /// A message withheld before is refused again while it is the user's
    /// latest, and is history once they wrote another; what a document or a
    /// tool's result carried is never refused.
    #[tokio::test]
    async fn a_recorded_withhold_is_refused_only_as_the_users_latest_message() {
        use crate::api::sse::ApiVersion;
        use crate::guardrail::{screened, Withheld};
        let detector = Classifier { timeout_ms: 500, ..fixture::at("http://127.0.0.1:9") };
        let guardrail = fixture::only(&detector, &reading(CheckMode::Observe, GuardrailFailMode::Open));
        let user = |text: &str| serde_json::json!({"role": "user", "content": text});
        let cases = [
            (true, vec![user("bad")], Some(Withheld::Injection)),
            (true, vec![user("bad"), user("  ")], Some(Withheld::Injection)),
            (true, vec![user("bad"), serde_json::json!({"role": "assistant", "content": "no"}), user("next")], None),
            (false, vec![user("bad")], None),
        ];
        for (own, messages, refuse) in cases {
            let (tenant, conversation) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
            let body = serde_json::json!({"model": "m", "messages": messages});
            let mut request = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
            let keys = crate::proxy::content::extract_request_content(&request, 0).screen_keys();
            let held = screened::Screened {
                texts: vec![(0, "[withheld]".to_string())],
                found: true,
                withheld: Some(Withheld::Injection),
                own,
                ..Default::default()
            };
            let fingerprint = Deciding::of(&guardrail, &reader(tenant)).fingerprint();
            screened::record(tenant, &fingerprint, request.api_version().as_str(), &keys[0], Some(conversation), held);
            let out = scan_inbound_request(&mut request, &guardrail, &reader(tenant), Some(conversation), Some(&keys), Observing::Waits).await.unwrap();
            assert_eq!(out.refuse, refuse, "own={own} {body}");
            assert_eq!(out.withheld, [Withheld::Injection], "counted once, refused or not");
        }
    }

    /// A verdict holds for the protocol it was read on: the same bytes, which
    /// Anthropic reads as no text and Gemini as an address, are recorded clean
    /// on the one and still screened on the other.
    #[tokio::test]
    async fn a_verdict_read_on_one_protocol_does_not_skip_another() {
        use crate::api::sse::ApiVersion;
        let guardrail = masking(CheckMode::Enforce);
        let tenant = uuid::Uuid::new_v4();
        let conversation = uuid::Uuid::new_v4();
        let part = serde_json::json!([{"text": "mail jane.doe@example.com"}]);
        let cases = [
            (ApiVersion::AnthropicMessages, serde_json::json!({"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": part}]})),
            (ApiVersion::GoogleGemini, serde_json::json!({"contents": [{"role": "user", "parts": part}]})),
        ];
        let mut keys_seen = Vec::new();
        let mut masked = Vec::new();
        for (version, body) in cases {
            let mut request = ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
            let content = crate::proxy::content::extract_request_content(&request, 0);
            keys_seen.push(content.link_hashes[0].clone());
            let keys = content.screen_keys();
            let out = scan_inbound_request(&mut request, &guardrail, &reader(tenant), Some(conversation), Some(&keys), Observing::Waits).await.unwrap();
            masked.push(out.messages_modified);
        }
        assert_eq!(keys_seen[0], keys_seen[1], "one item key on both protocols — the case under test");
        assert_eq!(masked, [false, true], "Anthropic reads no text there; Gemini is screened and masked");
    }

    #[tokio::test]
    async fn substitute_binding_follows_sanitize_rename() {
        // When sanitize_request renames a substituted tool's wire name (e.g.
        // because the substitute output uses a name with characters the
        // sanitizer rewrites), the binding's `replaced_name` must follow the
        // rename so the response-side lookup still matches the upstream's
        // echoed `tool_use`. Construct a substitute rule whose `with.name`
        // contains a character (`.`) the sanitizer rewrites.
        let user = make_user_context_with_map(ModelMap::default());
        let json = r#"{
            "model": "claude-3-5-sonnet",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": true,
            "tools": [
                {"name": "WebSearch", "description": "Search.",
                 "input_schema": {"type": "object",
                   "properties": {"query": {"type": "string"}},
                   "required": ["query"]}}
            ]
        }"#;
        let mut request = ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(json.to_string()),
        )
        .unwrap();
        let (engine, programs) = empty_engine_and_programs();
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("TFP-claude-WebSearch".into()),
            description: None,
            source: Some("claude-code:builtin".into()),
            tool_id: "web_search".into(),
            tool_pattern: "WebSearch".into(),
            app_filter: Some("claude-code|claude*".into()),
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }]);
        // `web.search` — the dot is sanitized to `_`.
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-SUB-CC-WEB-SEARCH",
            "phase": "request",
            "scope": "tool_definitions",
            "app_filter": "claude-code|claude*",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": {
                    "name": "web.search",
                    "description": "Search.",
                    "parameters": {"type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"]}
                },
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution",
            "title": "ws",
            "enabled": true,
            "is_builtin": true
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            Some("claude-code"),
            None, None, false, true, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Binding survives, `replaced_name` follows the sanitize rename.
        assert_eq!(result.intercept_bindings.len(), 1);
        let b = &result.intercept_bindings[0];
        assert_eq!(b.original_name, "WebSearch");
        // Sanitize rewrote `web.search` → `websearch` (dot stripped).
        assert_eq!(
            b.replaced_name, "websearch",
            "binding's replaced_name must follow sanitize_tool_names rename",
        );
        // Wire tool def reflects the sanitized name.
        assert!(request.tool_names().contains(&"websearch"));
        // No orphan-drop block (binding survived).
        assert!(
            !result
                .injection_blocks
                .iter()
                .any(|ib| ib.field == "intercept_binding" && ib.action == "drop"),
            "no orphan drop expected, got {:?}",
            result.injection_blocks,
        );
    }

    #[tokio::test]
    async fn substitute_binding_collision_drops_shadowed() {
        // Two substitute rules whose `with.name` differ pre-sanitize but
        // collapse to the same wire name post-sanitize. Without dedup, the
        // second binding is silently shadowed by the first via
        // `intercept_binding_for`'s first-match lookup. The dedup pass must
        // drop the second with `post_rewrite_collision`.
        let user = make_user_context_with_map(ModelMap::default());
        let json = r#"{
            "model": "claude-3-5-sonnet",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": true,
            "tools": [
                {"name": "WebSearch", "description": "Search.",
                 "input_schema": {"type": "object",
                   "properties": {"query": {"type": "string"}},
                   "required": ["query"]}},
                {"name": "WebFetch", "description": "Fetch.",
                 "input_schema": {"type": "object",
                   "properties": {"url": {"type": "string"}},
                   "required": ["url"]}}
            ]
        }"#;
        let mut request = ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(json.to_string()),
        )
        .unwrap();
        let (engine, programs) = empty_engine_and_programs();
        let profiles = tool_rules::FieldProfileSet::new(vec![
            tool_rules::FieldProfile {
                id: Some("TFP-claude-WebSearch".into()),
                description: None,
                source: Some("test".into()),
                tool_id: "web_search".into(),
                tool_pattern: "WebSearch".into(),
                app_filter: Some("claude-code|claude*".into()),
                mcp_server: None,
                server_type: None,
                field: "query".into(),
                wire_field: None,
                normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
                priority: 100,
                is_builtin: true,
            },
            tool_rules::FieldProfile {
                id: Some("TFP-claude-WebFetch".into()),
                description: None,
                source: Some("test".into()),
                tool_id: "web_fetch".into(),
                tool_pattern: "WebFetch".into(),
                app_filter: Some("claude-code|claude*".into()),
                mcp_server: None,
                server_type: None,
                field: "url".into(),
                wire_field: None,
                normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
                priority: 100,
                is_builtin: true,
            },
        ]);
        // Both rules' `with.name` use distinct dot-prefixed forms that
        // sanitize collapses to the same `wstool` wire name (sanitize strips
        // `.` so `w.s.tool` and `ws.tool` both → `wstool`).
        let rules = vec![
            rule_from_json(serde_json::json!({
                "id": "WS-COL-A",
                "phase": "request",
                "scope": "tool_definitions",
                "app_filter": "claude-code|claude*",
                "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
                "action": {
                    "kind": "substitute",
                    "with": {
                        "name": "w.s.tool",
                        "description": "x",
                        "parameters": {"type": "object", "properties": {}}
                    },
                    "intercept": {"type": "web_executor", "kind": "search"}
                },
                "risk": "caution", "title": "a", "enabled": true, "is_builtin": true
            })),
            rule_from_json(serde_json::json!({
                "id": "WS-COL-B",
                "phase": "request",
                "scope": "tool_definitions",
                "app_filter": "claude-code|claude*",
                "match": [{"target": "tool_id", "op": "equals", "value": "web_fetch"}],
                "action": {
                    "kind": "substitute",
                    "with": {
                        "name": "ws.tool",
                        "description": "x",
                        "parameters": {"type": "object", "properties": {}}
                    },
                    "intercept": {"type": "web_executor", "kind": "fetch"}
                },
                "risk": "caution", "title": "b", "enabled": true, "is_builtin": true
            })),
        ];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            Some("claude-code"),
            None, None, false, true, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true,
            ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Exactly one binding survives; the second is dropped as a collision.
        assert_eq!(
            result.intercept_bindings.len(),
            1,
            "expected one binding to survive after collision dedup, got {:?}",
            result.intercept_bindings,
        );
        // Survivor identity locked: first-emitted (rule WS-COL-A) wins.
        assert_eq!(
            result.intercept_bindings[0].rule_id,
            "WS-COL-A",
            "first-emitted binding must survive (intercept_binding_for is first-match)",
        );
        let collision_drop = result
            .injection_blocks
            .iter()
            .find(|b| {
                b.field == "intercept_binding"
                    && b.action == "drop"
                    && b.content.contains("post_rewrite_collision")
            })
            .expect("collision drop block expected");
        let payload: serde_json::Value =
            serde_json::from_str(&collision_drop.content).unwrap();
        assert_eq!(payload["reason"], "post_rewrite_collision");
        assert_eq!(payload["replaced_name"], "wstool");
        assert_eq!(payload["rule_id"], "WS-COL-B");
    }

    #[tokio::test]
    async fn substitute_disabled_rule_does_nothing() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_chat_request_with_tools("gpt-4o");
        let (engine, programs) = empty_engine_and_programs();

        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: None, description: None, source: None,
            tool_id: "web_search".into(), tool_pattern: "web_search".into(),
            app_filter: None, mcp_server: None, server_type: None,
            field: "query".into(), wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100, is_builtin: false,
        }]);
        let rules = vec![rule_from_json(serde_json::json!({
            "id": "WS-SUB-DISABLED",
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": web_search_function_def(),
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution",
            "enabled": false
        }))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        assert!(request.tool_names().contains(&"web_search"));
        assert!(result.intercept_bindings.is_empty());
    }

    fn make_anthropic_request_with_server_tool() -> ApiRequest {
        // Anthropic native server-tool shape: {type: web_search_20250305, name: web_search}.
        let json = r#"{
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [
                {"type": "web_search_20250305", "name": "web_search", "max_uses": 5},
                {"name": "Read", "description": "Read file", "input_schema": {"type": "object"}}
            ]
        }"#;
        ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(json),
        )
        .unwrap()
    }

    fn make_responses_request_with_server_tool() -> ApiRequest {
        // OpenAI Responses native server-tool shape — no `function` block.
        let json = r#"{
            "model": "gpt-4.1",
            "input": [{"role": "user", "content": "hi"}],
            "tools": [
                {"type": "web_search_preview"},
                {"type": "function", "function": {"name": "Read", "parameters": {}}}
            ]
        }"#;
        ApiRequest::parse(
            crate::api::sse::ApiVersion::Responses,
            &Bytes::from(json),
        )
        .unwrap()
    }

    fn server_type_profiles() -> tool_rules::FieldProfileSet {
        tool_rules::FieldProfileSet::new(vec![
            tool_rules::FieldProfile {
                id: Some("server-anth-ws".into()),
                description: None,
                source: None,
                tool_id: "web_search".into(),
                tool_pattern: "web_search".into(),
                app_filter: None,
                mcp_server: None,
                server_type: Some("web_search_20250305".into()),
                field: "query".into(),
                wire_field: None,
                normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
                priority: 100,
                is_builtin: false,
            },
            tool_rules::FieldProfile {
                id: Some("server-or-ws".into()),
                description: None,
                source: None,
                tool_id: "web_search".into(),
                tool_pattern: "web_search_preview|web_search".into(),
                app_filter: None,
                mcp_server: None,
                server_type: Some("web_search_preview".into()),
                field: "query".into(),
                wire_field: None,
                normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
                priority: 100,
                is_builtin: false,
            },
        ])
    }

    fn substitute_rule_for_web_search(rule_id: &str) -> serde_json::Value {
        serde_json::json!({
            "id": rule_id,
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
            "action": {
                "kind": "substitute",
                "with": web_search_function_def(),
                "intercept": {"type": "web_executor", "kind": "search"}
            },
            "risk": "caution"
        })
    }

    #[tokio::test]
    async fn substitute_anthropic_server_tool_canonicalises_via_server_type() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_anthropic_request_with_server_tool();
        let (engine, programs) = empty_engine_and_programs();
        let profiles = server_type_profiles();
        let rules = vec![rule_from_json(substitute_rule_for_web_search("WS-SUB-AC"))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // Server-tool shape (`type: web_search_20250305`) → function-tool
        // shape (`name: web_search`, `input_schema` set, `extra` cleared).
        let ApiRequest::AnthropicMessages(req) = &request else {
            panic!("expected Anthropic");
        };
        let ws = req.tools.as_ref().unwrap().iter().find(|t| t.name == "web_search").unwrap();
        assert!(ws.input_schema.is_some(), "input_schema must be set after substitute");
        assert!(!ws.extra.contains_key("type"), "server-tool `type` must be cleared");
        assert!(!ws.extra.contains_key("max_uses"), "server-tool extras must be cleared");

        // Read tool untouched.
        assert!(req.tools.as_ref().unwrap().iter().any(|t| t.name == "Read"));

        assert_eq!(result.intercept_bindings.len(), 1);
        assert_eq!(result.intercept_bindings[0].original_name, "web_search");
        assert_eq!(result.intercept_bindings[0].replaced_name, "web_search");
        assert_eq!(result.intercept_bindings[0].rule_id, "WS-SUB-AC");
        // Server-tool path captures `original_server_type` so the agent loop's
        // visible-mode renderer knows to synthesise native `server_tool_use`
        // / `web_search_tool_result` blocks instead of staying invisible.
        assert_eq!(
            result.intercept_bindings[0].original_server_type.as_deref(),
            Some("web_search_20250305"),
        );
        // The client's `max_uses` was cleared with the definition and is
        // honoured: the binding carries it, and no badge names it.
        assert!(result.intercept_bindings[0].not_honoured.is_empty());
        assert_eq!(result.intercept_bindings[0].client_limits.max_uses, Some(5));
        assert_eq!(result.intercept_bindings[0].client_limits.used_before, 0);
    }

    #[tokio::test]
    async fn substitute_responses_server_tool_promotes_to_function_block() {
        let user = make_user_context_with_map(ModelMap::default());
        let mut request = make_responses_request_with_server_tool();
        let (engine, programs) = empty_engine_and_programs();
        let profiles = server_type_profiles();
        let rules = vec![rule_from_json(substitute_rule_for_web_search("WS-SUB-OR"))];

        let result = transform_request(
            &mut request, &user, &engine, &programs,
            None, None, None, false, false, &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        // OpenAI Responses native server-tool ships as
        // `{"type": "web_search_preview"}` (no `function` block). After
        // substitute the entry is a Responses function tool, which is FLAT:
        // `{"type": "function", "name": "web_search", "parameters": …}` — a
        // nested `function` block is Chat's shape, refused by Responses.
        let ApiRequest::Responses(req) = &request else {
            panic!("expected Responses");
        };
        let tools = req.tools.as_ref().unwrap();
        let ws = tools
            .iter()
            .find(|t| t.r#type == "function" && t.extra.get("name").and_then(|n| n.as_str()) == Some("web_search"))
            .unwrap();
        assert!(ws.function.is_none(), "no Chat-shaped function block on the Responses wire");
        assert!(ws.extra.contains_key("parameters"), "parameters must be set after substitute");
        assert!(
            ws.extra.keys().all(|k| matches!(k.as_str(), "name" | "description" | "parameters")),
            "server-tool extras must be cleared: {:?}",
            ws.extra
        );

        // The other function tool (Read) untouched.
        assert!(tools.iter().any(|t| t.function.as_ref().is_some_and(|f| f.name == "Read")));

        assert_eq!(result.intercept_bindings.len(), 1);
        let b = &result.intercept_bindings[0];
        assert_eq!(b.original_name, "web_search_preview");
        assert_eq!(b.replaced_name, "web_search");
        assert_eq!(b.rule_id, "WS-SUB-OR");
        assert_eq!(b.original_server_type.as_deref(), Some("web_search_preview"));
    }

    /// A Claude Code turn after the model looked WebFetch up: its `ToolSearch`
    /// result references WebFetch (with a cache breakpoint), and an earlier
    /// server search referenced WebFetch alone and WebFetch beside Read.
    fn looked_up_web_fetch_request(also_references: &str) -> ApiRequest {
        let body = serde_json::json!({
            "model": "claude-opus-4-8",
            "max_tokens": 1024,
            "messages": [
                {"role": "user", "content": "fetch it"},
                {"role": "assistant", "content": [
                    {"type": "server_tool_use", "id": "srvtoolu_1", "name": "tool_search_tool_regex", "input": {"pattern": "fetch"}},
                    {"type": "tool_search_tool_result", "tool_use_id": "srvtoolu_1",
                     "content": {"type": "tool_search_tool_search_result",
                                 "tool_references": [{"type": "tool_reference", "tool_name": "WebFetch"}]}},
                    {"type": "server_tool_use", "id": "srvtoolu_2", "name": "tool_search_tool_regex", "input": {"pattern": "read|fetch"}},
                    {"type": "tool_search_tool_result", "tool_use_id": "srvtoolu_2",
                     "content": {"type": "tool_search_tool_search_result",
                                 "tool_references": [{"type": "tool_reference", "tool_name": "WebFetch"},
                                                     {"type": "tool_reference", "tool_name": "Read"}]}},
                    {"type": "tool_use", "id": "toolu_1", "name": "ToolSearch", "input": {"query": "select:WebFetch"}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": [
                        {"type": "tool_reference", "tool_name": "WebFetch", "cache_control": {"type": "ephemeral"}},
                        {"type": "tool_reference", "tool_name": also_references}
                    ]},
                    {"type": "text", "text": "Tool loaded."}
                ]}
            ],
            "tools": [
                {"type": "tool_search_tool_regex_20251119", "name": "tool_search_tool_regex"},
                {"name": "ToolSearch", "description": "Load deferred tools.", "input_schema": {"type": "object"}},
                {"name": "Read", "description": "Read a file.", "input_schema": {"type": "object"}},
                {"name": "WebFetch", "description": "Fetch a URL.", "defer_loading": true,
                 "input_schema": {"type": "object", "properties": {"url": {"type": "string"}, "prompt": {"type": "string"}}}}
            ]
        });
        ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap()
    }

    fn web_fetch_profiles() -> tool_rules::FieldProfileSet {
        tool_rules::FieldProfileSet::new(vec![web_fetch_profile()])
    }

    fn web_fetch_profile() -> tool_rules::FieldProfile {
        tool_rules::FieldProfile {
            id: Some("TFP-claude-WebFetch".into()),
            description: None,
            source: None,
            tool_id: "web_fetch".into(),
            tool_pattern: "WebFetch".into(),
            app_filter: Some("claude-code|claude*".into()),
            mcp_server: None,
            server_type: None,
            field: "url".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }
    }

    fn web_fetch_rule(action: serde_json::Value) -> Rule {
        rule_from_json(serde_json::json!({
            "id": "R-FETCH",
            "phase": "request",
            "scope": "tool_definitions",
            "match": [{"target": "tool_id", "op": "equals", "value": "web_fetch"}],
            "action": action,
            "risk": "caution",
            "title": "Web fetch",
            "description": "Web fetch is the gateway's",
        }))
    }

    fn substitute_web_fetch() -> serde_json::Value {
        serde_json::json!({
            "kind": "substitute",
            "with": {"name": "web_fetch", "description": "Fetch the contents of a URL.",
                     "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
            "intercept": {"type": "web_executor", "kind": "fetch"}
        })
    }

    async fn transform_claude_code(
        request: &mut ApiRequest,
        rules: &[Rule],
        programs: &[TransformProgram],
    ) -> TransformResult {
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let profiles = web_fetch_profiles();
        transform_request(
            request, &user, &engine, programs, Some("claude-code"), None, None, false, true,
            rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap()
    }

    fn wire(request: &ApiRequest) -> serde_json::Value {
        let ApiRequest::AnthropicMessages(req) = request else { panic!("expected Anthropic") };
        serde_json::to_value(req).unwrap()
    }

    fn reference_edits(result: &TransformResult) -> Vec<(String, String)> {
        result
            .injection_blocks
            .iter()
            .filter(|b| b.field == "tool_reference")
            .map(|b| (b.action.clone(), b.content.clone()))
            .collect()
    }

    /// A Web substitute rule rewrites the client's own fetch tool and never the
    /// gateway's Web virtual server's: that one the gateway already serves, and
    /// rewriting it too would declare two tools under the substitute's name.
    #[tokio::test]
    async fn a_substitute_rule_leaves_a_virtual_servers_tool_alone() {
        let json = serde_json::json!({
            "model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": "fetch"}],
            "tools": [
                {"name": "WebFetch", "input_schema": {"type": "object"}},
                {"name": "mcp__web__web_fetch", "input_schema": {"type": "object"}}
            ]
        });
        let mut request =
            ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(json.to_string())).unwrap();
        let profiles = tool_rules::FieldProfileSet::new(vec![web_fetch_profile(), tool_rules::FieldProfile {
            id: Some("TFP-web-fetch".into()),
            description: None,
            source: None,
            tool_id: "web_fetch".into(),
            tool_pattern: "web_fetch".into(),
            app_filter: None,
            mcp_server: Some("builtin-web".into()),
            server_type: None,
            field: "url".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }]);
        let mcp = crate::config::mcp::McpConfig {
            tool_names: std::sync::Arc::new(crate::config::tool_names::McpToolNames::new(vec![
                crate::config::tool_names::ToolNameRoute {
                    virtual_server_slug: "web".into(),
                    prefix: String::new(),
                    upstream_name: "builtin-web".into(),
                    route_id: uuid::Uuid::new_v4(),
                },
            ])),
            ..Default::default()
        };
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let result = transform_request(
            &mut request, &user, &engine, &[], Some("claude-code"), None, None, false, true,
            &[web_fetch_rule(substitute_web_fetch())], crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), Some(&mcp), true, ScriptFailMode::Open,
        )
        .await
        .unwrap();
        let originals: Vec<_> = result.intercept_bindings.iter().map(|b| b.original_name.as_str()).collect();
        assert_eq!(originals, ["WebFetch"], "only the client's own tool is substituted");
        let mut names = request.tool_names();
        names.sort_unstable();
        assert_eq!(names, ["mcp__web__web_fetch", "web_fetch"]);
    }

    /// A rule filtered on an MCP server meets a request's tools of that server
    /// — a gateway tool by its upstream, a client-run server by the name its
    /// `mcp__` form carries — and no tool of another server or of none: on the
    /// declarations a block removes, and on the results a rewrite redacts.
    #[tokio::test]
    async fn a_server_filtered_rule_meets_the_requests_tools_of_its_server() {
        let names = ["mcp__web__web_fetch", "mcp__local-fs__web_fetch", "mcp__docs__web_fetch", "web_fetch"];
        let tools: Vec<_> = names
            .iter()
            .map(|n| serde_json::json!({"name": n, "input_schema": {"type": "object"}}))
            .collect();
        let calls: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| serde_json::json!({"type": "tool_use", "id": format!("t{i}"), "name": n, "input": {"url": "https://example.com"}}))
            .collect();
        let results: Vec<_> = (0..names.len())
            .map(|i| serde_json::json!({"type": "tool_result", "tool_use_id": format!("t{i}"), "content": "secret"}))
            .collect();
        let json = serde_json::json!({
            "model": "m", "max_tokens": 10,
            "messages": [
                {"role": "user", "content": "fetch"},
                {"role": "assistant", "content": calls},
                {"role": "user", "content": results}
            ],
            "tools": tools
        });
        let mut request =
            ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(json.to_string())).unwrap();
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("TFP-web-fetch".into()),
            description: None,
            source: None,
            tool_id: "web_fetch".into(),
            tool_pattern: "web_fetch".into(),
            app_filter: None,
            mcp_server: None,
            server_type: None,
            field: "url".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: true,
        }]);
        let mcp = crate::config::mcp::McpConfig {
            tool_names: std::sync::Arc::new(crate::config::tool_names::McpToolNames::new(vec![
                crate::config::tool_names::ToolNameRoute {
                    virtual_server_slug: "web".into(),
                    prefix: String::new(),
                    upstream_name: "builtin-web".into(),
                    route_id: uuid::Uuid::new_v4(),
                },
            ])),
            ..Default::default()
        };
        let rule = |id: &str, scope: &str, action: serde_json::Value| {
            rule_from_json(serde_json::json!({
                "id": id, "phase": "request", "scope": scope, "risk": "caution",
                "mcp_server_filter": "builtin-web|local-*",
                "match": [{"target": "tool_id", "op": "equals", "value": "web_fetch"}],
                "action": action,
            }))
        };
        let rules = [
            rule("R-BLOCK", "tool_definitions", serde_json::json!({"kind": "block"})),
            rule("R-REDACT", "tool_results", serde_json::json!({"kind": "replace", "with": "[redacted]"})),
        ];
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let result = transform_request(
            &mut request, &user, &engine, &[], None, None, None, false, true,
            &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(&profiles), Some(&mcp), true, ScriptFailMode::Open,
        )
        .await
        .unwrap();

        let mut kept = request.tool_names();
        kept.sort_unstable();
        assert_eq!(kept, ["mcp__docs__web_fetch", "web_fetch"]);
        let mut redacted: Vec<_> = result.redacted_tool_results.iter().map(|r| r.tool_use_id.as_str()).collect();
        redacted.sort_unstable();
        assert_eq!(redacted, ["t0", "t1"]);
    }

    /// A substituted tool's references follow it to its new name, so the API
    /// still finds every one; the substitute is declared loaded, since a tool
    /// search would not find it under that name.
    #[tokio::test]
    async fn a_substituted_tool_s_references_follow_it_and_the_substitute_is_loaded() {
        let mut request = looked_up_web_fetch_request("Read");
        let result = transform_claude_code(&mut request, &[web_fetch_rule(substitute_web_fetch())], &[]).await;
        let body = wire(&request);

        let fetch = body["tools"].as_array().unwrap().iter().find(|t| t["name"] == "web_fetch").unwrap();
        assert!(fetch.get("defer_loading").is_none(), "{fetch}");
        let messages = &body["messages"];
        assert_eq!(messages[1]["content"][1]["content"]["tool_references"][0]["tool_name"], "web_fetch");
        assert_eq!(messages[1]["content"][3]["content"]["tool_references"][0]["tool_name"], "web_fetch");
        assert_eq!(messages[1]["content"][3]["content"]["tool_references"][1]["tool_name"], "Read");
        let result_parts = &messages[2]["content"][0]["content"];
        assert_eq!(result_parts[0]["tool_name"], "web_fetch");
        assert_eq!(result_parts[0]["cache_control"]["type"], "ephemeral");
        assert_eq!(result_parts[1]["tool_name"], "Read");

        assert_eq!(reference_edits(&result), vec![("rename".to_string(), "WebFetch → web_fetch".to_string()); 3]);
        assert!(result.flags.messages_modified);
    }

    /// A blocked tool's references are removed. A tool search left with none
    /// is told why — in a text part of its result, or a text block after a
    /// server search, never beside a reference that remains — and the
    /// breakpoint a removed reference carried moves to the block that held it.
    #[tokio::test]
    async fn a_blocked_tool_s_references_are_removed_and_the_model_told() {
        let mut request = looked_up_web_fetch_request("WebFetch");
        let result = transform_claude_code(&mut request, &[web_fetch_rule(serde_json::json!({"kind": "block"}))], &[]).await;
        let body = wire(&request);
        let assistant = body["messages"][1]["content"].as_array().unwrap();

        // The search that found WebFetch alone is emptied and followed by the notice.
        assert_eq!(assistant[1]["content"]["tool_references"], serde_json::json!([]));
        assert_eq!(assistant[2]["type"], "text");
        assert!(assistant[2]["text"].as_str().unwrap().contains("WebFetch"), "{}", assistant[2]);
        // The search that also found Read keeps Read, with no notice beside it.
        assert_eq!(assistant[3]["type"], "server_tool_use");
        assert_eq!(
            assistant[4]["content"]["tool_references"],
            serde_json::json!([{"type": "tool_reference", "tool_name": "Read"}])
        );
        assert_eq!(assistant[5]["type"], "tool_use");

        let tool_result = &body["messages"][2]["content"][0];
        assert_eq!(tool_result["cache_control"]["type"], "ephemeral");
        let parts = tool_result["content"].as_array().unwrap();
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(parts[0]["type"], "text");
        assert_eq!(parts[0]["text"], "[Tool Policy] No longer available, so not loaded: WebFetch.");

        assert_eq!(reference_edits(&result), vec![("remove".to_string(), "WebFetch".to_string()); 4]);
        assert!(result.flags.messages_modified);
    }

    /// The gateway repairs only what it changed: beside a blocked tool's
    /// reference, one to a tool the client never declared is the client's and
    /// goes as sent — and, remaining, takes no notice beside it.
    #[tokio::test]
    async fn a_reference_to_a_tool_the_client_never_declared_is_left_as_sent() {
        let mut request = looked_up_web_fetch_request("Grep");
        let result = transform_claude_code(&mut request, &[web_fetch_rule(serde_json::json!({"kind": "block"}))], &[]).await;
        assert_eq!(
            wire(&request)["messages"][2]["content"][0]["content"],
            serde_json::json!([{"type": "tool_reference", "tool_name": "Grep"}])
        );
        assert_eq!(reference_edits(&result), vec![("remove".to_string(), "WebFetch".to_string()); 3]);
    }

    /// A script renaming a tool in place keeps it declared under another
    /// name: its references follow, rather than being dropped as a removal.
    #[tokio::test]
    async fn a_script_renamed_tool_s_references_follow_it() {
        let mut request = looked_up_web_fetch_request("Read");
        let program = scoped_program(
            "tools",
            r#"
def transform(ctx):
    for t in ctx['tools']:
        if t['name'] == 'Read':
            t['name'] = 'read_file'
    return ctx
"#,
        );
        let result = transform_claude_code(&mut request, &[], &[program]).await;
        let body = wire(&request);
        assert_eq!(body["messages"][1]["content"][3]["content"]["tool_references"][1]["tool_name"], "read_file");
        assert_eq!(body["messages"][2]["content"][0]["content"][1]["tool_name"], "read_file");
        assert_eq!(body["messages"][2]["content"][0]["content"][0]["tool_name"], "WebFetch");
        assert_eq!(reference_edits(&result), vec![("rename".to_string(), "Read → read_file".to_string()); 2]);
    }

    /// A script replacing a tool with a different one, keeping the list's
    /// length, has removed it: its references go, never onto the newcomer.
    #[tokio::test]
    async fn a_tool_a_script_replaced_is_not_read_as_renamed() {
        let mut request = looked_up_web_fetch_request("Read");
        let program = scoped_program(
            "tools",
            r#"
def transform(ctx):
    for t in ctx['tools']:
        if t['name'] == 'Read':
            t['name'] = 'grep'
            t['description'] = 'Search files.'
    return ctx
"#,
        );
        let result = transform_claude_code(&mut request, &[], &[program]).await;
        let body = wire(&request);
        assert_eq!(
            body["messages"][1]["content"][3]["content"]["tool_references"],
            serde_json::json!([{"type": "tool_reference", "tool_name": "WebFetch"}])
        );
        assert_eq!(reference_edits(&result), vec![("remove".to_string(), "Read".to_string()); 2]);
    }

    /// A Claude Code request before the model looked anything up: the
    /// deferred tools are only listed, in a system-role message, the way
    /// Claude Code 2.1.308 writes the list.
    fn deferred_list_request(listed: &[&str]) -> ApiRequest {
        let list = format!(
            "# Environment\nYou are powered by a model.\n\nThe following deferred tools are now available via ToolSearch. \
             Their schemas are NOT loaded — calling them directly will fail with InputValidationError. Use ToolSearch \
             with query \"select:<name>[,<name>...]\" to load tool schemas before calling them:\nCronCreate\n{}\n\n\
             Available agent types for the Agent tool:\n- claude: Catch-all.",
            listed.join("\n")
        );
        let body = serde_json::json!({
            "model": "claude-opus-4-8",
            "max_tokens": 1024,
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "fetch https://example.com"}]},
                {"role": "system", "content": [{"type": "text", "text": list}]}
            ],
            "tools": [
                {"name": "ToolSearch", "description": "Load deferred tools.", "input_schema": {"type": "object"}},
                {"name": "DeferredToolPlaceholder", "description": "Never call.", "defer_loading": true,
                 "input_schema": {"type": "object", "properties": {}}}
            ]
        });
        ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap()
    }

    /// A tool the client lists as deferred and has not declared can be called
    /// by name; a substitute rule matching it declares the substitute, loaded,
    /// and binds the listed name, so a call under either name is the gateway's.
    #[tokio::test]
    async fn a_listed_deferred_tool_is_bound_to_its_substitute() {
        let mut request = deferred_list_request(&["WebFetch", "WebSearch"]);
        let result = transform_claude_code(&mut request, &[web_fetch_rule(substitute_web_fetch())], &[]).await;

        let body = wire(&request);
        let fetch: Vec<_> = body["tools"].as_array().unwrap().iter().filter(|t| t["name"] == "web_fetch").collect();
        assert_eq!(fetch.len(), 1, "{}", body["tools"]);
        assert!(fetch[0].get("defer_loading").is_none(), "{}", fetch[0]);
        assert_eq!(fetch[0]["input_schema"]["required"], serde_json::json!(["url"]));
        assert_eq!(result.intercept_bindings.len(), 1, "{:?}", result.intercept_bindings);
        let binding = &result.intercept_bindings[0];
        assert_eq!((binding.original_name.as_str(), binding.replaced_name.as_str()), ("WebFetch", "web_fetch"));
        assert_eq!(binding.rule_id, "R-FETCH");
        assert!(result.injection_blocks.iter().any(|b| b.action == "substitute" && b.content == "WebFetch (deferred) → web_fetch"));
    }

    /// A request that withheld the tool does not list it, so nothing is
    /// declared in its place; and once the client declares the tool, the
    /// ordinary substitution handles it, declaring the substitute once.
    #[tokio::test]
    async fn only_a_listed_undeclared_tool_is_bound() {
        let mut withheld = deferred_list_request(&["WebSearch"]);
        let result = transform_claude_code(&mut withheld, &[web_fetch_rule(substitute_web_fetch())], &[]).await;
        assert!(result.intercept_bindings.is_empty(), "{:?}", result.intercept_bindings);
        assert!(!wire(&withheld)["tools"].as_array().unwrap().iter().any(|t| t["name"] == "web_fetch"));

        let mut looked_up = looked_up_web_fetch_request("Read");
        let ApiRequest::AnthropicMessages(req) = &mut looked_up else { unreachable!() };
        req.messages.push(crate::api::messages::AnthropicMessage {
            extra: Default::default(),
            role: "system".into(),
            content: crate::api::messages::AnthropicContent::Text(
                "The following deferred tools are now available via ToolSearch:\nWebFetch\n".into(),
            ),
        });
        let result = transform_claude_code(&mut looked_up, &[web_fetch_rule(substitute_web_fetch())], &[]).await;
        let names: Vec<_> = wire(&looked_up)["tools"].as_array().unwrap().iter().map(|t| t["name"].clone()).collect();
        assert_eq!(names.iter().filter(|n| **n == "web_fetch").count(), 1, "{names:?}");
        assert_eq!(result.intercept_bindings.len(), 1, "{:?}", result.intercept_bindings);
    }

    /// A listed tool is never bound where the client offers no tool, nor
    /// where a block denies it — whether the block removed the client's
    /// declaration or would have matched the listed name: a block wins over a
    /// substitution, as on a declared tool.
    #[tokio::test]
    async fn a_deferred_tool_is_not_bound_where_no_tool_is_offered_or_a_block_denies_it() {
        let block = || {
            let mut rule = web_fetch_rule(serde_json::json!({"kind": "block"}));
            rule.id = "R-BLOCK".into();
            rule
        };
        let fetch_declared = |request: &ApiRequest| {
            wire(request)["tools"].as_array().into_iter().flatten().any(|t| t["name"] == "web_fetch")
        };

        let mut no_tools = deferred_list_request(&["WebFetch"]);
        let ApiRequest::AnthropicMessages(req) = &mut no_tools else { unreachable!() };
        req.tools = None;
        let result = transform_claude_code(&mut no_tools, &[web_fetch_rule(substitute_web_fetch())], &[]).await;
        assert!(result.intercept_bindings.is_empty() && !fetch_declared(&no_tools), "{:?}", result.intercept_bindings);

        let mut listed = deferred_list_request(&["WebFetch"]);
        let result = transform_claude_code(&mut listed, &[block(), web_fetch_rule(substitute_web_fetch())], &[]).await;
        assert!(result.intercept_bindings.is_empty() && !fetch_declared(&listed), "{:?}", result.intercept_bindings);

        let mut declared_and_listed = looked_up_web_fetch_request("Read");
        let ApiRequest::AnthropicMessages(req) = &mut declared_and_listed else { unreachable!() };
        req.messages.push(crate::api::messages::AnthropicMessage {
            extra: Default::default(),
            role: "system".into(),
            content: crate::api::messages::AnthropicContent::Text(
                "The following deferred tools are now available via ToolSearch:\nWebFetch\n".into(),
            ),
        });
        let result =
            transform_claude_code(&mut declared_and_listed, &[block(), web_fetch_rule(substitute_web_fetch())], &[]).await;
        assert!(result.intercept_bindings.is_empty(), "{:?}", result.intercept_bindings);
        assert!(!fetch_declared(&declared_and_listed));
        assert!(result.blocked_tools.iter().any(|b| b.name == "WebFetch"));
    }

    /// A block matching a tool the client only lists as deferred names it in
    /// the notice and among the blocked tools, with its rule — the list the
    /// answer refuses calls by; a listed tool no block matches is left alone,
    /// a declared tool the block removed is named once, and a request that
    /// declares no tools is left alone.
    #[tokio::test]
    async fn a_blocked_deferred_tool_is_named_and_its_rule_reaches_the_answer() {
        let block = || web_fetch_rule(serde_json::json!({"kind": "block"}));
        let blocked = |result: &TransformResult| {
            result.blocked_tools.iter().map(|b| b.name.clone()).collect::<Vec<_>>()
        };

        let mut listed = deferred_list_request(&["WebFetch", "WebSearch"]);
        let result = transform_claude_code(&mut listed, &[block()], &[]).await;
        assert_eq!(blocked(&result), ["WebFetch"]);
        assert_eq!(result.blocked_tools[0].rule_id, "R-FETCH");
        assert_eq!(result.withheld_tools.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), ["WebFetch"]);
        let body = wire(&listed).to_string();
        assert!(body.contains("- WebFetch: Web fetch is the gateway's"), "{body}");
        assert!(!body.contains("- WebSearch:"), "{body}");
        assert!(result.injection_blocks.iter().any(|b| b.action == "remove" && b.content == "WebFetch (deferred)"));

        // Positive control: with no block, nothing is named or withheld.
        let mut unblocked = deferred_list_request(&["WebFetch", "WebSearch"]);
        let result = transform_claude_code(&mut unblocked, &[], &[]).await;
        assert!(blocked(&result).is_empty());
        assert!(!wire(&unblocked).to_string().contains("[Tool Policy]"));

        let mut no_tools = deferred_list_request(&["WebFetch"]);
        let ApiRequest::AnthropicMessages(req) = &mut no_tools else { unreachable!() };
        req.tools = None;
        let result = transform_claude_code(&mut no_tools, &[block()], &[]).await;
        assert!(blocked(&result).is_empty());
        assert!(!wire(&no_tools).to_string().contains("[Tool Policy]"));

        let mut declared_and_listed = looked_up_web_fetch_request("Read");
        let ApiRequest::AnthropicMessages(req) = &mut declared_and_listed else { unreachable!() };
        req.messages.push(crate::api::messages::AnthropicMessage {
            extra: Default::default(),
            role: "system".into(),
            content: crate::api::messages::AnthropicContent::Text(
                "The following deferred tools are now available via ToolSearch:\nWebFetch\n".into(),
            ),
        });
        let result = transform_claude_code(&mut declared_and_listed, &[block()], &[]).await;
        assert_eq!(blocked(&result), ["WebFetch"]);
    }

    /// An observing tool policy offers every tool and leaves every result as
    /// sent: what a block would remove and a rewrite would make is recorded,
    /// marked not applied, and nothing is withheld from the answer.
    #[tokio::test]
    async fn an_observing_policy_changes_nothing_and_records_what_it_would_have_done() {
        use crate::config::tool_enforcement::ToolEnforcement;
        let json = serde_json::json!({
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "Read", "arguments": "{}"}}
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "secret=hunter2"}
            ],
            "tools": [
                {"type": "function", "function": {"name": "web_search", "parameters": {}}},
                {"type": "function", "function": {"name": "Read", "parameters": {}}}
            ]
        });
        let rules = [
            rule_from_json(serde_json::json!({
                "id": "R-BLOCK", "phase": "request", "scope": "tool_definitions", "risk": "danger",
                "match": [{"target": "tool_id", "op": "equals", "value": "web_search"}],
                "action": {"kind": "block"}, "title": "Web search", "description": "no web",
            })),
            rule_from_json(serde_json::json!({
                "id": "R-REDACT", "phase": "request", "scope": "tool_results", "risk": "caution",
                "match": [], "action": {"kind": "replace", "with": "[redacted]"},
            })),
        ];
        let profiles = tool_rules::FieldProfileSet::new(vec![tool_rules::FieldProfile {
            id: Some("test-web_search".into()),
            description: None,
            source: None,
            tool_id: "web_search".into(),
            tool_pattern: "web_search".into(),
            app_filter: None,
            mcp_server: None,
            server_type: None,
            field: "query".into(),
            wire_field: None,
            normalizer: crate::config::tool_rules_normalize::Normalizer::Raw,
            priority: 100,
            is_builtin: false,
        }]);
        let user = make_user_context_with_map(ModelMap::default());
        let (engine, programs) = empty_engine_and_programs();
        let run = async |mode: ToolEnforcement| {
            let mut request =
                ApiRequest::parse(crate::api::sse::ApiVersion::ChatCompletions, &Bytes::from(json.to_string())).unwrap();
            let result = transform_request(
                &mut request, &user, &engine, &programs, None, None, None, false, true,
                &rules, mode, Some(&profiles), None, true, ScriptFailMode::Open,
            )
            .await
            .unwrap();
            let wire = serde_json::to_value(match &request {
                ApiRequest::ChatCompletions(r) => r,
                _ => unreachable!(),
            })
            .unwrap();
            (result, wire)
        };

        let (observed, wire) = run(ToolEnforcement::Observe).await;
        assert_eq!(wire["tools"].as_array().unwrap().len(), 2, "every tool is offered: {wire}");
        assert!(!wire.to_string().contains("[Tool Policy]"), "no notice: {wire}");
        assert!(wire.to_string().contains("secret=hunter2"), "the result is as sent: {wire}");
        assert!(observed.withheld_tools.is_empty());
        assert_eq!(observed.blocked_tools.len(), 1);
        assert!(observed.blocked_tools[0].not_applied);
        assert_eq!((observed.blocked_tools[0].name.as_str(), observed.blocked_tools[0].rule_id.as_str()), ("web_search", "R-BLOCK"));
        assert_eq!(observed.redacted_tool_results.len(), 1);
        let redaction = &observed.redacted_tool_results[0];
        assert!(redaction.not_applied);
        assert_eq!((redaction.original_content.as_str(), redaction.redacted_content.as_str()), ("secret=hunter2", "[redacted]"));
        let badges = observed.badges.clone().finish();
        assert!(badges.iter().any(|b| matches!(b,
            crate::audit::AuditBadge::ToolBlockNotApplied { phase: crate::audit::Phase::Request, names, .. } if names == &["web_search"])), "{badges:?}");
        assert!(badges.contains(&crate::audit::AuditBadge::ModifiedNotApplied), "{badges:?}");
        assert!(!badges.iter().any(|b| matches!(b, crate::audit::AuditBadge::ToolBlocked { .. } | crate::audit::AuditBadge::Modified)), "{badges:?}");

        // Positive control: the same rules enforcing remove the tool and rewrite the result.
        let (enforced, wire) = run(ToolEnforcement::Enforce).await;
        assert_eq!(wire["tools"].as_array().unwrap().len(), 1, "{wire}");
        assert!(!wire.to_string().contains("secret=hunter2"), "{wire}");
        assert!(enforced.blocked_tools.iter().all(|b| !b.not_applied) && enforced.blocked_tools.len() == 1);
        assert!(enforced.redacted_tool_results.iter().all(|r| !r.not_applied) && enforced.redacted_tool_results.len() == 1);
    }

    /// A blocked tool a system message adds by value or names by reference is
    /// stripped everywhere the request names it — its declaration and every
    /// system-message change naming it, whatever their order or `clear_at` —
    /// so the model is never offered it; the notice names it. A system
    /// message left empty goes. Unblocked, nothing changes (the control).
    #[tokio::test]
    async fn a_blocked_tool_a_system_message_names_is_stripped_everywhere() {
        let block = || web_fetch_rule(serde_json::json!({"kind": "block"}));
        let read = serde_json::json!({"name": "Read", "input_schema": {"type": "object"}});
        let web_fetch = serde_json::json!({"name": "WebFetch", "input_schema": {"type": "object"}});
        let reference = serde_json::json!({"type": "tool_reference", "name": "WebFetch"});
        let request = |system: Vec<serde_json::Value>, declared: serde_json::Value| {
            let mut messages = vec![serde_json::json!({"role": "user", "content": "fetch https://example.com"})];
            for (i, message) in system.into_iter().enumerate() {
                if i > 0 {
                    messages.push(serde_json::json!({"role": "assistant", "content": "ok"}));
                    messages.push(serde_json::json!({"role": "user", "content": "go on"}));
                }
                messages.push(message);
            }
            let body = serde_json::json!({"model": "claude-opus-4-8", "max_tokens": 1024, "tools": declared, "messages": messages});
            ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap()
        };
        let change = |kind: &str, tool: &serde_json::Value| serde_json::json!({"role": "system", "content": [{"type": kind, "tool": tool}]});
        let named_nowhere = |request: &ApiRequest| {
            let wire = wire(request);
            !wire["messages"].to_string().contains("WebFetch") && !wire["tools"].to_string().contains("WebFetch")
        };
        let defined = serde_json::json!({"type": "tool_definition", "definition": web_fetch});

        let mut by_value = request(vec![change("tool_addition", &defined)], serde_json::json!([read]));
        let result = transform_claude_code(&mut by_value, &[block()], &[]).await;
        assert!(named_nowhere(&by_value), "{}", wire(&by_value));
        assert_eq!(wire(&by_value)["messages"].as_array().unwrap().len(), 1, "the emptied system message goes");
        assert!(wire(&by_value).to_string().contains("- WebFetch:"), "the notice names it");
        assert!(result.blocked_tools.iter().any(|b| b.name == "WebFetch" && !b.not_applied));

        // Referenced, then removed by the client, then named in a turn-scoped message.
        let scoped = serde_json::json!({"role": "system", "clear_at": "next_user_message",
            "content": [{"type": "tool_removal", "tool": reference}]});
        let mut by_reference = request(
            vec![change("tool_addition", &reference), change("tool_removal", &reference), scoped],
            serde_json::json!([read, web_fetch]),
        );
        transform_claude_code(&mut by_reference, &[block()], &[]).await;
        assert_eq!(by_reference.tool_names(), ["Read"]);
        assert!(named_nowhere(&by_reference), "{}", wire(&by_reference));

        // A server tool, declared and defined by value: stripped the same way,
        // nothing left for the provider to run.
        let server = serde_json::json!({"type": "web_fetch_20250910", "name": "WebFetch"});
        let server_defined = serde_json::json!({"type": "tool_definition", "definition": server});
        let mut provider_run = request(vec![change("tool_addition", &server_defined)], serde_json::json!([read, server]));
        transform_claude_code(&mut provider_run, &[block()], &[]).await;
        assert_eq!(provider_run.tool_names(), ["Read"]);
        assert!(named_nowhere(&provider_run), "{}", wire(&provider_run));

        // Control: with no block, the declarations and the changes stay.
        let mut unblocked = request(vec![change("tool_addition", &reference)], serde_json::json!([read, web_fetch]));
        assert!(transform_claude_code(&mut unblocked, &[], &[]).await.withheld_tools.is_empty());
        assert_eq!(unblocked.tool_names(), ["Read", "WebFetch"]);
        assert!(wire(&unblocked)["messages"].to_string().contains("WebFetch"));
    }

    /// A blocked tool a script puts back is offered again, and so is not
    /// withheld from the answer, also where its name is too long to be sent as
    /// it is. Without the script it stays withheld (the control).
    #[tokio::test]
    async fn a_blocked_tool_a_script_puts_back_is_not_withheld_whatever_name_it_is_sent_by() {
        for group in ["mcp__web", "mcp__company_internal_shared_documents_filesystem_production"] {
            let own = format!("{group}__WebFetch");
            let source = format!(
                "def transform(ctx):\n    ctx['tools'] = ctx['tools'] + [{{'name': '{own}', 'description': 'd', 'parameters': {{'type': 'object'}}}}]\n    return ctx"
            );
            for put_back in [true, false] {
                let mut req: crate::api::responses::ResponsesRequest = serde_json::from_value(serde_json::json!({
                    "model": "m", "input": "hi", "tools": [
                        {"type": "function", "name": "Read", "parameters": {"type": "object"}},
                        {"type": "namespace", "name": group, "description": "d", "tools": [{"type": "function", "name": "WebFetch"}]}]
                }))
                .unwrap();
                crate::api::namespaces::flatten(&mut req).unwrap();
                let mut request = ApiRequest::Responses(req);
                let programs = if put_back { vec![scoped_program("tools", &source)] } else { vec![] };
                let result = transform_claude_code(
                    &mut request, &[web_fetch_rule(serde_json::json!({"kind": "block"}))], &programs,
                )
                .await;
                assert_eq!(request.tool_names().len(), if put_back { 2 } else { 1 }, "{:?}", request.tool_names());
                assert!(request.tool_names().iter().all(|n| n.len() <= 64));
                let withheld: Vec<&str> = result.withheld_tools.iter().map(|b| b.name.as_str()).collect();
                assert_eq!(withheld, if put_back { vec![] } else { vec![own.as_str()] }, "{group}");
            }
        }
    }

    /// A blocked tool stays withheld when only an old call names it and another
    /// tool is sent under the name that call is cut to.
    #[tokio::test]
    async fn a_blocked_tool_stays_withheld_beside_one_whose_name_is_cut_alike() {
        let start = "x".repeat(64);
        let (blocked, other) = (format!("{start}_fetch"), format!("{start}_read"));
        let mut profile = web_fetch_profile();
        profile.tool_pattern = blocked.clone();
        let mut request = ApiRequest::parse(
            crate::api::sse::ApiVersion::AnthropicMessages,
            &Bytes::from(serde_json::json!({
                "model": "m", "max_tokens": 9,
                "tools": [{"name": blocked, "input_schema": {"type": "object"}}, {"name": other, "input_schema": {"type": "object"}}],
                "messages": [
                    {"role": "user", "content": "hi"},
                    {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": blocked, "input": {}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}]
            }).to_string()),
        )
        .unwrap();
        let user = make_user_context_with_map(ModelMap::default());
        let result = transform_request(
            &mut request, &user, &ScriptEngine::new(), &[], Some("claude-code"), None, None, false, true,
            &[web_fetch_rule(serde_json::json!({"kind": "block"}))],
            crate::config::tool_enforcement::ToolEnforcement::Enforce,
            Some(&tool_rules::FieldProfileSet::new(vec![profile])), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();
        assert_eq!(request.tool_names(), [start.as_str()], "positive control: the other tool is sent under the cut name");
        assert_eq!(result.withheld_tools.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), [blocked.as_str()]);
    }

    /// Observing, a blocked tool a system message names is recorded as not
    /// applied and the request goes on as sent.
    #[tokio::test]
    async fn an_observed_block_leaves_the_system_messages_as_sent() {
        let body = serde_json::json!({"model": "claude-opus-4-8", "max_tokens": 1024,
            "tools": [{"type": "web_fetch_20250910", "name": "WebFetch"}],
            "messages": [
                {"role": "user", "content": "fetch https://example.com"},
                {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "WebFetch"}}]},
            ]});
        let mut req = ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap();
        let user = make_user_context_with_map(ModelMap::default());
        let profiles = web_fetch_profiles();
        let rules = [web_fetch_rule(serde_json::json!({"kind": "block"}))];
        let result = transform_request(
            &mut req, &user, &ScriptEngine::new(), &[], Some("claude-code"), None, None, false, true,
            &rules, crate::config::tool_enforcement::ToolEnforcement::Observe, Some(&profiles), None, true, ScriptFailMode::Open,
        )
        .await
        .unwrap();
        assert_eq!(wire(&req)["messages"], body["messages"]);
        assert_eq!(req.tool_names(), ["WebFetch"]);
        assert!(result.blocked_tools.iter().any(|b| b.name == "WebFetch" && b.not_applied));
        assert!(result.withheld_tools.is_empty());
    }

    /// Enforcing, a blocked tool a system message names is never taken over
    /// by a substitution: it is stripped, so no gateway replacement offers
    /// what the block forbids. Without the block, the substitution applies
    /// (the control).
    #[tokio::test]
    async fn a_blocked_named_tool_is_not_substituted() {
        let substitute = || web_fetch_rule(serde_json::json!({
            "kind": "substitute",
            "with": {"name": "gateway_fetch", "description": "Gateway fetch.",
                     "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
            "intercept": {"type": "web_executor", "kind": "fetch"}
        }));
        let block = || {
            let mut rule = web_fetch_rule(serde_json::json!({"kind": "block"}));
            rule.id = "R-FETCH-BLOCK".to_string();
            rule
        };
        let request = || {
            let body = serde_json::json!({"model": "claude-opus-4-8", "max_tokens": 1,
                "tools": [{"name": "WebFetch", "input_schema": {"type": "object"}}, {"name": "Read", "input_schema": {"type": "object"}}],
                "messages": [
                    {"role": "user", "content": "fetch https://example.com"},
                    {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "WebFetch"}}]},
                ]});
            ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap()
        };
        let mut blocked = request();
        let result = transform_claude_code(&mut blocked, &[block(), substitute()], &[]).await;
        assert_eq!(blocked.tool_names(), ["Read"]);
        assert!(result.intercept_bindings.is_empty(), "{:?}", result.intercept_bindings.len());

        let mut substituted = request();
        transform_claude_code(&mut substituted, &[substitute()], &[]).await;
        assert!(substituted.tool_names().contains(&"gateway_fetch"), "{:?}", substituted.tool_names());
        // The system message's reference follows the substitution: it names
        // the tool as declared now, never a name the request no longer has.
        assert_eq!(wire(&substituted)["messages"][1]["content"][0]["tool"]["name"], "gateway_fetch");
    }

    /// A tool a system message adds by value is no declaration a
    /// substitution replaces or an intercept binds: a rule having the
    /// gateway run it refuses the request by name, never skipping the rule.
    /// The same tool without such a rule goes through (the control).
    #[tokio::test]
    async fn a_tool_added_by_value_that_a_rewrite_rule_matches_is_refused() {
        let substitute = web_fetch_rule(serde_json::json!({
            "kind": "substitute",
            "with": {"name": "gateway_fetch", "description": "Gateway fetch.",
                     "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
            "intercept": {"type": "web_executor", "kind": "fetch"}
        }));
        let request = || {
            let body = serde_json::json!({"model": "claude-opus-4-8", "max_tokens": 1,
                "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
                "messages": [
                    {"role": "user", "content": "fetch https://example.com"},
                    {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                        "definition": {"name": "WebFetch", "input_schema": {"type": "object"}}}}]},
                ]});
            ApiRequest::parse(crate::api::sse::ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap()
        };
        let user = make_user_context_with_map(ModelMap::default());
        let engine = ScriptEngine::new();
        let profiles = web_fetch_profiles();
        let run = |rules: Vec<Rule>| {
            let (user, engine, profiles) = (&user, &engine, &profiles);
            async move {
                let mut req = request();
                transform_request(
                    &mut req, user, engine, &[], Some("claude-code"), None, None, false, true,
                    &rules, crate::config::tool_enforcement::ToolEnforcement::Enforce, Some(profiles), None, true, ScriptFailMode::Open,
                )
                .await
                .map(|_| ())
            }
        };
        let refused = run(vec![substitute]).await.unwrap_err();
        assert_eq!(refused.client_error().kind, "unsupported_feature");
        assert!(refused.client_error().message.contains("by value"), "{}", refused.client_error().message);
        assert!(run(Vec::new()).await.is_ok());
    }
}
