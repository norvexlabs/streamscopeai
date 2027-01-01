//! Tool risk rule matching, classification, and replacement.
//!
//! Stage C: rules pivot on `tool_id` (logical identifier resolved from a
//! per-(tool_name, app_id|mcp_server) profile registry), not on tool-name
//! globs. Profiles map raw tool names to canonical concepts (`shell_exec`,
//! `read_file`, `db_query`) and translate per-client argument names
//! (`target_file`, `filePath`, `absolute_path`, `fname`) to a single
//! canonical key (`path`) so one rule covers every client of the same tool.
//!
//! Phase × Scope × Action matrix (anything else rejected by `validate()`), walked cell
//! by cell and locked by `the_phase_scope_action_matrix_is_the_documented_one`:
//!
//! | phase    | scope               | actions                                                              |
//! |----------|---------------------|----------------------------------------------------------------------|
//! | request  | tool_definitions    | classify, block, substitute, intercept_only                          |
//! | request  | tool_results        | classify, replace                                                    |
//! | response | tool_calls          | classify, block, replace                                             |
//! | request  | resource_reads      | classify, block, replace                                             |
//! | response | resource_reads     | classify, replace                                                    |
//! | request  | prompt_invocations  | classify, block, replace                                             |
//! | request  | agent_calls         | classify, block, replace                                             |
//! | response | agent_calls         | classify, replace                                                    |
//!
//! `substitute` / `intercept_only` are tool-definition rewrite actions. `substitute` + `intercept_only` carry an `InterceptKind`
//! that binds a response-side handler (today: `WebExecutor`).
//! `substitute` and `intercept_only` evaluation runs at the request-phase
//! tool_definition step in `crate::pipeline::request::transform_request`,
//! emits a `Vec<InterceptBinding>` on `TransformResult`, and (for
//! `substitute`) wholesale-rewrites the matched tool definition via
//! `ApiRequest::substitute_tools` before forwarding upstream. The
//! response-side accumulator + agent-loop consume the bindings.
//!
//! Targets per scope (everything else rejected by `validate()`):
//!
//! `command` (each command a `shell` field runs, one line per command, its
//! program without a folder: [`crate::config::shell_commands::commands_run`]) is allowed where `argv` is.
//!
//! | scope               | tool_id | any_arg | arg.<f> | argv | content | resource_id | uri | prompt_id | data |
//! |---------------------|---------|---------|---------|------|---------|-------------|-----|-----------|------|
//! | tool_definitions    |    ✓    |         |         |      |         |             |     |           |      |
//! | tool_results        |    ✓    |    ✓    |   ✓     |  ✓   |    ✓    |             |     |           |      |
//! | tool_calls          |    ✓    |    ✓    |   ✓     |  ✓   |         |             |     |           |      |
//! | resource_reads      |         |         |   ✓     |      |    ✓    |     ✓       |  ✓  |           |      |
//! | prompt_invocations  |         |         |   ✓     |      |         |             |     |     ✓     |      |
//! | agent_calls         |         |         |         |      |    ✓    |             |     |           |  ✓   |
//!
//! Walked cell by cell — every scope against the whole target vocabulary, not only its
//! own row — locked by `the_scope_target_matrix_is_the_documented_one`.
//!
//! `argv` is the token list of the tool's `shell`-normalised arguments —
//! `argv` matches any token, `argv[<n>]` the token at that position. Position
//! is read per *command*, not per string: a chained `echo hi; sudo rm -rf /`
//! offers `echo`, `sudo` and `rm` at position 0, so a rule naming the command
//! cannot be dodged by prefixing another one or a wrapper. Only fields a
//! profile registered as `shell` are read; a tool with none resolves to
//! nothing, exactly like `any_arg`.
//!
//! An A2A agent call names no tool and carries no arguments — the wire has a
//! message, not an invocation — so `agent_calls` pivots on the **agent**
//! (`a2a_agent_filter`) plus the message's own content: `content` is the joined
//! text of its parts, `data` the JSON of its structured parts.
//!
//! `any_arg` is the escape hatch for a tool with no profile: it resolves to
//! every canonical argument the profile registry can reach, joined, so one
//! condition scans across fields. It is deliberately the coarse option —
//! `arg.<canonical>` names a single field and is what a rule should use
//! whenever a profile registers one.
//!
//! Operators (`op` field on each condition):
//!  - `equals` — exact string match (case-sensitive); value is `string`. Valid on the canonical-id targets and on `argv` / `argv[<n>]`, both of which resolve to a whole token rather than free text.
//!  - `in` — value list match (case-sensitive); value is `[string]`. Same targets as `equals`.
//!  - `glob` — pipe-separated case-insensitive globs (`*read*|...`).
//!  - `contains_any` — substring scan (case-insensitive); value is `[string]`. False-positive prone — `"reboot"` matches `"rebooted"`. Use `contains_word_any` when you want token-level matches.
//!  - `contains_word_any` — substring scan anchored on `[^\w]` word boundaries (case-insensitive); value is `[string]`. `"reboot"` matches `"please reboot now"` but not `"rebooted"`. Same false-positive caveats as `contains_any` for obfuscation (whitespace tricks, percent-encoding) — rely on the per-tool normaliser pass for canonicalisation.
//!  - `regex` — full regex; value is `string`.

use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

// ─── Wire types ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    ToolDefinitions,
    ToolResults,
    ToolCalls,
    /// MCP `resources/read` (and the response carrying the resource
    /// content). Targets: `resource_id` (canonical), `uri` (raw), `arg.<f>`
    /// (request only), `content` (response only).
    ResourceReads,
    /// MCP `prompts/get`. Targets: `prompt_id` (canonical),
    /// `arg.<f>` (templated parameters supplied to the prompt).
    PromptInvocations,
    /// A2A `SendMessage` / `SendStreamingMessage` — one agent invoking another.
    /// The request phase screens the message the caller sends; the response
    /// phase screens the remote agent's reply (its message text plus the text
    /// of any artifacts it produced). Targets: `content`, `data`.
    AgentCalls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Glob,
    ContainsAny,
    /// Substring scan anchored on `[^\w]` word boundaries (case-insensitive).
    /// `"kill"` matches `"sudo kill -9"` but not `"killed"`. Use this in
    /// preference to `contains_any` when matching command/SQL keywords against
    /// free text — `contains_any` will fire on `"rebooted"` for needle `"reboot"`.
    ContainsWordAny,
    Regex,
    /// Exact string match (case-sensitive). Reserved for `target: tool_id`.
    Equals,
    /// Membership in a list of strings (case-sensitive). Reserved for
    /// `target: tool_id`. Value must be a non-empty array of strings.
    In,
    /// Run a named detector from [`crate::config::tool_rules_detectors`]
    /// against the target — for shapes (a reverse shell, an instance-metadata
    /// request, a destructive SQL statement) that no single maintainable
    /// pattern expresses. Value is the detector name; an unknown one is
    /// rejected at write time.
    Detector,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MatchCondition {
    pub target: String,
    pub op: Op,
    /// String for `glob` / `regex` / `equals`; array of strings for
    /// `contains_any` / `contains_word_any` / `in`.
    #[schema(value_type = Object)]
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleAction {
    /// Annotate the matched item with `risk` + rule id; no mutation.
    Classify,
    /// Drop the matched item (definition removed from request, tool_call/result suppressed elsewhere).
    Block,
    /// Run the matched tool call only once the person using the client has
    /// approved it. The MCP gateway asks, so it holds for a tool the gateway
    /// serves; any other tool call it matches is blocked. Valid only on
    /// `Response × ToolCalls`.
    Ask,
    /// Rewrite the scoped content. With `regex`: per-match capture-aware rewrite (`with` may use $1..).
    /// Without `regex`: wholesale replace with `with`. With `drop: true`: rewrite to "" (drop wins
    /// over `regex`/`with` when combined). `with` defaults to "[redacted]".
    Replace {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        with: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        drop: bool,
    },
    /// Replace the matched tool definition wholesale and bind an intercept
    /// handler that fires on response-side `tool_use` echoes for the new
    /// name. The load-bearing primitive for cross-protocol web-search /
    /// web-fetch substitution. Valid only on `Request × ToolDefinitions`.
    Substitute {
        with: ToolDefValue,
        intercept: InterceptKind,
    },
    /// Bind an intercept handler against the matched tool's name without
    /// rewriting the definition — the upstream sees the tool unchanged but
    /// any `tool_use` for it is routed through the intercept handler.
    /// Valid only on `Request × ToolDefinitions`.
    InterceptOnly {
        handler: InterceptKind,
    },
}

/// Tool definition payload carried by `Substitute`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ToolDefValue {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema 2020-12 input schema for the tool's arguments.
    #[schema(value_type = Object)]
    pub parameters: Value,
}

/// Response-side handler bound by `Substitute` / `InterceptOnly`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InterceptKind {
    /// Run the call on the built-in Web service (`/mcp/web`'s search or
    /// fetch), inside the substitution agent loop.
    WebExecutor {
        kind: WebInterceptKind,
    },
}

impl InterceptKind {
    /// The tool of the gateway's own MCP server that runs a call bound to
    /// this handler: `(server, tool)`, as `/mcp/web` names it — the reading
    /// under which that server's rules decide the call.
    pub fn served_tool(&self) -> (&'static str, &'static str) {
        match self {
            Self::WebExecutor { kind: WebInterceptKind::Search } => {
                (crate::web::BUILTIN_WEB_UPSTREAM_NAME, crate::web::TOOL_WEB_SEARCH)
            }
            Self::WebExecutor { kind: WebInterceptKind::Fetch } => {
                (crate::web::BUILTIN_WEB_UPSTREAM_NAME, crate::web::TOOL_WEB_FETCH)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebInterceptKind {
    Search,
    Fetch,
}

impl WebInterceptKind {
    /// The optional arguments the executor reads, each as a whole number: a
    /// fetch's `max_length` and `start_index`, a search's `max_results`. The
    /// one list what a definition declares is read from
    /// ([`crate::web::DeclaredArgs`]) and a failed call names
    /// ([`crate::web::WebError::model_text`]), in this order.
    pub fn optional_integer_args(self) -> &'static [&'static str] {
        match self {
            Self::Search => &["max_results"],
            Self::Fetch => &["max_length", "start_index"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Classify,
    Block,
    Ask,
    Replace,
    Substitute,
    InterceptOnly,
}

impl ActionKind {
    /// Whether the action can stop the call: it only ever adds a restriction.
    pub fn restricts(self) -> bool {
        matches!(self, Self::Block | Self::Ask)
    }
}

/// A stored action. A kind this release does not know was written by a newer one
/// and restricts the call in a way this one cannot apply: it blocks, never
/// allows. For what is already stored only: a rule being written with an unknown
/// kind is refused.
pub fn stored_action(value: Value) -> Result<RuleAction, serde_json::Error> {
    match value.get("kind") {
        Some(kind) if kind.is_string() && serde_json::from_value::<ActionKind>(kind.clone()).is_err() => {
            tracing::warn!(%kind, "a tool rule has an action of a newer release; it blocks");
            Ok(RuleAction::Block)
        }
        _ => serde_json::from_value(value),
    }
}

/// A stored rule, its action read by [`stored_action`].
pub fn stored_rule(mut value: Value) -> Result<Rule, serde_json::Error> {
    if let Some(action) = value.get_mut("action") {
        *action = serde_json::to_value(stored_action(action.take())?)?;
    }
    serde_json::from_value(value)
}

/// Whether a call in a model's answer leaves `rule`, one that asks, to the MCP
/// gateway: the client makes the call there, and it is that call the rule is read
/// against and the person is asked about. Blocked in the answer, it would never be
/// made. The answer decides nothing about it: what a rewrite, a script or the client
/// changes before the call is made is what the gateway judges.
pub fn left_to_the_gateway(rule: &Rule, call: &crate::config::tool_names::ToolName<'_>) -> bool {
    rule.action.kind() == ActionKind::Ask && call.names_its_server
}

/// `rules` for a call the gateway runs itself, where nobody can be asked: a rule
/// that asks blocks, and is read before every other so that no rewrite hides it.
pub fn with_ask_as_block(rules: &[Rule]) -> std::borrow::Cow<'_, [Rule]> {
    if !rules.iter().any(|r| r.action.kind() == ActionKind::Ask) {
        return std::borrow::Cow::Borrowed(rules);
    }
    rules
        .iter()
        .cloned()
        .map(|r| if r.action.kind() == ActionKind::Ask { Rule { action: RuleAction::Block, priority: i32::MIN, ..r } } else { r })
        .collect::<Vec<_>>()
        .into()
}

impl RuleAction {
    pub fn kind(&self) -> ActionKind {
        match self {
            Self::Classify => ActionKind::Classify,
            Self::Block => ActionKind::Block,
            Self::Ask => ActionKind::Ask,
            Self::Replace { .. } => ActionKind::Replace,
            Self::Substitute { .. } => ActionKind::Substitute,
            Self::InterceptOnly { .. } => ActionKind::InterceptOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Rule {
    /// Stable operator-visible identifier (e.g. `ASI02-06`). Surfaces on
    /// blocked-tool banners and transform diffs so reviewers know which rule
    /// fired without parsing the description. Every rule carries one: a seed
    /// names it, and a rule created through the API is given one.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `"safe"` | `"caution"` | `"danger"` | `"unknown"` — the rule's classification
    /// for matching items, regardless of which action kind is configured.
    pub risk: String,
    pub phase: Phase,
    pub scope: Scope,
    /// AND-of-conditions. Empty means "every item in scope" (catch-all).
    #[serde(default, rename = "match")]
    pub conditions: Vec<MatchCondition>,
    pub action: RuleAction,
    /// Lower wins. Default 100. Stable-sorted with original list position as
    /// the tiebreaker so manual ordering still controls equal-priority rules.
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Optional pipe-separated glob over the resolved upstream model name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_filter: Option<String>,
    /// Optional pipe-separated glob over the request's `app_id` (client
    /// identity, e.g. `claude-code`, `cursor-*`). When set, the rule only
    /// fires for matching apps. `None` means "any app".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<String>,
    /// Optional pipe-separated glob over the MCP server of the tool a rule
    /// reads (e.g. `notion-prod`, `internal-*`; `-` and `_` match each other,
    /// [`applies_to_server`]): on the MCP gateway the upstream a request
    /// reaches; on a model's tool call the server its name resolves to — a
    /// gateway virtual server's upstream, or `<server>` in a client-run tool
    /// named `mcp__<server>__<tool>`; a call the gateway runs for a
    /// substitution rule also as `builtin-web`'s `web_search` / `web_fetch`.
    /// `None` means any server; a tool of no MCP server never matches a rule
    /// with this filter set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_filter: Option<String>,
    /// Optional pipe-separated glob over the A2A upstream agent's slug
    /// (`a2a_upstream_agents.slug`, e.g. `research-prod`, `partner-*`). The
    /// agent is the pivot of the `agent_calls` scope the way the upstream is
    /// the pivot of MCP rules. Non-A2A traffic never matches a rule with this
    /// filter set; `None` means "any agent".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2a_agent_filter: Option<String>,
    /// Act only on a request sent from outside the sandbox: one whose workspace
    /// asks for a sandboxed run and that came from none
    /// ([`crate::auth::provenance::Provenance::Unattested`]). It adds a
    /// restriction and never lifts one: what a run key states is asserted by
    /// the client. Accepted on a [`RuleAction::Block`] alone. Read by [`crate::config::TenantConfig::effective_tool_rules`]
    /// alone.
    #[serde(default)]
    pub outside_sandbox_only: bool,
    /// Inert when false; preserved in storage. `extract_for` skips disabled rules.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional security-framework citations — display-only.
    #[serde(default)]
    pub framework_refs: Vec<String>,
    /// Server-managed: `true` on initial seed and on `actions/reset`, `false`
    /// after the first PATCH/PUT. Ignored on incoming client payloads.
    #[serde(default)]
    pub is_builtin: bool,
    /// Profile scope. `None` → **shared**: the rule applies to every profile (the
    /// baseline; builtins live here). `Some(P)` → **specific** to profile P. The
    /// snapshot bucketer fans shared rules into every profile's bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<uuid::Uuid>,
    /// Copy-on-write link: when set on a `Some(P)` rule, this is a per-profile
    /// **fork** of the shared rule with this id — it *suppresses* that shared rule
    /// inside P (an override). Deleting the fork reverts P to the shared rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from: Option<String>,
    /// On a copy that is a rule of its own, the rule it comes from (the first of the
    /// line). See [`Rule::line`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
}

impl Rule {
    /// What a Layered profile's version names in `forked_from`: the rule itself, or
    /// the one it was copied from. So a version stands in for its rule whichever
    /// profile is the Default.
    pub fn line(&self) -> &str {
        self.origin_id.as_deref().unwrap_or(&self.id)
    }
}

fn default_priority() -> i32 {
    100
}
fn default_true() -> bool {
    true
}

// ─── UI contract: classification result ─────────────────────────────

/// Backwards-shape result of classifying a tool against rules. Field set is
/// frozen — admin UI consumes this struct directly via `transform_diff` /
/// `ConversationEvent::ToolCall.blocked` payloads. Adding fields here is fine;
/// removing or renaming is a breaking change for the UI.
#[derive(Debug, Clone)]
pub struct RiskResult {
    pub id: Option<String>,
    pub risk: String,
    pub title: Option<String>,
    pub description: Option<String>,
    /// Flat string for the UI: `"classify"` | `"block"` | `"ask"` | `"replace"` | `"allow"`.
    /// `"allow"` only appears in the synthetic unknown fallback.
    pub action: String,
    /// Operator-visible "what matched" hint. Synthesized from the first
    /// matching condition's value.
    pub pattern: Option<String>,
    /// Profile id that resolved the `tool_id` for this match — `None` when
    /// the call is unclassified (no profile), or when no rule fired.
    pub profile_id: Option<String>,
    /// Resolved canonical `tool_id` for this call (e.g. `shell_exec`).
    /// `None` when no profile registered for `(tool_name, app_id, mcp_server)`.
    pub tool_id: Option<String>,
    /// The `block` or `replace` was recorded, not applied: the workspace's
    /// tool policy observes, so the call went on as sent.
    pub not_applied: bool,
    /// An observed `replace`: what the rewrite would have sent instead — the
    /// call's params (MCP), or each rewritten part and string (A2A). `None`
    /// for anything applied.
    pub would_rewrite: Option<serde_json::Value>,
    /// An `ask` rule on an MCP call: how it ended.
    pub asked: Option<crate::audit::AskOutcome>,
    /// An `ask` rule on an MCP call: the `replace` rule that rewrote the call the
    /// person was shown.
    pub rewritten_by: Option<String>,
}

// ─── Public API ─────────────────────────────────────────────────────

/// The request's value on each axis a rule can filter on. `None` means "this
/// request has no value there" — a rule that filters on that axis is then
/// skipped, which is what keeps an MCP-pivoted or agent-pivoted rule from
/// spilling onto traffic of another protocol.
///
/// Constructed with `..Default::default()` so a new axis is additive at every
/// call site instead of a new positional argument.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuleAxes<'a> {
    /// Resolved upstream model name (LLM path only).
    pub model: Option<&'a str>,
    /// Client identity (`claude-code`, `cursor-*`, …).
    pub app_id: Option<&'a str>,
    /// The MCP server of the tool a step reads: on the MCP gateway the
    /// upstream the route reaches; on a model's tool call the server its name
    /// resolves to — a gateway tool's upstream, or, for a tool the client runs
    /// itself, the server its `mcp__<server>__` name carries, which the client
    /// chooses.
    pub mcp_server: Option<&'a str>,
    /// Addressed A2A agent slug (A2A path only).
    pub a2a_agent: Option<&'a str>,
}

/// Filter + stable-sort rules for one (phase, scope) bucket. Sort key is
/// `(priority ASC, original position ASC)` — manual order remains the
/// tiebreaker so operators can drag-to-reorder equal-priority rules.
///
/// Each axis in `axes` gates the rule's corresponding `*_filter`: an unset axis
/// skips every rule that filters on it.
pub fn extract_for<'a>(
    rules: &'a [Rule],
    phase: Phase,
    scope: Scope,
    axes: RuleAxes<'_>,
) -> Vec<&'a Rule> {
    extract(rules, phase, scope, axes, |rule| axis_matches(&rule.mcp_server_filter, axes.mcp_server))
}

/// [`extract_for`] for a step that reads several tools at once — the
/// declarations, the calls or the results of one LLM request — each with its
/// own MCP server: every rule is kept whatever its server filter, so a step
/// that applies a rule to a tool MUST first test [`applies_to_server`] with
/// the server that tool's name resolves to. `axes` carries no server.
pub fn extract_for_each_tool<'a>(
    rules: &'a [Rule],
    phase: Phase,
    scope: Scope,
    axes: RuleAxes<'_>,
) -> Vec<&'a Rule> {
    debug_assert!(axes.mcp_server.is_none(), "a step over several tools tests each tool's server");
    extract(rules, phase, scope, axes, |_| true)
}

/// Whether `rule`'s MCP server filter admits a model's tool of `server` — the
/// server its name resolves to, `None` for a tool of no MCP server, which a
/// rule filtering on the server never reaches. `-` and `_` match each other:
/// Codex writes a server's `-` as `_` in its tool names. The MCP gateway's own
/// upstream names are matched exactly ([`extract_for`]).
pub fn applies_to_server(rule: &Rule, server: Option<&str>) -> bool {
    match (&rule.mcp_server_filter, server) {
        (Some(filter), Some(server)) => {
            matches_glob(server, filter)
                || matches_glob(&server.replace('_', "-"), &filter.replace('_', "-"))
        }
        (filter, server) => axis_matches(filter, server),
    }
}

fn axis_matches(filter: &Option<String>, value: Option<&str>) -> bool {
    match (filter, value) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(filter), Some(v)) => matches_glob(v, filter),
    }
}

fn extract<'a>(
    rules: &'a [Rule],
    phase: Phase,
    scope: Scope,
    axes: RuleAxes<'_>,
    server_admits: impl Fn(&Rule) -> bool,
) -> Vec<&'a Rule> {
    let mut indexed: Vec<(usize, &'a Rule)> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled && r.phase == phase && r.scope == scope)
        .filter(|(_, r)| axis_matches(&r.model_filter, axes.model))
        .filter(|(_, r)| axis_matches(&r.app_filter, axes.app_id))
        .filter(|(_, r)| server_admits(r))
        .filter(|(_, r)| axis_matches(&r.a2a_agent_filter, axes.a2a_agent))
        .collect();
    indexed.sort_by_key(|(idx, r)| (r.priority, *idx));
    indexed.into_iter().map(|(_, r)| r).collect()
}

/// Resolves a target string to the canonical **forms** to match against.
/// Returns `None` when the target isn't applicable to the current evaluation
/// context — the rule is then skipped. Implementations are tiny; one per scope.
///
/// More than one form means an ambiguity the resolver is deliberately keeping
/// open: a normaliser's alternate canonical spellings, every argument behind
/// `any_arg`, every candidate command behind `argv`. A condition is satisfied
/// when ANY form satisfies it.
///
/// A list rather than a delimited string, because the boundary between forms
/// must be structure the engine created. Joined, a value carrying a separator
/// of its own would read as several forms nothing produced — and the
/// `url` normaliser percent-decodes, so `%00` is an argument asking for
/// exactly that.
pub trait TargetResolver {
    fn resolve(&self, target: &str) -> Option<Vec<String>>;
}

/// Evaluate one rule. All `match[]` conditions must succeed. An empty
/// `match[]` is a catch-all and always succeeds. Returns `Some(())` on hit.
pub fn evaluate(rule: &Rule, ctx: &dyn TargetResolver) -> bool {
    if rule.conditions.is_empty() {
        return true;
    }
    for cond in &rule.conditions {
        let Some(forms) = ctx.resolve(&cond.target) else {
            return false;
        };
        // A condition is satisfied if ANY form matches; rule semantics remain
        // and-of-conditions across the rule.
        if !forms.iter().any(|form| condition_matches(cond, form)) {
            return false;
        }
    }
    true
}

/// Compute the rewritten content for a `Replace` action against `original`.
/// Returns `None` when the action isn't Replace, when the regex is invalid,
/// or when the regex didn't match (`original` returned unchanged).
/// `Some("")` is a legitimate result when `drop: true` or `with: ""`.
pub fn apply_replacement(action: &RuleAction, original: &str) -> Option<String> {
    let RuleAction::Replace { regex, with, drop } = action else {
        return None;
    };
    if *drop {
        return Some(String::new());
    }
    let with_str = with.as_deref().unwrap_or("[redacted]");
    match regex.as_deref() {
        None => Some(with_str.to_string()),
        Some(rx_str) => match Regex::new(rx_str) {
            Ok(rx) => {
                if !rx.is_match(original) {
                    return None;
                }
                Some(rx.replace_all(original, with_str).into_owned())
            }
            Err(_) => None,
        },
    }
}

// ─── Resolvers ──────────────────────────────────────────────────────

/// Tool-definition scope — the resolved `tool_id` is the only matchable
/// target. Construct with the result of [`FieldProfileSet::resolve_tool_id`]
/// (or `None` when no profile matched and the operator's catch-all rules
/// will surface the call as unclassified).
pub struct ToolDefinitionResolver<'a> {
    pub tool_id: Option<&'a str>,
}
impl<'a> TargetResolver for ToolDefinitionResolver<'a> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        if target == "tool_id" {
            self.tool_id.map(|s| vec![s.to_string()])
        } else {
            None
        }
    }
}

/// Response/tool_calls scope — resolves `tool_id`, `any_arg`, and `arg.<field>`.
///
/// `tool_id` is a snapshot computed once via
/// [`FieldProfileSet::resolve_tool_id`] before evaluation begins, so the same
/// resolution is shared across every condition without re-running the lookup.
///
/// `arg.<field>` consults the profile registry: when a profile matches
/// `(tool_name, app_id, mcp_server, field)`, the engine fetches the value
/// from the profile's `wire_field` (or `field` itself when `wire_field` is
/// unset) and applies the registered normaliser. When no profile matches,
/// falls back to `arguments[field]` raw — preserving sane behaviour for
/// unprofiled tools.
///
/// `any_arg` scans every canonical field the profile registry has registered
/// for the `(tool_name, app_id, mcp_server)` triple. Each field's value is
/// fetched from its `wire_field` and normalised, and every resulting form is
/// offered to the matcher, so one condition ORs across fields. Returns `None`
/// when no profile matches the tool — unprofiled tools are invisible to
/// `any_arg` rules by design.
pub struct ToolCallResolver<'a> {
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    pub field_profiles: Option<&'a FieldProfileSet>,
    pub app_id: Option<&'a str>,
    pub mcp_server: Option<&'a str>,
    pub tool_id: Option<&'a str>,
}
/// The commands a shell call applies a patch by: Codex intercepts a shell call
/// whose command is exactly one of these words (a path to one is a program it
/// runs) and applies its patch rather than running it.
const SHELL_PATCH_COMMANDS: [&str; 2] = ["apply_patch", "applypatch"];

/// The shells whose `-c` / `-lc` script Codex reads for a patch heredoc.
const PATCH_SCRIPT_SHELLS: [&str; 3] = ["bash", "sh", "zsh"];

/// The tool a shell call applying a patch is also read as ([`patch_block`]),
/// through the profiles registered for it.
const PATCH_TOOL: &str = "apply_patch";

/// A command's word as its basename, so `/usr/bin/bash` reads as `bash`.
fn command_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The patch a shell command applies — and only one that does nothing else,
/// the shapes Codex intercepts instead of running: an argv
/// `[apply_patch, <patch>]`, or a script (an argv `[bash, -lc, <script>]`, or
/// the command as one string) that is one patch command fed a heredoc,
/// optionally after `cd <dir> &&`. A command that runs anything beside it is a
/// shell command, read as one only.
fn shell_patch_body(command: &Value) -> Option<String> {
    match command {
        Value::Array(words) => match words.as_slice() {
            [Value::String(cmd), Value::String(body)] if SHELL_PATCH_COMMANDS.contains(&cmd.as_str()) => {
                Some(body.clone())
            }
            [Value::String(shell), Value::String(flag), Value::String(script)]
                if PATCH_SCRIPT_SHELLS.contains(&command_name(shell)) && matches!(flag.as_str(), "-c" | "-lc") =>
            {
                heredoc_patch(script)
            }
            // A Responses `shell_call`'s `commands`, holding the one script.
            [Value::String(script)] => heredoc_patch(script),
            _ => None,
        },
        Value::String(script) => heredoc_patch(script),
        _ => None,
    }
}

/// The body of a script that is one patch command fed a heredoc:
/// `[cd <dir> &&] apply_patch <<['"]DELIM['"]\n<body>\nDELIM`, and nothing
/// after it. Read strictly, the way a shell reads it, so that no script running
/// anything else qualifies: the delimiter is one plain word; the heredoc ends
/// at the FIRST line that is the delimiter (tab-indented under `<<-`), and only
/// blank lines may follow; `<<-` strips the leading tabs of every body line,
/// as the shell does; `cd` takes one plain path (no expansion, substitution or
/// quoting), and the patch is applied there — so each relative file the patch
/// names is read under that directory.
fn heredoc_patch(script: &str) -> Option<String> {
    let plain = |word: &str, extra: &str| {
        !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c) || extra.contains(c))
    };
    let (head, rest) = script.trim_start().split_once('\n')?;
    // `<< 'EOF'` is the same redirect as `<<'EOF'`.
    let head = head.trim_end_matches('\r').replace("<< ", "<<");
    let words: Vec<&str> = head.split_whitespace().collect();
    let (dir, command) = match words.as_slice() {
        ["cd", dir, "&&", command @ ..] if plain(dir, "/~") => (Some(*dir), command),
        ["cd", ..] => return None,
        command => (None, command),
    };
    let [cmd, redirect] = command else {
        return None;
    };
    if !SHELL_PATCH_COMMANDS.contains(cmd) {
        return None;
    }
    let quoted = redirect.strip_prefix("<<")?;
    // `<<-` lets a tab-indented delimiter line end the heredoc.
    let (tabs, quoted) = match quoted.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, quoted),
    };
    let delimiter = match quoted.as_bytes() {
        [q @ (b'\'' | b'"'), .., last] if last == q && quoted.len() >= 2 => &quoted[1..quoted.len() - 1],
        _ => quoted,
    };
    if !plain(delimiter, "") {
        return None;
    }
    let mut lines = rest.split('\n');
    let mut body: Vec<String> = Vec::new();
    for line in lines.by_ref() {
        let line = line.trim_end_matches('\r');
        let line = if tabs { line.trim_start_matches('\t') } else { line };
        if line == delimiter {
            return lines.all(|after| after.trim().is_empty()).then(|| body.join("\n"));
        }
        body.push(match dir {
            Some(dir) => under_dir(line, dir),
            None => line.to_string(),
        });
    }
    None
}

/// A patch line naming a relative file, followed by the same header naming it
/// under `dir` — both are read, so a rule anchored to the project
/// (`.github/workflows/*`) and one on the full path (`*/.ssh/*`) each still
/// match; any other line as it is. The markers are the envelope's file
/// headers.
fn under_dir(line: &str, dir: &str) -> String {
    const MARKERS: [&str; 4] = ["*** Add File:", "*** Delete File:", "*** Update File:", "*** Move to:"];
    let header = line.trim();
    for marker in MARKERS {
        if let Some(path) = header.strip_prefix(marker).map(str::trim)
            && !path.is_empty()
            && !path.starts_with('/')
            && !path.starts_with('~')
        {
            return format!("{line}\n{marker} {}/{path}", dir.trim_end_matches('/'));
        }
    }
    line.to_string()
}

/// A shell call that applies a patch, read as the patch tool: the tool id the
/// profiles resolve for it, and arguments holding the patch under every wire
/// field the patch tool's profiles read.
pub struct PatchReading {
    pub tool_id: Option<String>,
    pub arguments: Value,
}

impl ToolCallResolver<'_> {
    /// This shell call read as the patch tool, when its command only applies
    /// a patch ([`shell_patch_body`]); `None` for any other call.
    pub fn patch_reading(&self) -> Option<PatchReading> {
        use crate::config::tool_rules_normalize::Normalizer;
        let args = self.arguments?;
        let set = self.field_profiles?;
        let patch = set
            .lookup_all_fields_in(Some(args), self.name, self.app_id, self.mcp_server, None)
            .into_iter()
            .filter(|(_, m)| m.normalizer == Normalizer::Shell)
            .find_map(|(field, m)| shell_patch_body(args.get(m.wire_field.unwrap_or(field.as_str()))?))?;
        // The directory the call runs in (Codex's `shell` `workdir`, a
        // `local_shell_call`'s `working_directory`) is where a relative file
        // the patch names is.
        let patch = match ["workdir", "working_directory"].iter().find_map(|k| args.get(*k)?.as_str()) {
            Some(dir) if !dir.is_empty() => patch.split('\n').map(|line| under_dir(line, dir)).collect::<Vec<_>>().join("\n"),
            _ => patch,
        };
        let mut arguments = serde_json::Map::new();
        for (field, m) in set.lookup_all_fields(PATCH_TOOL, self.app_id, None) {
            arguments.insert(m.wire_field.unwrap_or(field.as_str()).to_string(), Value::String(patch.clone()));
        }
        Some(PatchReading {
            tool_id: set.resolve_tool_id(PATCH_TOOL, self.app_id, None).map(str::to_string),
            arguments: Value::Object(arguments),
        })
    }
}

/// The first of `rules` that BLOCKS the call, or else the first that asks about
/// it, that a shell call also is when it only applies a patch (Codex's `apply_patch` run through its `shell` function) —
/// so a path rule on the patch tool reads the files the patch touches. Only a
/// restriction is taken from this reading: the shell call is decided as itself,
/// and this can add a block or a question to that decision, never allow, classify
/// or rewrite in its place. A wrong reading can therefore only over-restrict.
/// `None` for any other call, or when no such rule matches the patch.
pub fn patch_block<'r>(rules: &[&'r Rule], call: &ToolCallResolver<'_>) -> Option<&'r Rule> {
    if !rules.iter().any(|rule| rule.action.kind().restricts()) {
        return None;
    }
    let reading = call.patch_reading()?;
    let resolver = ToolCallResolver {
        name: PATCH_TOOL,
        arguments: Some(&reading.arguments),
        field_profiles: call.field_profiles,
        app_id: call.app_id,
        mcp_server: None,
        tool_id: reading.tool_id.as_deref(),
    };
    let first = |kind| rules.iter().copied().find(|rule| rule.action.kind() == kind && evaluate(rule, &resolver));
    first(ActionKind::Block).or_else(|| first(ActionKind::Ask))
}

impl<'a> TargetResolver for ToolCallResolver<'a> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        match target {
            "tool_id" => self.tool_id.map(|s| vec![s.to_string()]),
            "any_arg" => resolve_any_canonical_arg(
                self.arguments,
                self.field_profiles,
                self.name,
                self.app_id,
                self.mcp_server,
            ),
            t if t.starts_with("arg.") => {
                let canonical = &t[4..];
                resolve_canonical_arg(
                    self.arguments,
                    self.field_profiles,
                    self.name,
                    self.app_id,
                    self.mcp_server,
                    canonical,
                )
            }
            "command" => resolve_commands(
                self.arguments,
                self.field_profiles,
                self.name,
                self.app_id,
                self.mcp_server,
            ),
            other => parse_argv_target(other).and_then(|index| {
                resolve_argv(
                    self.arguments,
                    self.field_profiles,
                    self.name,
                    self.app_id,
                    self.mcp_server,
                    index,
                )
            }),
        }
    }
}

/// Request/tool_results scope — `tool_id`, `any_arg`, `arg.<field>`, `content`.
/// When the request-side walker forwards the originating `tool_use`'s
/// arguments alongside the result, `any_arg` and `arg.<field>` resolve
/// through the profile registry exactly as in [`ToolCallResolver`]; when
/// `arguments` is `None`, those targets resolve to `None` and the rule's
/// condition fails. `content` is the joined text of the tool_result body.
pub struct ToolResultResolver<'a> {
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    pub content: &'a str,
    pub field_profiles: Option<&'a FieldProfileSet>,
    pub app_id: Option<&'a str>,
    pub mcp_server: Option<&'a str>,
    pub tool_id: Option<&'a str>,
}
impl<'a> TargetResolver for ToolResultResolver<'a> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        match target {
            "tool_id" => self.tool_id.map(|s| vec![s.to_string()]),
            "any_arg" => resolve_any_canonical_arg(
                self.arguments,
                self.field_profiles,
                self.name,
                self.app_id,
                self.mcp_server,
            ),
            "content" => Some(vec![self.content.to_string()]),
            t if t.starts_with("arg.") => {
                let canonical = &t[4..];
                resolve_canonical_arg(
                    self.arguments,
                    self.field_profiles,
                    self.name,
                    self.app_id,
                    self.mcp_server,
                    canonical,
                )
            }
            "command" => resolve_commands(
                self.arguments,
                self.field_profiles,
                self.name,
                self.app_id,
                self.mcp_server,
            ),
            other => parse_argv_target(other).and_then(|index| {
                resolve_argv(
                    self.arguments,
                    self.field_profiles,
                    self.name,
                    self.app_id,
                    self.mcp_server,
                    index,
                )
            }),
        }
    }
}

/// `resources/read` scope. Resolves `resource_id`, `uri`, and
/// `arg.<field>` for the request phase; the response variant adds `content`
/// (the joined text body). The MCP `resources/read` JSON-RPC param shape is
/// `{ uri: string, ?...arguments }` — `uri` is the always-present anchor,
/// `arguments` carries any URI-template parameters the caller filled in.
///
/// Field-profile lookup uses the resource URI as the "tool name" so operators
/// can register a profile keyed on URI globs (`postgres://*`, `s3://*/private/*`)
/// the same way they register tool profiles. `mcp_server` is stamped from the
/// route mapping and gates server-scoped profiles exactly like the tool path.
pub struct ResourceReadResolver<'a> {
    /// Canonical resource concept (e.g. `code_file`, `db_row`, `secret`).
    /// Resolved once via [`FieldProfileSet::resolve_tool_id`] over the URI as
    /// the synthetic "tool name". `None` when no profile matched.
    pub resource_id: Option<&'a str>,
    /// Raw URI as supplied by the caller (post-prefix-strip, the upstream's
    /// view). `target: "uri"` matches against this verbatim — operators use
    /// glob/regex/contains_any against URI shapes.
    pub uri: &'a str,
    /// Optional URI-template arguments. Same shape as tool-call arguments;
    /// `arg.<f>` resolution shares the same field-profile lookup path.
    pub arguments: Option<&'a Value>,
    /// Joined response text (response phase only). `target: "content"` matches
    /// against this. Empty string on the request phase — rules that target
    /// `content` won't fire request-side, which is what we want.
    pub content: &'a str,
    pub field_profiles: Option<&'a FieldProfileSet>,
    pub app_id: Option<&'a str>,
    pub mcp_server: Option<&'a str>,
}
impl<'a> TargetResolver for ResourceReadResolver<'a> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        match target {
            "resource_id" => self.resource_id.map(|s| vec![s.to_string()]),
            "uri" => Some(vec![self.uri.to_string()]),
            "content" => {
                if self.content.is_empty() {
                    None
                } else {
                    Some(vec![self.content.to_string()])
                }
            }
            t if t.starts_with("arg.") => {
                let canonical = &t[4..];
                resolve_canonical_arg(
                    self.arguments,
                    self.field_profiles,
                    self.uri,
                    self.app_id,
                    self.mcp_server,
                    canonical,
                )
            }
            _ => None,
        }
    }
}

/// `prompts/get` scope. Resolves `prompt_id` and `arg.<field>`.
/// MCP `prompts/get` shape is `{ name: string, ?arguments: object }` — the
/// prompt name is what canonicalises to a `prompt_id` via the field-profile
/// registry, and `arguments` carries the template substitutions.
pub struct PromptInvocationResolver<'a> {
    /// Canonical prompt id (e.g. `coding_rules`, `system_message`). Resolved
    /// once via the profile registry using the wire prompt name. `None` when
    /// no profile matched.
    pub prompt_id: Option<&'a str>,
    /// Raw prompt name on the wire — used as the "tool name" key into the
    /// field-profile registry for `arg.<f>` lookups.
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    pub field_profiles: Option<&'a FieldProfileSet>,
    pub app_id: Option<&'a str>,
    pub mcp_server: Option<&'a str>,
}
impl<'a> TargetResolver for PromptInvocationResolver<'a> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        match target {
            "prompt_id" => self.prompt_id.map(|s| vec![s.to_string()]),
            t if t.starts_with("arg.") => {
                let canonical = &t[4..];
                resolve_canonical_arg(
                    self.arguments,
                    self.field_profiles,
                    self.name,
                    self.app_id,
                    self.mcp_server,
                    canonical,
                )
            }
            _ => None,
        }
    }
}

/// A2A `agent_calls` scope. The A2A wire names no tool and carries no
/// arguments — a call is a message addressed to an agent — so there is nothing
/// for the field-profile registry to canonicalize and no `arg.<f>` axis. The
/// agent itself is the rule's pivot (`a2a_agent_filter`); what remains to match
/// on is the message body.
///
/// `content` is the joined text of the message's text parts (on the response
/// phase: the agent's reply plus the text of any artifacts it produced) — the
/// prose an operator writes injection / exfiltration rules against. `data` is
/// the JSON of its structured (`data`) parts, the escape hatch for agents that
/// exchange machine payloads rather than prose. Both are empty when the message
/// carried no part of that kind, and a rule targeting the empty one simply
/// doesn't fire.
pub struct AgentCallResolver<'a> {
    pub content: &'a str,
    pub data: &'a str,
}
impl TargetResolver for AgentCallResolver<'_> {
    fn resolve(&self, target: &str) -> Option<Vec<String>> {
        match target {
            "content" => Some(vec![self.content.to_string()]),
            "data" => Some(vec![self.data.to_string()]),
            _ => None,
        }
    }
}

/// Look up `(tool_name, app_id, mcp_server, canonical_field)` in the profile
/// registry. When matched, fetch from `arguments[wire_field]` (or
/// `arguments[canonical_field]` when wire_field is unset) and normalise. An
/// entry whose argument the call does not have gives way to the next: an MCP
/// server's `read_file` has that server's `path`, not the client's `file_path`.
/// When no profile matches, fall back to `arguments[canonical_field]` raw.
fn resolve_canonical_arg(
    arguments: Option<&Value>,
    profiles: Option<&FieldProfileSet>,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
    canonical_field: &str,
) -> Option<Vec<String>> {
    let args = arguments?;
    let (wire_field, normalizer) = profiles
        .and_then(|set| {
            set.lookup_in(Some(args), tool_name, app_id, mcp_server, None, canonical_field)
                .or_else(|| set.lookup(tool_name, app_id, mcp_server, canonical_field))
        })
        .map(|m| (m.wire_field.unwrap_or(canonical_field), Some(m.normalizer)))
        .unwrap_or((canonical_field, None));
    let value = args.get(wire_field)?;
    Some(match normalizer {
        Some(n) => normalized_forms(value, n, wire_field, tool_name)?,
        // Unprofiled: the value is matched as it arrived, and it is ONE form —
        // whatever it contains is text, never a boundary between forms.
        None => vec![value_to_match_string(value, None, wire_field, tool_name)],
    })
}

/// The forms of one argument read under `normalizer`. A list of paths is each
/// of its paths, normalised alone: joined in one text, no anchored pattern
/// would meet any of them, and a `..` in one would climb out of the one before
/// it. `None` for a list with nothing in it, which names no path.
fn normalized_forms(
    value: &Value,
    normalizer: crate::config::tool_rules_normalize::Normalizer,
    wire_field: &str,
    tool_name: &str,
) -> Option<Vec<String>> {
    use crate::config::tool_rules_normalize::{Normalizer, apply_forms};
    let forms = |v: &Value| apply_forms(normalizer, &value_to_match_string(v, Some(normalizer), wire_field, tool_name));
    let forms = match value {
        Value::Array(paths) if normalizer == Normalizer::Path => paths.iter().flat_map(forms).collect(),
        one => forms(one),
    };
    (!forms.is_empty()).then_some(forms)
}

/// `target: "any_arg"` resolver: collect normalised values across every
/// canonical field the profile registry knows about for the tool. Every form
/// of every field is returned, so the evaluator's any-form match covers all of
/// them with a single condition.
///
/// Returns `None` when no profile exists for the tool or when none of the
/// matched profiles' `wire_field`s are present in `arguments` — that is the
/// intended tighter behaviour vs. the legacy raw-JSON `args` target.
fn resolve_any_canonical_arg(
    arguments: Option<&Value>,
    profiles: Option<&FieldProfileSet>,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
) -> Option<Vec<String>> {
    let args = arguments?;
    let set = profiles?;
    let matches = set.lookup_all_fields_in(Some(args), tool_name, app_id, mcp_server, None);
    if matches.is_empty() {
        return None;
    }
    let mut forms: Vec<String> = Vec::new();
    for (field, m) in &matches {
        let wire = m.wire_field.unwrap_or(field.as_str());
        forms.extend(args.get(wire).and_then(|v| normalized_forms(v, m.normalizer, wire, tool_name)).into_iter().flatten());
    }
    (!forms.is_empty()).then_some(forms)
}

/// Parse an `argv` target. `None` when `target` is not one at all;
/// `Some(None)` for the bare token list; `Some(Some(i))` for `argv[i]`.
///
/// The index must be plain decimal digits, so `argv[]`, `argv[-1]`,
/// `argv[0x2]` and an index too large for `usize` are all "not an argv
/// target" — which `validate` reports as an invalid target rather than
/// silently resolving to nothing.
pub fn parse_argv_target(target: &str) -> Option<Option<usize>> {
    if target == "argv" {
        return Some(None);
    }
    let index = target.strip_prefix("argv[")?.strip_suffix(']')?;
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    index.parse::<usize>().ok().map(Some)
}

/// `target: "argv"` / `argv[<n>]` resolver: the tokens of the tool's
/// shell-normalised arguments.
///
/// Only fields the profile registry registered with the `shell` normaliser are
/// read — argv is a property of a command line, and the normaliser declaration
/// is where an operator says which field is one. A tool with no `shell` field
/// (or no profile at all) resolves to `None`, so the condition fails rather
/// than matching something that was never a command; that is the same
/// deliberate tightness `any_arg` has.
///
/// Every candidate argv from every shell field contributes its own forms, so
/// the evaluator's any-form match ORs across statements, wrapper layers and
/// fields alike. Forms are sorted and deduplicated — a command that repeats a
/// token contributes it once.
fn resolve_argv(
    arguments: Option<&Value>,
    profiles: Option<&FieldProfileSet>,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
    index: Option<usize>,
) -> Option<Vec<String>> {
    let mut forms: Vec<String> = Vec::new();
    let normalizer = crate::config::tool_rules_normalize::Normalizer::Shell;
    for normalized in shell_values(arguments?, profiles?, tool_name, app_id, mcp_server)
        .into_iter()
        .flat_map(|(wire, value)| {
            let raw = value_to_match_string(value, Some(normalizer), &wire, tool_name);
            crate::config::tool_rules_normalize::apply_forms(normalizer, &raw)
        })
    {
        for argv in crate::config::tool_rules_normalize::shell_argv(&normalized) {
            match index {
                Some(i) => forms.extend(argv.get(i).map(|t| (*t).to_string())),
                None => forms.extend(argv.iter().map(|t| (*t).to_string())),
            }
        }
    }
    if forms.is_empty() {
        return None;
    }
    forms.sort();
    forms.dedup();
    Some(forms)
}

/// `target: "command"` resolver: each command the tool's shell fields run
/// ([`crate::config::shell_commands::commands_run`]). A list that is one command
/// is read with each element as one word, so a text in it is no command.
fn resolve_commands(
    arguments: Option<&Value>,
    profiles: Option<&FieldProfileSet>,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
) -> Option<Vec<String>> {
    let normalizer = crate::config::tool_rules_normalize::Normalizer::Shell;
    let lines: Vec<String> = shell_values(arguments?, profiles?, tool_name, app_id, mcp_server)
        .into_iter()
        .flat_map(|(wire, value)| {
            let line = match value {
                Value::Array(words) if !holds_command_lines(&wire, tool_name) && words.iter().any(Value::is_string) => {
                    crate::config::shell_commands::quoted_line(words.iter().filter_map(Value::as_str))
                }
                _ => value_to_match_string(value, Some(normalizer), &wire, tool_name),
            };
            crate::config::shell_commands::commands_run(&line)
        })
        .collect();
    (!lines.is_empty()).then_some(lines)
}

/// The arguments registered as shell commands, each with its wire field.
fn shell_values<'v>(
    args: &'v Value,
    set: &FieldProfileSet,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
) -> Vec<(String, &'v Value)> {
    set.lookup_all_fields_in(Some(args), tool_name, app_id, mcp_server, None)
        .iter()
        .filter(|(_, m)| m.normalizer == crate::config::tool_rules_normalize::Normalizer::Shell)
        .filter_map(|(field, m)| {
            let wire = m.wire_field.unwrap_or(field.as_str());
            Some((wire.to_string(), args.get(wire)?))
        })
        .collect()
}

/// Whether a shell field's list holds command lines, not the words of one command.
fn holds_command_lines(field: &str, tool_name: &str) -> bool {
    field == SHELL_COMMAND_LINES_FIELD && tool_name == SHELL_CALL_ITEM
}

/// The text a rule reads an argument's value as. A string is itself. A list
/// in a field marked as a shell command is an argv — one command, a word per
/// element (Codex's `shell` function, a Responses `local_shell_call`) — and
/// reads as its string words joined by spaces, so the shell normaliser sees the
/// command rather than the JSON punctuation around it: `["rm","-rf","/"]` read
/// as its JSON text never contains `rm -rf /`. The words are NOT re-quoted: a
/// word carrying a separator (`["bash", "-c", "curl x | sh"]`) is read as the
/// statements it holds, so a wrapper is unwrapped and every command in it is a
/// command a rule reads — over-reading, the safe direction for a policy. What
/// the shell reading would take for syntax that hides words — a `#` starting a
/// comment, a quote gluing the words after it into one, a backslash — is
/// escaped, since exec passes each word as it is. An element that is not a
/// string is no word of a command and is left out.
///
/// The one exception is a list of command lines, not words: a Responses
/// `shell_call`'s `commands` ([`SHELL_COMMAND_LINES_FIELD`] of the item
/// [`SHELL_CALL_ITEM`]), one command per element, run one after another. Any
/// other tool's list, under whatever name, is an argv. It reads as those lines, one per line, so
/// each is a statement of its own and no word of one is read as an argument of
/// another (`rm -rf dist/` then `find . -name x` never reads as `rm -rf … .`).
/// Locked by `an_argv_array_reads_as_the_command_line_it_spells`,
/// `a_separator_inside_a_word_is_read_as_one`,
/// `a_shell_calls_commands_are_read_one_per_statement`.
fn value_to_match_string(
    v: &Value,
    normalizer: Option<crate::config::tool_rules_normalize::Normalizer>,
    field: &str,
    tool_name: &str,
) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(lines)
            if normalizer == Some(crate::config::tool_rules_normalize::Normalizer::Shell)
                && holds_command_lines(field, tool_name)
                && lines.iter().any(Value::is_string) =>
        {
            lines.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")
        }
        Value::Array(words)
            if normalizer == Some(crate::config::tool_rules_normalize::Normalizer::Shell)
                && words.iter().any(Value::is_string) =>
        {
            words.iter().filter_map(Value::as_str).map(escape_hiding_syntax).collect::<Vec<_>>().join(" ")
        }
        other => other.to_string(),
    }
}

/// The wire field of a Responses `shell_call`: a list of command lines, each a
/// command run after the one before, not the words of one command.
const SHELL_COMMAND_LINES_FIELD: &str = "commands";

/// The Responses built-in item whose `commands` are command lines, as policy
/// names it (by its item type).
const SHELL_CALL_ITEM: &str = "shell_call";

/// `word` with every character the shell reading would take as syntax that
/// hides words (`#`, `'`, `"`, `\`) escaped, so it reads as written.
fn escape_hiding_syntax(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for c in word.chars() {
        if matches!(c, '#' | '\'' | '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

// ─── Convenience: classify_tool_call ────────────────────────────────

/// Walk response/tool_calls rules and return the first match's classification.
/// Returns the synthetic "unknown" fallback when no rule matches.
///
/// Resolves the `tool_id` once via `field_profiles`, on the name and MCP
/// server [`crate::config::tool_names::resolve_tool_name`] reads from the wire
/// name (`mcp_names`: the tenant's virtual servers), so the result includes
/// both `tool_id` and the resolving `profile_id` for downstream display. A call
/// that runs another tool is classified as that tool's
/// ([`crate::config::tool_names::resolve_tool_call`]).
pub fn classify_tool_call(
    rules: &[Rule],
    model: Option<&str>,
    app_id: Option<&str>,
    field_profiles: Option<&FieldProfileSet>,
    mcp_names: Option<&crate::config::tool_names::McpToolNames>,
    tool_name: &str,
    arguments: Option<&Value>,
) -> RiskResult {
    let opened = crate::config::tool_names::opened_arguments(tool_name, arguments, app_id);
    let call =
        crate::config::tool_names::resolve_tool_call(tool_name, opened.as_deref(), app_id, mcp_names, field_profiles);
    let crate::config::tool_names::ToolName { local: effective_name, mcp_server, .. } = call.tool;
    let arguments = call.arguments.as_deref();
    let lookup_id = field_profiles.and_then(|set| {
        set.resolve_tool_id_with_profile(effective_name, app_id, mcp_server)
    });
    let tool_id = lookup_id.as_ref().map(|m| m.tool_id.clone());
    let profile_id = lookup_id.as_ref().and_then(|m| m.profile_id.clone());

    let scoped: Vec<&Rule> = extract_for_each_tool(
        rules,
        Phase::Response,
        Scope::ToolCalls,
        RuleAxes {
            model,
            app_id,
            ..Default::default()
        },
    )
    .into_iter()
    .filter(|rule| applies_to_server(rule, mcp_server))
    .collect();
    let resolver = ToolCallResolver {
        name: effective_name,
        arguments,
        field_profiles,
        app_id,
        mcp_server,
        tool_id: tool_id.as_deref(),
    };
    // A shell call that only applies a patch is also read as the patch tool,
    // and that reading can only add a block (`patch_block`).
    let own = scoped.iter().find(|rule| evaluate(rule, &resolver));
    if own.is_none_or(|rule| rule.action.kind() != ActionKind::Block)
        && let Some(block) = patch_block(&scoped, &resolver)
        && (block.action.kind() == ActionKind::Block || own.is_none_or(|rule| !rule.action.kind().restricts()))
    {
        return rule_to_result(block, tool_id, profile_id);
    }
    if let Some(rule) = own {
        return rule_to_result(rule, tool_id, profile_id);
    }
    RiskResult {
        id: None,
        risk: "unknown".to_string(),
        title: None,
        description: None,
        action: "allow".to_string(),
        pattern: None,
        profile_id,
        tool_id,
        not_applied: false,
        would_rewrite: None,
        asked: None,
        rewritten_by: None,
    }
}

fn rule_to_result(rule: &Rule, tool_id: Option<String>, profile_id: Option<String>) -> RiskResult {
    RiskResult {
        id: Some(rule.id.clone()),
        risk: rule.risk.clone(),
        title: rule.title.clone(),
        description: rule.description.clone(),
        action: action_str(&rule.action),
        pattern: pattern_summary(rule),
        profile_id,
        tool_id,
        not_applied: false,
        would_rewrite: None,
        asked: None,
        rewritten_by: None,
    }
}

fn action_str(a: &RuleAction) -> String {
    match a {
        RuleAction::Classify => "classify".to_string(),
        RuleAction::Block => "block".to_string(),
        RuleAction::Ask => "ask".to_string(),
        RuleAction::Replace { .. } => "replace".to_string(),
        RuleAction::Substitute { .. } => "substitute".to_string(),
        RuleAction::InterceptOnly { .. } => "intercept_only".to_string(),
    }
}

fn pattern_summary(rule: &Rule) -> Option<String> {
    rule.conditions.first().map(|c| match c.op {
        Op::Glob | Op::Regex | Op::Equals | Op::Detector => {
            c.value.as_str().unwrap_or("").to_string()
        }
        Op::ContainsAny | Op::ContainsWordAny | Op::In => c
            .value
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
    })
}

// ─── Glob matcher (kept public — used by `model_filter` consumers) ───

/// Match a value against a pipe-separated case-insensitive glob pattern.
/// Each alternative supports `*` (all), `*suffix`, `prefix*`, `*contains*`,
/// or exact match.
pub fn matches_glob(value: &str, pattern: &str) -> bool {
    pattern.split('|').any(|alt| matches_single_glob(value, alt.trim()))
}

fn matches_single_glob(value: &str, pattern: &str) -> bool {
    let v = value.to_lowercase();
    let p = pattern.to_lowercase();
    if p == "*" {
        return true;
    }
    let starts = p.starts_with('*');
    let ends = p.ends_with('*');
    let trimmed = p.trim_matches('*');
    match (starts, ends) {
        (true, true) => v.contains(trimmed),
        (true, false) => v.ends_with(trimmed),
        (false, true) => v.starts_with(trimmed),
        (false, false) => v == p,
    }
}

/// Substring scan with word-boundary anchoring on both ends. A "word
/// character" is ASCII `[A-Za-z0-9_]`; non-ASCII bytes (UTF-8 continuation
/// bytes, accented chars, CJK, etc.) are treated as non-word boundaries —
/// `"caféreboot"` will match needle `"reboot"`. This is a deliberate trade
/// for the dominant use case (matching ASCII shell/SQL keywords against
/// free text); operators needing strict Unicode word semantics should use
/// `Op::Regex` with `\b`. Both `haystack` and `needle` must already be
/// lowercased — the caller does that once for the whole condition.
fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    // Walk every byte position where `needle` could start.
    for i in 0..=h.len() - n.len() {
        if &h[i..i + n.len()] != n {
            continue;
        }
        // Boundary check: position before needle must be non-word (or start);
        // position after needle must be non-word (or end).
        let left_ok = i == 0 || !is_word(h[i - 1]);
        let right_ok = i + n.len() == h.len() || !is_word(h[i + n.len()]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// Compiled `Op::Regex` patterns, keyed by the pattern itself.
///
/// `condition_matches` runs per tool call **per resolved form**, and the shell
/// normaliser emits several forms for one command — so compiling the pattern
/// inline put a regex parser on the request path, once per form. It stayed
/// unnoticed while only operator-authored rules used `regex`; a seeded builtin
/// matching every `shell_exec` call does not have that luxury.
///
/// The key space is every pattern this process has ever **evaluated**, not the
/// rules that currently exist: an operator iterating on a regex rule leaves the
/// superseded pattern behind, and nothing here observes a config apply to drop
/// it. That is why the map is capped — past the cap it stops inserting and falls
/// back to compiling inline, so the steady state is bounded while the hot path
/// stays cached. Tenant-authored input must never be able to grow a global map
/// without limit.
///
/// An invalid pattern caches as `None`, so a rule that cannot compile costs one
/// failed parse rather than one per request; it still matches nothing, which is
/// the same fail-open reading the inline compile had.
///
/// `Arc<Regex>` rather than `Regex`: the crate's `Clone` allocates a fresh
/// lazy-DFA cache pool, so handing out a clone per call would re-warm the DFA
/// every time and give back much of what the cache saves.
static COMPILED_REGEXES: std::sync::LazyLock<dashmap::DashMap<String, Option<Arc<Regex>>>> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// Distinct patterns held before the cache stops growing. Far above any real
/// rule set; it exists so a pathological edit loop cannot grow the map forever.
const MAX_COMPILED_REGEXES: usize = 4096;

fn compiled_regex(pattern: &str) -> Option<Arc<Regex>> {
    if let Some(hit) = COMPILED_REGEXES.get(pattern) {
        return hit.clone();
    }
    let compiled = Regex::new(pattern).ok().map(Arc::new);
    if COMPILED_REGEXES.len() < MAX_COMPILED_REGEXES {
        COMPILED_REGEXES.insert(pattern.to_string(), compiled.clone());
    }
    compiled
}

fn condition_matches(cond: &MatchCondition, value: &str) -> bool {
    match cond.op {
        Op::Glob => {
            let pat = cond.value.as_str().unwrap_or("");
            !pat.is_empty() && matches_glob(value, pat)
        }
        Op::ContainsAny => {
            let v_lower = value.to_lowercase();
            cond.value
                .as_array()
                .map(|arr| {
                    arr.iter().any(|s| {
                        let needle = s.as_str().unwrap_or("").to_lowercase();
                        !needle.is_empty() && v_lower.contains(&needle)
                    })
                })
                .unwrap_or(false)
        }
        Op::ContainsWordAny => {
            let v_lower = value.to_lowercase();
            cond.value
                .as_array()
                .map(|arr| {
                    arr.iter().any(|s| {
                        let needle = s.as_str().unwrap_or("").to_lowercase();
                        !needle.is_empty() && contains_word(&v_lower, &needle)
                    })
                })
                .unwrap_or(false)
        }
        Op::Regex => {
            let pat = cond.value.as_str().unwrap_or("");
            !pat.is_empty() && compiled_regex(pat).is_some_and(|rx| rx.is_match(value))
        }
        Op::Equals => {
            let pat = cond.value.as_str().unwrap_or("");
            !pat.is_empty() && value == pat
        }
        Op::In => cond
            .value
            .as_array()
            .map(|arr| {
                arr.iter()
                    .any(|s| s.as_str().is_some_and(|needle| !needle.is_empty() && needle == value))
            })
            .unwrap_or(false),
        // A detector this build doesn't implement does NOT match: validation
        // refuses to store an unknown name, so reaching here means a rule from
        // a newer admin, and matching everything would deny every call the
        // rule sees. See `tool_rules_detectors`.
        Op::Detector => cond
            .value
            .as_str()
            .and_then(|name| crate::config::tool_rules_detectors::detect(name, value))
            .unwrap_or(false),
    }
}

// ─── Validation (admin-write entry point) ───────────────────────────

#[derive(Debug)]
pub enum ValidationError {
    /// `(phase, scope, action.kind)` is not a permitted combination.
    ScopeForbidsAction {
        phase: Phase,
        scope: Scope,
        action: ActionKind,
    },
    /// A condition's `target` isn't in the allowed set for this scope.
    InvalidTarget { target: String, scope: Scope },
    /// `op` is reserved for `target: tool_id` and used elsewhere (or
    /// vice-versa: a tool_id condition with the wrong op).
    InvalidOpForTarget { target: String, op: Op },
    /// A regex (in a condition or action) failed to compile.
    InvalidRegex { which: String, error: String },
    /// `risk` field empty or not one of the recognised levels.
    InvalidRiskLevel { value: String },
    /// `op == "contains_any"` (or `in`) but `value` isn't a non-empty array of strings.
    InvalidArrayValue,
    /// `op` requires a string `value` but got something else.
    InvalidScalarValue { target: String, op: Op },
    /// `model_filter` was set to an empty string — would silently exclude
    /// every model from the rule. Use `null` to clear instead.
    InvalidModelFilter,
    /// `app_filter` was set to an empty string. Use `null` to clear instead.
    InvalidAppFilter,
    /// `mcp_server_filter` was set to an empty string. Use `null` to clear instead.
    InvalidMcpServerFilter,
    /// `a2a_agent_filter` was set to an empty string. Use `null` to clear instead.
    InvalidA2aAgentFilter,
    /// A needle carries the structural form separator (`\u{0}`). No canonical
    /// value can contain one — `tool_rules_normalize::apply_forms` strips it
    /// coming and going, because the separator is what tells one canonical form
    /// from the next — so such a rule would store, display and never fire.
    NeedleCarriesFormSeparator { target: String },
    /// `op == "detector"` but `value` doesn't name a detector this build
    /// implements. Refused at write time, because a rule naming an unknown
    /// detector would validate and then never fire.
    UnknownDetector { name: String },
    /// `Replace` action with no `regex`, no `with`, and `drop: false` —
    /// equivalent to wholesale-replacing matched content with the default
    /// `[redacted]` sentinel. Almost always an operator footgun: require an
    /// explicit choice of one of (regex+with) | (with) | (drop: true).
    AmbiguousReplaceAction,
    /// `outside_sandbox_only` on a rule that does not block. A matching
    /// classify or replace can end the evaluation, so ahead of a block it
    /// would let through from outside what the block refuses inside.
    OutsideSandboxOnlyNeedsBlock { action: ActionKind },
    /// A model or app filter on a rule that asks. The MCP gateway asks, and an MCP
    /// call states no model and not always its client: the rule would be passed over
    /// there.
    AskTakesNoFilter { filter: &'static str },
}

const VALID_RISK_LEVELS: &[&str] = &["safe", "caution", "danger", "unknown"];

/// Validate `(phase, scope, action.kind)` is allowed.
pub fn scope_allows_action(phase: Phase, scope: Scope, action: ActionKind) -> bool {
    use ActionKind::*;
    use Phase::*;
    use Scope::*;
    matches!(
        (phase, scope, action),
        (
            Request,
            ToolDefinitions,
            Block | Classify | Substitute | InterceptOnly
        ) | (Request, ToolResults, Replace | Classify)
            | (Response, ToolCalls, Block | Ask | Replace | Classify)
            | (Request, ResourceReads, Block | Replace | Classify)
            | (Response, ResourceReads, Replace | Classify)
            | (Request, PromptInvocations, Block | Replace | Classify)
            // An agent call can be refused before it leaves the gateway; the
            // reply cannot — the remote agent has already done the work — so
            // the response phase rewrites content (`Replace`, `drop` included)
            // rather than pretending the call never happened.
            | (Request, AgentCalls, Block | Replace | Classify)
            | (Response, AgentCalls, Replace | Classify)
    )
}

/// Whether a target names one canonical argument field — `arg.<f>` with a
/// non-empty `<f>`.
///
/// The bare prefix is refused rather than stored: the canonical field is then
/// the empty string, which no argument map holds, so the rule would validate,
/// display, and never match anything. The same module already refuses an empty
/// `app_filter` / `mcp_server` / `server_type` for that reason — a `block` rule
/// that can never fire reads as protection that is not there.
fn arg_target_names_a_field(target: &str) -> bool {
    target
        .strip_prefix("arg.")
        .is_some_and(|field| !field.is_empty())
}

pub fn scope_allows_target(scope: Scope, target: &str) -> bool {
    match scope {
        Scope::ToolDefinitions => target == "tool_id",
        Scope::ToolResults => {
            target == "tool_id"
                || target == "any_arg"
                || target == "content"
                || arg_target_names_a_field(target)
                || parse_argv_target(target).is_some()
                || target == "command"
        }
        Scope::ToolCalls => {
            target == "tool_id"
                || target == "any_arg"
                || arg_target_names_a_field(target)
                || parse_argv_target(target).is_some()
                || target == "command"
        }
        Scope::ResourceReads => {
            target == "resource_id"
                || target == "uri"
                || target == "content"
                || arg_target_names_a_field(target)
        }
        Scope::PromptInvocations => target == "prompt_id" || arg_target_names_a_field(target),
        Scope::AgentCalls => target == "content" || target == "data",
    }
}

/// Whether a target is compared with an operator.
///
/// `equals` and `in` are for the canonical ids (`tool_id`, `resource_id`,
/// `prompt_id`), which take nothing else: they have no fuzzy-match semantics.
/// `argv` / `argv[n]` resolve to whole shell tokens rather than free text, so an
/// exact match means something there (`argv[0] in ["rm", "mkfs"]`) that it does
/// not on prose; a token is still a string, so they take every other operator too.
fn target_allows_op(target: &str, op: Op) -> bool {
    let exact = matches!(op, Op::Equals | Op::In);
    match target {
        "tool_id" | "resource_id" | "prompt_id" => exact,
        _ => !exact || parse_argv_target(target).is_some(),
    }
}

/// What a rule can be made of at one phase and scope, for an editor to offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RuleChoices {
    pub phase: Phase,
    pub scope: Scope,
    pub actions: Vec<ActionKind>,
    pub targets: Vec<TargetChoice>,
}

/// One thing a condition can read, and how it can be compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct TargetChoice {
    /// As it is written, `arg.<field>` and `argv[<n>]` standing for every field
    /// and every position.
    pub target: String,
    pub ops: Vec<Op>,
}

/// Every phase and scope a rule can have, with what [`validate`] takes there: the
/// answer is made by the functions it refuses with, never written twice.
pub fn rule_choices() -> Vec<RuleChoices> {
    const SCOPES: [Scope; 6] = [
        Scope::ToolDefinitions, Scope::ToolCalls, Scope::ToolResults,
        Scope::ResourceReads, Scope::PromptInvocations, Scope::AgentCalls,
    ];
    // The first one is what an editor starts with.
    const ACTIONS: [ActionKind; 6] = [
        ActionKind::Classify, ActionKind::Ask, ActionKind::Block,
        ActionKind::Replace, ActionKind::Substitute, ActionKind::InterceptOnly,
    ];
    const OPS: [Op; 7] = [Op::Equals, Op::In, Op::Glob, Op::Regex, Op::ContainsAny, Op::ContainsWordAny, Op::Detector];
    // As shown, and one of its kind to try.
    const TARGETS: [(&str, &str); 11] = [
        ("tool_id", "tool_id"), ("resource_id", "resource_id"), ("prompt_id", "prompt_id"), ("uri", "uri"),
        ("any_arg", "any_arg"), ("arg.<field>", "arg.field"), ("argv", "argv"), ("argv[<n>]", "argv[0]"),
        ("command", "command"), ("content", "content"), ("data", "data"),
    ];
    let mut choices = Vec::new();
    for phase in [Phase::Request, Phase::Response] {
        for scope in SCOPES {
            let actions: Vec<_> = ACTIONS.into_iter().filter(|a| scope_allows_action(phase, scope, *a)).collect();
            if actions.is_empty() {
                continue;
            }
            let targets = TARGETS
                .iter()
                .filter(|(_, one)| scope_allows_target(scope, one))
                .map(|(shown, one)| TargetChoice {
                    target: (*shown).to_string(),
                    ops: OPS.into_iter().filter(|op| target_allows_op(one, *op)).collect(),
                })
                .collect();
            choices.push(RuleChoices { phase, scope, actions, targets });
        }
    }
    choices
}

pub fn validate(rule: &Rule) -> Result<(), ValidationError> {
    if !VALID_RISK_LEVELS.contains(&rule.risk.as_str()) {
        return Err(ValidationError::InvalidRiskLevel {
            value: rule.risk.clone(),
        });
    }
    if !scope_allows_action(rule.phase, rule.scope, rule.action.kind()) {
        return Err(ValidationError::ScopeForbidsAction {
            phase: rule.phase,
            scope: rule.scope,
            action: rule.action.kind(),
        });
    }
    if rule.outside_sandbox_only && rule.action.kind() != ActionKind::Block {
        return Err(ValidationError::OutsideSandboxOnlyNeedsBlock { action: rule.action.kind() });
    }
    if rule.action.kind() == ActionKind::Ask {
        for (filter, value) in [("model_filter", &rule.model_filter), ("app_filter", &rule.app_filter)] {
            if value.is_some() {
                return Err(ValidationError::AskTakesNoFilter { filter });
            }
        }
    }
    if let Some(filter) = &rule.model_filter
        && filter.trim().is_empty()
    {
        return Err(ValidationError::InvalidModelFilter);
    }
    if let Some(filter) = &rule.app_filter
        && filter.trim().is_empty()
    {
        return Err(ValidationError::InvalidAppFilter);
    }
    if let Some(filter) = &rule.mcp_server_filter
        && filter.trim().is_empty()
    {
        return Err(ValidationError::InvalidMcpServerFilter);
    }
    if let Some(filter) = &rule.a2a_agent_filter
        && filter.trim().is_empty()
    {
        return Err(ValidationError::InvalidA2aAgentFilter);
    }
    for cond in &rule.conditions {
        if !scope_allows_target(rule.scope, &cond.target) {
            return Err(ValidationError::InvalidTarget {
                target: cond.target.clone(),
                scope: rule.scope,
            });
        }
        if !target_allows_op(&cond.target, cond.op) {
            return Err(ValidationError::InvalidOpForTarget {
                target: cond.target.clone(),
                op: cond.op,
            });
        }
        match cond.op {
            Op::Glob | Op::Regex | Op::Equals => {
                if cond.value.as_str().map(|s| s.is_empty()).unwrap_or(true) {
                    return Err(ValidationError::InvalidScalarValue {
                        target: cond.target.clone(),
                        op: cond.op,
                    });
                }
                if matches!(cond.op, Op::Regex)
                    && let Some(s) = cond.value.as_str()
                    && let Err(e) = Regex::new(s)
                {
                    return Err(ValidationError::InvalidRegex {
                        which: format!("match[{}].value (regex)", cond.target),
                        error: e.to_string(),
                    });
                }
            }
            Op::ContainsAny | Op::ContainsWordAny | Op::In => {
                let arr = cond.value.as_array().ok_or(ValidationError::InvalidArrayValue)?;
                if arr.is_empty()
                    || !arr.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                {
                    return Err(ValidationError::InvalidArrayValue);
                }
            }
            Op::Detector => {
                let name = cond.value.as_str().unwrap_or("");
                if !crate::config::tool_rules_detectors::is_known(name) {
                    return Err(ValidationError::UnknownDetector {
                        name: name.to_string(),
                    });
                }
            }
        }
        // A needle carrying the form separator can never match anything: the
        // canonicalisers strip it from every value the matcher sees, precisely
        // so nothing but the engine can say where one form ends. Refused for
        // the same reason as an empty filter above — a rule that stores and
        // then silently never fires reads as protection that is not there.
        let carries_separator = match &cond.value {
            Value::String(s) => s.contains(crate::config::tool_rules_normalize::MULTIFORM_SEP),
            Value::Array(items) => items.iter().any(|v| {
                v.as_str().is_some_and(|s| {
                    s.contains(crate::config::tool_rules_normalize::MULTIFORM_SEP)
                })
            }),
            _ => false,
        };
        if carries_separator {
            return Err(ValidationError::NeedleCarriesFormSeparator {
                target: cond.target.clone(),
            });
        }
    }
    if let RuleAction::Replace { regex, with, drop } = &rule.action {
        if let Some(rx) = regex
            && let Err(e) = Regex::new(rx)
        {
            return Err(ValidationError::InvalidRegex {
                which: "action.regex".to_string(),
                error: e.to_string(),
            });
        }
        // Reject the all-defaults Replace — operator must explicitly pick
        // one of (regex+with) | (with) | (drop: true). Empty `with` strings
        // are tolerated when paired with a regex (capture-group-only rewrite)
        // but not standalone, since that's identical to the default sentinel
        // and was almost certainly unintentional.
        let has_explicit_choice = regex.is_some() || with.is_some() || *drop;
        if !has_explicit_choice {
            return Err(ValidationError::AmbiguousReplaceAction);
        }
    }
    Ok(())
}

// ─── Field profiles (per-(tool, app|mcp, field) registry) ───────────

/// Maps a raw `(tool_name, app_id|mcp_server)` to a canonical `tool_id`,
/// and per-arg `field` to the wire field + normaliser. Operators register
/// these per-client so a single rule (`tool_id = read_file`,
/// `arg.path glob /etc/*`) catches every client's variant of the same
/// conceptual tool, and so obfuscation tricks (whitespace, percent-encoding,
/// case) are defeated by the normaliser before matching.
///
/// Disambiguation: `server_type`, `mcp_server`, and `app_filter` are mutually
/// exclusive on a given profile. A profile sets exactly one (or none, for a
/// generic fallback). Lookup precedence is:
///   1. `server_type` matches an inbound `DomainTool.server_type` (Anthropic
///      `web_search_20250305`, OpenAI Responses `web_search_preview`, Gemini
///      `google_search`, …)
///   2. `mcp_server` matches the parsed MCP namespace
///   3. `app_filter` matches the request's app_id
///   4. Generic (none set)
///
/// Then by `priority` ASC, then by load position.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FieldProfile {
    /// Stable operator-visible identifier (e.g. `TFP-claude-Bash-command`).
    /// Surfaces in the discovery/registration UI and audit-style logs so
    /// reviewers can trace why a field was canonicalised a specific way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Human-readable description ("Claude Code Bash tool — shell command").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Provenance tag, e.g. `"claude-code:builtin"`, `"mcp-registry:filesystem@1.0"`.
    /// Display-only — the engine doesn't read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Canonical concept identifier (e.g. `shell_exec`, `read_file`). Rules
    /// pivot on this id rather than tool-name globs. Free-form string —
    /// `tool_ids.json` is documentation, not an enforced enum.
    pub tool_id: String,
    /// Pipe-separated case-insensitive glob over tool names. Same syntax as
    /// `Rule.match[].value` for `glob` conditions. For MCP-namespaced tools
    /// (`mcp__<server>__<tool>`), this matches the unprefixed local name —
    /// `mcp_server` carries the server identity separately.
    pub tool_pattern: String,
    /// Optional pipe-separated glob over the request's `app_id`. Mutually
    /// exclusive with `mcp_server` — a profile is either app-scoped or
    /// MCP-server-scoped, never both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<String>,
    /// Optional MCP server identifier. When set, this profile only matches a
    /// tool of that server (case-insensitively), as the gateway reads it from
    /// the tool's name: for a tool of a gateway virtual server, the upstream
    /// server behind its route; for one the client runs itself, the `<server>`
    /// of `mcp__<server>__<local>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    /// Optional server-side server-tool discriminator. When set, this
    /// profile matches only when the inbound `DomainTool.server_type`
    /// equals this value (case-insensitively) — covers Anthropic
    /// `web_search_20250305`, OpenAI Responses `web_search_preview`,
    /// Gemini `google_search`, and any future native server-tool. The
    /// `ServerType` precedence tier outranks `mcp_server`, `app_filter`,
    /// and generic; consult `lookup_with_server_type` /
    /// `resolve_tool_id_for_definition` to drive the lookup with a
    /// `server_type` hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
    /// Canonical arg field name (e.g. `command`, `url`, `path`). Rules
    /// reference this in `arg.<field>` conditions. The engine maps this to
    /// `wire_field` (or `field` when `wire_field` is unset) when fetching
    /// the value from `arguments`.
    pub field: String,
    /// Optional actual arg key on the wire. Defaults to `field` when null.
    /// Use this when the client emits a different name than the canonical:
    /// `field: "path"`, `wire_field: "target_file"` for Cursor, etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_field: Option<String>,
    /// Which normaliser to apply. Hardcoded set; unknown values fail
    /// deserialisation.
    pub normalizer: crate::config::tool_rules_normalize::Normalizer,
    /// Lower wins on overlapping `(tool_pattern, field)` matches. Default 100.
    /// Stable-sorted with array position as the tiebreaker so manual order
    /// still controls equal-priority entries.
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Server-managed: `true` on initial seed, `false` after the first PATCH/PUT.
    /// Mirrors [`Rule::is_builtin`]. Ignored on incoming client payloads.
    #[serde(default)]
    pub is_builtin: bool,
}

/// Result of a successful `(tool_name, app_id, mcp_server, field)` lookup.
#[derive(Debug, Clone)]
pub struct FieldMatch<'a> {
    pub tool_id: &'a str,
    pub wire_field: Option<&'a str>,
    pub normalizer: crate::config::tool_rules_normalize::Normalizer,
    pub profile_id: Option<&'a str>,
}

/// Result of a `(tool_name, app_id, mcp_server)` → tool_id lookup.
#[derive(Debug, Clone)]
pub struct ToolIdMatch {
    pub tool_id: String,
    pub profile_id: Option<String>,
}

/// Pre-sorted bag of [`FieldProfile`]s. Construct once per snapshot via
/// [`FieldProfileSet::new`]; lookup short-circuits literal `tool_pattern` /
/// `app_filter` profiles through a `(tier, scope, tool)` hash index and
/// only falls back to a glob walk for genuinely glob-shaped profiles.
#[derive(Debug, Clone, Default)]
pub struct FieldProfileSet {
    profiles: Vec<FieldProfile>,
    /// Hash index over profiles whose `tool_pattern` (and `app_filter` for
    /// App-tier profiles) is a literal — the 95th-percentile case. Keyed by
    /// `(tier, scope_key_lower, tool_pattern_lower)` where `scope_key_lower`
    /// is the lowercased `mcp_server` (Mcp tier), the lowercased `app_filter`
    /// (App tier), or `""` (Generic tier). Each value is the list of profile
    /// indices that share the key, kept in pre-sorted `(priority, position)`
    /// order so `first()` is the highest-priority literal match.
    literal_index: std::collections::HashMap<(Specificity, String, String), Vec<usize>>,
    /// Indices into `profiles` for non-literal profiles (`*` / `|` in
    /// `tool_pattern`, or `*` / `|` in `app_filter`). Walked as a fallback
    /// when the literal index probe misses. Kept in **ascending order** —
    /// because `new()` builds it inside `profiles.iter().enumerate()` over
    /// a `profiles` Vec already sorted by `(priority, original-position)`,
    /// each `push(i)` lands at a strictly larger index than the previous,
    /// so `.find()` over this Vec returns the highest-priority glob match.
    glob_indices: Vec<usize>,
}

impl FieldProfileSet {
    /// Build from an unsorted list. Stable-sorts by `(priority, original
    /// position)` so deterministic conflict resolution falls out of
    /// iteration order, then partitions profiles into a literal-pattern hash
    /// index and a glob-fallback list.
    pub fn new(mut profiles: Vec<FieldProfile>) -> Self {
        let mut indexed: Vec<(usize, FieldProfile)> = profiles.drain(..).enumerate().collect();
        indexed.sort_by_key(|(idx, p)| (p.priority, *idx));
        let profiles: Vec<FieldProfile> = indexed.into_iter().map(|(_, p)| p).collect();

        let mut literal_index: std::collections::HashMap<
            (Specificity, String, String),
            Vec<usize>,
        > = std::collections::HashMap::new();
        let mut glob_indices: Vec<usize> = Vec::new();
        for (i, p) in profiles.iter().enumerate() {
            let tier = profile_specificity(p);
            let tool_alts = pattern_alternates(&p.tool_pattern);
            let tool_literal_only = !tool_alts.is_empty()
                && tool_alts.iter().all(|a| alternate_is_literal(a));
            let scope_alts: Vec<String> = match tier {
                Specificity::ServerType => p
                    .server_type
                    .as_deref()
                    .map(|s| vec![undated(s).to_ascii_lowercase()])
                    .unwrap_or_default(),
                Specificity::Mcp => p
                    .mcp_server
                    .as_deref()
                    .map(|s| vec![s.to_ascii_lowercase()])
                    .unwrap_or_default(),
                Specificity::App => p
                    .app_filter
                    .as_deref()
                    .map(|f| {
                        pattern_alternates(f)
                            .into_iter()
                            .map(|a| a.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default(),
                Specificity::Generic => vec![String::new()],
            };
            let scope_literal_only = match tier {
                Specificity::ServerType => true,
                Specificity::Mcp => true,
                Specificity::App => !scope_alts.is_empty()
                    && p.app_filter
                        .as_deref()
                        .is_some_and(|f| pattern_alternates(f).iter().all(|a| alternate_is_literal(a))),
                Specificity::Generic => true,
            };
            // Index every (scope_alt, tool_alt) pair as a literal key when
            // both sides are pure-literal. Patterns with any `*` or App-tier
            // glob filters fall through to `glob_indices`. A profile can be
            // in BOTH the literal index AND glob_indices if only some
            // alternates are literal — find/lookup pick the higher-priority
            // (lower-index) match between the two paths so this can't double-
            // count.
            if tool_literal_only && scope_literal_only {
                for scope_key in &scope_alts {
                    for alt in &tool_alts {
                        let tool_key = alt.to_ascii_lowercase();
                        literal_index
                            .entry((tier, scope_key.clone(), tool_key))
                            .or_default()
                            .push(i);
                    }
                }
            } else {
                glob_indices.push(i);
            }
        }

        Self { profiles, literal_index, glob_indices }
    }

    /// Resolve `(tool_name, app_id, mcp_server, canonical_field)` to a
    /// matching profile. Returns the canonical `tool_id`, the `wire_field`
    /// to fetch from `arguments`, the normaliser, and the matched profile
    /// id. Precedence: `server_type > mcp > app > generic` (the `server_type`
    /// tier never fires through this entry point — it has no `server_type`
    /// argument; use [`lookup_with_server_type`] when the caller has a
    /// server-tool discriminator). Then by `priority` ASC, then by load
    /// position.
    pub fn lookup(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        canonical_field: &str,
    ) -> Option<FieldMatch<'_>> {
        self.lookup_with_server_type(tool_name, app_id, mcp_server, None, canonical_field)
    }

    /// Variant of [`lookup`] that also pivots on the inbound tool's
    /// `server_type` (Anthropic `web_search_20250305`, OpenAI Responses
    /// `web_search_preview`, Gemini `google_search`, ...). Match precedence
    /// is `ServerType > Mcp > App > Generic` — a server-type entry wins
    /// over an app- or mcp-scoped profile that happens to match on name.
    /// Pass `server_type = None` for plain function-tool lookups (the
    /// `lookup` shorthand does this).
    pub fn lookup_with_server_type(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
        canonical_field: &str,
    ) -> Option<FieldMatch<'_>> {
        self.lookup_in(None, tool_name, app_id, mcp_server, server_type, canonical_field)
    }

    /// [`lookup_with_server_type`] among the entries whose argument `args` has,
    /// when given.
    fn lookup_in(
        &self,
        args: Option<&Value>,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
        canonical_field: &str,
    ) -> Option<FieldMatch<'_>> {
        let tool_lower = tool_name.to_ascii_lowercase();
        for tier in [
            Specificity::ServerType,
            Specificity::Mcp,
            Specificity::App,
            Specificity::Generic,
        ] {
            let scope_key = match self.scope_key_for(tier, app_id, mcp_server, server_type) {
                Some(s) => s,
                None => continue,
            };
            let literal_idx = self
                .literal_index
                .get(&(tier, scope_key, tool_lower.clone()))
                .and_then(|idxs| {
                    idxs.iter()
                        .copied()
                        .find(|&i| self.profiles[i].field == canonical_field && reads_one_of(&self.profiles[i], args))
                });
            let glob_idx = self.glob_indices.iter().copied().find(|&i| {
                let p = &self.profiles[i];
                profile_specificity(p) == tier
                    && p.field == canonical_field
                    && reads_one_of(p, args)
                    && profile_matches(p, tool_name, app_id, mcp_server, server_type)
            });
            let best = match (literal_idx, glob_idx) {
                (Some(l), Some(g)) => Some(l.min(g)),
                (Some(l), None) => Some(l),
                (None, Some(g)) => Some(g),
                (None, None) => None,
            };
            if let Some(i) = best {
                let p = &self.profiles[i];
                return Some(FieldMatch {
                    tool_id: &p.tool_id,
                    wire_field: p.wire_field.as_deref(),
                    normalizer: p.normalizer,
                    profile_id: p.id.as_deref(),
                });
            }
        }
        None
    }

    /// Resolve `(tool_name, app_id, mcp_server)` to a `tool_id` without
    /// requiring a specific field. Returns the first matching profile's
    /// `tool_id` under the same precedence rules as [`lookup`]; useful for
    /// classifying tools that don't expose any matching field (or for the
    /// `target: tool_id` resolver).
    pub fn resolve_tool_id<'a>(
        &'a self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
    ) -> Option<&'a str> {
        self.find_tool_profile(tool_name, app_id, mcp_server, None)
            .map(|p| p.tool_id.as_str())
    }

    /// Same as [`resolve_tool_id`] but returns the owned ids together so
    /// callers can surface the resolving profile id alongside the tool_id.
    pub fn resolve_tool_id_with_profile(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
    ) -> Option<ToolIdMatch> {
        self.find_tool_profile(tool_name, app_id, mcp_server, None)
            .map(|p| ToolIdMatch {
                tool_id: p.tool_id.clone(),
                profile_id: p.id.clone(),
            })
    }

    /// Server-type-aware variant of [`resolve_tool_id_with_profile`]. Used by
    /// the tool-policy walker on inbound `DomainTool` lookups so server-tools
    /// (`web_search_20250305`, `web_search_preview`, ...) canonicalise to
    /// `web_search` / `web_fetch` regardless of the wire `name` the client
    /// chose. `server_type = None` falls back to the same precedence as
    /// [`resolve_tool_id_with_profile`].
    pub fn resolve_tool_id_for_definition(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
    ) -> Option<ToolIdMatch> {
        self.find_tool_profile(tool_name, app_id, mcp_server, server_type)
            .map(|p| ToolIdMatch {
                tool_id: p.tool_id.clone(),
                profile_id: p.id.clone(),
            })
    }

    /// Whether an App-tier profile of `app_id` or a Generic profile names
    /// `tool_name` LITERALLY (one `tool_pattern` alternate equal to it, case
    /// folded): a tool the client itself is known to define under that whole
    /// name. A glob alternate never counts — `web*` says nothing about whether
    /// `web_fetch` is the client's own tool.
    pub fn names_tool_literally(&self, tool_name: &str, app_id: Option<&str>) -> bool {
        self.profiles.iter().any(|p| {
            let in_scope = match profile_specificity(p) {
                Specificity::Generic => true,
                Specificity::App => match (app_id, p.app_filter.as_deref()) {
                    (Some(app), Some(filter)) => matches_glob(app, filter),
                    _ => false,
                },
                Specificity::ServerType | Specificity::Mcp => false,
            };
            in_scope
                && pattern_alternates(&p.tool_pattern)
                    .iter()
                    .any(|alt| alternate_is_literal(alt) && alt.eq_ignore_ascii_case(tool_name))
        })
    }

    fn find_tool_profile(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
    ) -> Option<&FieldProfile> {
        let tool_lower = tool_name.to_ascii_lowercase();
        for tier in [
            Specificity::ServerType,
            Specificity::Mcp,
            Specificity::App,
            Specificity::Generic,
        ] {
            let scope_key = match self.scope_key_for(tier, app_id, mcp_server, server_type) {
                Some(s) => s,
                None => continue,
            };
            let literal_idx = self
                .literal_index
                .get(&(tier, scope_key, tool_lower.clone()))
                .and_then(|idxs| idxs.first().copied());
            let glob_idx = self.glob_indices.iter().copied().find(|&i| {
                let p = &self.profiles[i];
                profile_specificity(p) == tier
                    && profile_matches(p, tool_name, app_id, mcp_server, server_type)
            });
            let best = match (literal_idx, glob_idx) {
                (Some(l), Some(g)) => Some(l.min(g)),
                (Some(l), None) => Some(l),
                (None, Some(g)) => Some(g),
                (None, None) => None,
            };
            if let Some(i) = best {
                return Some(&self.profiles[i]);
            }
        }
        None
    }

    /// Compute the literal-index probe scope_key for a tier given the request
    /// context. Returns `None` when the tier is unreachable (e.g. App tier
    /// with no `app_id` — `profile_matches` would also reject every profile).
    fn scope_key_for(
        &self,
        tier: Specificity,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
    ) -> Option<String> {
        match tier {
            Specificity::ServerType => server_type.map(|s| undated(s).to_ascii_lowercase()),
            Specificity::Mcp => mcp_server.map(|s| s.to_ascii_lowercase()),
            Specificity::App => app_id.map(|s| s.to_ascii_lowercase()),
            Specificity::Generic => Some(String::new()),
        }
    }

    /// Resolve `(tool_name, app_id, mcp_server)` to every matching profile,
    /// one per distinct canonical `field`. Used by `target: "any_arg"` to
    /// scan every profile-known arg of a tool in a single rule condition.
    /// Tier precedence (server_type > mcp > app > generic) wins per-field:
    /// once a higher tier registers a profile for `field=path`, lower-tier
    /// profiles for the same field are shadowed. Within a tier, the
    /// lowest-priority-index profile (the one `lookup` would also pick) wins.
    /// Result is sorted by canonical field for deterministic audit / snapshot
    /// behaviour.
    pub fn lookup_all_fields(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
    ) -> Vec<(String, FieldMatch<'_>)> {
        self.lookup_all_fields_with_server_type(tool_name, app_id, mcp_server, None)
    }

    /// Server-type-aware variant of [`lookup_all_fields`].
    pub fn lookup_all_fields_with_server_type(
        &self,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
    ) -> Vec<(String, FieldMatch<'_>)> {
        self.lookup_all_fields_in(None, tool_name, app_id, mcp_server, server_type)
    }

    /// [`lookup_all_fields`] among the entries whose argument `args` has, when
    /// given.
    fn lookup_all_fields_in(
        &self,
        args: Option<&Value>,
        tool_name: &str,
        app_id: Option<&str>,
        mcp_server: Option<&str>,
        server_type: Option<&str>,
    ) -> Vec<(String, FieldMatch<'_>)> {
        let tool_lower = tool_name.to_ascii_lowercase();
        let mut by_field: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for tier in [
            Specificity::ServerType,
            Specificity::Mcp,
            Specificity::App,
            Specificity::Generic,
        ] {
            let scope_key = match self.scope_key_for(tier, app_id, mcp_server, server_type) {
                Some(s) => s,
                None => continue,
            };
            let mut candidates: Vec<usize> = self
                .literal_index
                .get(&(tier, scope_key, tool_lower.clone()))
                .cloned()
                .unwrap_or_default();
            for &i in &self.glob_indices {
                let p = &self.profiles[i];
                if profile_specificity(p) == tier
                    && profile_matches(p, tool_name, app_id, mcp_server, server_type)
                {
                    candidates.push(i);
                }
            }
            candidates.retain(|&i| reads_one_of(&self.profiles[i], args));
            // Lower index == higher priority. Sort then `or_insert` keeps the
            // best candidate per field at this tier and shadows lower tiers.
            candidates.sort_unstable();
            for i in candidates {
                let field = self.profiles[i].field.clone();
                by_field.entry(field).or_insert(i);
            }
        }
        let mut out: Vec<(String, FieldMatch<'_>)> = by_field
            .into_iter()
            .map(|(field, i)| {
                let p = &self.profiles[i];
                (
                    field,
                    FieldMatch {
                        tool_id: &p.tool_id,
                        wire_field: p.wire_field.as_deref(),
                        normalizer: p.normalizer,
                        profile_id: p.id.as_deref(),
                    },
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn iter(&self) -> impl Iterator<Item = &FieldProfile> {
        self.profiles.iter()
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Specificity {
    /// Server-side server-tool discriminator. Profiles set
    /// `server_type` (e.g. `web_search_20250305`); inbound `DomainTool`
    /// lookups pivot here when the client's tool def carried that type.
    /// Highest-precedence tier — server-tools always canonicalise to a
    /// fixed `tool_id` regardless of the wire `name`.
    ServerType,
    Mcp,
    App,
    Generic,
}

/// Split a pattern on `|` into trimmed non-empty alternates. Pipe-alternation
/// is the only "compound" syntax in [`matches_glob`]; everything else is per-
/// alternate `matches_single_glob`. Pure-literal alternation can therefore be
/// indexed by registering each alternate as its own literal key.
fn pattern_alternates(pat: &str) -> Vec<&str> {
    pat.split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Detect a single alternate that is purely literal (no `*` wildcard).
fn alternate_is_literal(alt: &str) -> bool {
    !alt.contains('*')
}

/// Whether the argument `p` reads is one of `args`; with no `args`, always.
fn reads_one_of(p: &FieldProfile, args: Option<&Value>) -> bool {
    args.is_none_or(|args| args.get(p.wire_field.as_deref().unwrap_or(&p.field)).is_some())
}

fn profile_specificity(p: &FieldProfile) -> Specificity {
    if p.server_type.is_some() {
        Specificity::ServerType
    } else if p.mcp_server.is_some() {
        Specificity::Mcp
    } else if p.app_filter.is_some() {
        Specificity::App
    } else {
        Specificity::Generic
    }
}

/// A provider-run tool's type without its release date: providers version these
/// types by date (`web_search_20250305`, `web_search_preview_2025_03_11`), and a
/// new date is the same tool.
pub fn undated(server_type: &str) -> &str {
    let name = server_type.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_');
    let date = &server_type[name.len()..];
    if date.starts_with('_') && date.bytes().filter(u8::is_ascii_digit).count() == 8 { name } else { server_type }
}

/// Does this profile match `(tool_name, app_id, mcp_server, server_type)`?
/// Tool-pattern match always required; app/mcp/server_type gates apply per
/// profile specificity.
fn profile_matches(
    p: &FieldProfile,
    tool_name: &str,
    app_id: Option<&str>,
    mcp_server: Option<&str>,
    server_type: Option<&str>,
) -> bool {
    if !matches_glob(tool_name, &p.tool_pattern) {
        return false;
    }
    match (&p.server_type, &p.mcp_server, &p.app_filter) {
        (Some(want), _, _) => server_type.is_some_and(|s| undated(s).eq_ignore_ascii_case(undated(want))),
        (None, Some(want_server), _) => {
            mcp_server.is_some_and(|s| s.eq_ignore_ascii_case(want_server))
        }
        (None, None, Some(filter)) => app_id.is_some_and(|a| matches_glob(a, filter)),
        (None, None, None) => true,
    }
}

/// Validation failure modes for incoming `FieldProfile` writes. Mirrors the
/// shape of [`ValidationError`] but kept as a separate enum so the admin-side
/// `ApiErrorCode` mapping stays unambiguous.
#[derive(Debug)]
pub enum FieldProfileValidationError {
    /// `tool_pattern` is empty or all whitespace.
    EmptyToolPattern,
    /// `field` is empty or all whitespace.
    EmptyField,
    /// `field` contains characters that don't appear in JSON object keys
    /// commonly enough to matter — kept restrictive to catch typos like
    /// `arg.command` (the `arg.` prefix is rule-side syntax, not a field).
    InvalidFieldChar { ch: char },
    /// `tool_id` is empty.
    EmptyToolId,
    /// `tool_id` contains characters outside the conservative
    /// `[A-Za-z0-9_]` charset — keeps ids URL-safe and CSS-anchor-safe so
    /// the UI can deep-link by id.
    InvalidToolIdChar { ch: char },
    /// Both `app_filter` and `mcp_server` were set on the same profile.
    /// They are mutually exclusive (a profile is either app-scoped or
    /// mcp-server-scoped, never both).
    AppFilterMcpServerExclusive,
    /// `server_type` was set on the same profile as `app_filter` or
    /// `mcp_server`. The three scopes are mutually exclusive — a profile
    /// is either server-type-scoped, mcp-server-scoped, app-scoped, or
    /// generic, never a combination.
    ServerTypeScopeExclusive,
    /// An optional scope filter (`app_filter`, `mcp_server`, `server_type`)
    /// or `wire_field` was provided as an empty or whitespace-only string.
    /// Use `null` to clear instead — an empty filter would silently match
    /// nothing, making the profile dead config.
    EmptyScopeFilter { field: &'static str },
}

/// Validate a field profile at write time. Normaliser-kind validity is
/// enforced by serde at deserialisation; this only checks the human-author
/// fields.
pub fn validate_field_profile(p: &FieldProfile) -> Result<(), FieldProfileValidationError> {
    if p.tool_pattern.trim().is_empty() {
        return Err(FieldProfileValidationError::EmptyToolPattern);
    }
    if p.field.trim().is_empty() {
        return Err(FieldProfileValidationError::EmptyField);
    }
    for ch in p.field.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '_' {
            return Err(FieldProfileValidationError::InvalidFieldChar { ch });
        }
    }
    if p.tool_id.trim().is_empty() {
        return Err(FieldProfileValidationError::EmptyToolId);
    }
    for ch in p.tool_id.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '_' {
            return Err(FieldProfileValidationError::InvalidToolIdChar { ch });
        }
    }
    if p.app_filter.is_some() && p.mcp_server.is_some() {
        return Err(FieldProfileValidationError::AppFilterMcpServerExclusive);
    }
    if p.server_type.is_some() && (p.app_filter.is_some() || p.mcp_server.is_some()) {
        return Err(FieldProfileValidationError::ServerTypeScopeExclusive);
    }
    for (name, val) in [
        ("app_filter", &p.app_filter),
        ("mcp_server", &p.mcp_server),
        ("server_type", &p.server_type),
        ("wire_field", &p.wire_field),
    ] {
        if let Some(s) = val
            && s.trim().is_empty()
        {
            return Err(FieldProfileValidationError::EmptyScopeFilter { field: name });
        }
    }
    Ok(())
}

/// One known native server-tool wire tag — surfaced through the admin API so
/// the UI's `server_type` autocomplete tracks the canonical Rust source of
/// truth instead of a hard-coded copy. Operators can still author profiles
/// for unlisted providers; this is a suggestion list, not a closed set.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct KnownServerToolType {
    /// The wire-protocol tag stamped on `DomainTool.server_type` for this
    /// native server-tool.
    pub server_type: String,
    /// Human-readable provider name for UI display.
    pub label: String,
    /// One-line description for UI tooltips.
    pub description: String,
}

/// Canonical list of known native server-tool tags. Each entry corresponds to
/// a per-protocol parser site in `crates/streamscope-core/src/api/domain_request.rs`
/// that stamps `DomainTool.server_type` from the wire `type` field. Add a new
/// entry when a new provider's server-tool emitter lands.
pub fn known_server_tool_types() -> Vec<KnownServerToolType> {
    vec![
        KnownServerToolType {
            server_type: "web_search_20250305".to_string(),
            label: "Anthropic Messages".to_string(),
            description: "Anthropic's native web_search server-tool (date-versioned).".to_string(),
        },
        KnownServerToolType {
            server_type: "web_search_preview".to_string(),
            label: "OpenAI Responses".to_string(),
            description: "OpenAI Responses API's native web_search_preview server-tool.".to_string(),
        },
        KnownServerToolType {
            server_type: "google_search".to_string(),
            label: "Gemini".to_string(),
            description: "Google Gemini's native google_search server-tool.".to_string(),
        },
    ]
}

#[cfg(test)]
#[path = "tool_rules_tests.rs"]
mod tests;
