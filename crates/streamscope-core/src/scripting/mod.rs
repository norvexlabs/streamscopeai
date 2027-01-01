//! Transform programs: scripts that edit requests and responses.
//!
//! They operate on a `RequestContext` — a normalized,
//! text-only projection of `ApiRequest`. Scripts run as Python in a sandbox
//! with time and memory limits.
//!
//! Scripts are grouped by scope and run in fixed order:
//! **global → system_prompt → messages → tools**
//! Within each scope, scripts run by priority (lower number = first).

pub mod context;
pub mod regex_cache;
mod returned;
pub mod response_context;

pub use streamscope_sandbox::Budget;
use streamscope_sandbox::{Input, Mode, Value};

use self::context::RequestContext;
use self::returned::Returned;
use self::response_context::{ResponseBlockContext, scope_matches_block_type};
use crate::audit::Phase;
use crate::error::AppError;
use crate::proxy::content::{TransformProgramOutcome, TransformProgramRef, TransformStepDiff};

/// Execution order for request-phase scopes.
const SCOPE_ORDER: &[&str] = &["global", "system_prompt", "messages", "tools"];

/// Execution order for response-phase scopes.
const RESPONSE_SCOPE_ORDER: &[&str] = &["global", "text", "tool", "thinking"];

/// Bytes of surrounding context (each side) handed to a span-mode script as
/// `before`/`after`. Bounded so a large field isn't copied wholesale per match.
const SPAN_CONTEXT_WINDOW: usize = 200;

/// How the transform engine should react when a script errors.
///
/// **Open** (default): the failed script is logged and skipped; the remaining
/// scripts still run and the request/response proceeds with the unmodified
/// content for that script. This is the historical behavior and is appropriate
/// for non-critical enrichment scripts.
///
/// **Closed**: the failing script short-circuits the entire chain with an
/// `AppError::Internal`. The request phase surfaces this as HTTP 500 to the
/// client; the response phase suppresses the affected block and replaces it
/// with an operator notice (`[Response block suppressed: ...]`) plus a
/// `script_error` audit badge. Use this when scripts enforce security
/// or compliance invariants that must not be bypassed by a script bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScriptFailMode {
    #[default]
    Open,
    Closed,
}

impl ScriptFailMode {
    /// Parse from a config string. Unknown values fall back to `Open`.
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "closed" | "fail_closed" | "fail-closed" => Self::Closed,
            _ => Self::Open,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

/// Generate a unified-diff-style text showing what a response script changed.
fn generate_response_diff(
    before: &response_context::ResponseBlockContext,
    after: &response_context::ResponseBlockContext,
) -> String {
    let mut lines = Vec::new();

    if before.content != after.content {
        lines.push(format!("@@ {}.content @@", before.block_type));
        for l in before.content.lines().take(10) {
            lines.push(format!("-{l}"));
        }
        if before.content.lines().count() > 10 {
            lines.push(format!("-... ({} more lines)", before.content.lines().count() - 10));
        }
        for l in after.content.lines().take(10) {
            lines.push(format!("+{l}"));
        }
        if after.content.lines().count() > 10 {
            lines.push(format!("+... ({} more lines)", after.content.lines().count() - 10));
        }
    }

    if before.tool_name != after.tool_name {
        lines.push("@@ tool_name @@".to_string());
        lines.push(format!("-{}", before.tool_name.as_deref().unwrap_or("(none)")));
        lines.push(format!("+{}", after.tool_name.as_deref().unwrap_or("(none)")));
    }

    if before.arguments != after.arguments {
        lines.push("@@ arguments @@".to_string());
        lines.push(format!("-{}", before.arguments.as_deref().unwrap_or("(none)")));
        lines.push(format!("+{}", after.arguments.as_deref().unwrap_or("(none)")));
    }

    lines.join("\n")
}

/// A `tool_use` block's arguments must decode to a JSON **object** — the shape
/// every one of the four wire protocols requires (Chat Completions
/// `function.arguments` JSON string, Anthropic `tool_use.input`, Gemini
/// `functionCall.args`, Responses `function_call.arguments` JSON string). A
/// `tool`-scope response script writes `ctx.arguments` as a free-form string;
/// a scalar, array, or syntactically broken value would otherwise be silently
/// dropped on the object-field protocols or spliced onto the wire malformed.
fn tool_arguments_decode_to_object(arguments: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(arguments)
        .map(|v| v.is_object())
        .unwrap_or(false)
}

/// A transform program — a compiled script with metadata. Which profile runs it
/// is the snapshot's ([`crate::config::TenantConfig::effective_transforms`]): the
/// engine runs every program it is given.
#[derive(Debug, Clone)]
pub struct TransformProgram {
    pub id: String,
    pub name: String,
    pub source: String,
    pub phase: String,
    pub scope: String,
    pub priority: i32,
    pub version_hash: String,
    pub model_filter: Option<String>,
    pub app_filter: Option<String>,
    /// Optional fast-find trigger. When `Some` and non-blank, the program runs
    /// only if the in-scope content matches this regex — a cheap native pre-find
    /// gating the script. `None`/blank ⇒ always run for matching context.
    pub trigger_regex: Option<String>,
    /// Execution mode. `None`/`"full"` runs the script once over the whole
    /// in-scope content (the default). `"span"` runs the script once per match of
    /// `trigger_regex` on just the matched span + context, splicing each returned
    /// replacement back — `trigger_regex` is the span finder and is required.
    pub match_mode: Option<String>,
}

impl TransformProgram {
    /// Check if a comma-separated filter matches a value.
    ///
    /// Filter syntax — each comma-separated token is either positive (no prefix)
    /// or negative (`!` prefix). Whitespace around tokens and around the `!` is
    /// trimmed. Semantics:
    /// - `None` or `Some("")` → match all
    /// - any negative matches → no match (deny wins)
    /// - any positive present + none matches → no match (allowlist unsatisfied)
    /// - `value = None`: matches only if the filter is purely-negative (no
    ///   positives to satisfy); if positives are present an unknown value
    ///   can't be confirmed in the allowlist, so no match
    fn matches_filter(filter: &Option<String>, value: Option<&str>) -> bool {
        let f = match filter {
            None => return true,
            Some(s) if s.trim().is_empty() => return true,
            Some(s) => s,
        };
        let mut positives = 0usize;
        let mut positive_hit = false;
        for raw in f.split(',') {
            let token = raw.trim();
            if let Some(neg) = token.strip_prefix('!') {
                let neg = neg.trim();
                if neg.is_empty() {
                    continue;
                }
                if value.is_some_and(|v| v == neg) {
                    return false;
                }
            } else {
                if token.is_empty() {
                    continue;
                }
                positives += 1;
                if value.is_some_and(|v| v == token) {
                    positive_hit = true;
                }
            }
        }
        positives == 0 || positive_hit
    }

    /// Does this program apply to the given model alias?
    /// Pass `None` if the request has no resolved model yet.
    pub fn applies_to_model(&self, alias: Option<&str>) -> bool {
        Self::matches_filter(&self.model_filter, alias)
    }

    /// Does this program apply to the given app_id?
    /// Pass `None` if the request has no app_id stamped.
    pub fn applies_to_app(&self, app_id: Option<&str>) -> bool {
        Self::matches_filter(&self.app_filter, app_id)
    }

    /// Does [`ScriptEngine::execute_chain`] run this program on a request for
    /// `model_alias` from `app_id`? Its `trigger_regex`, which reads the
    /// request's content, is checked in the chain.
    pub fn runs_on_request(&self, model_alias: Option<&str>, app_id: Option<&str>) -> bool {
        self.phase == "request"
            && SCOPE_ORDER.contains(&self.scope.as_str())
            && self.applies_to_model(model_alias)
            && self.applies_to_app(app_id)
    }

    /// Does this request program read the conversation's messages? Only the
    /// `global` and `messages` scopes see them (`project_for_scope`,
    /// `scope_searchable_text`, `apply_text_transform`).
    pub fn reads_conversation(&self) -> bool {
        matches!(self.scope.as_str(), "global" | "messages")
    }

    /// Does this program have a non-empty app filter?
    pub fn has_app_filter(&self) -> bool {
        self.app_filter.as_ref().is_some_and(|f| !f.trim().is_empty())
    }

    /// Does this program have a non-empty model filter?
    pub fn has_model_filter(&self) -> bool {
        self.model_filter.as_ref().is_some_and(|f| !f.trim().is_empty())
    }

    /// Does this program declare a non-blank `trigger_regex`? When false the
    /// fast-find gate is skipped entirely (no searchable-text allocation).
    pub fn has_trigger(&self) -> bool {
        self.trigger_regex.as_ref().is_some_and(|p| !p.trim().is_empty())
    }

    /// Does this program run in per-match span mode? In span mode the engine
    /// splits the in-scope text by `trigger_regex` and runs the script once per
    /// match on the matched span (`has_trigger()` is an invariant — enforced at
    /// the admin layer). `None`/`"full"`/anything else ⇒ full-context mode.
    pub fn is_span(&self) -> bool {
        self.match_mode.as_deref() == Some("span")
    }

    /// Does this program's `trigger_regex` match the given in-scope text? A
    /// `None`/blank trigger always matches (the program is not gated). A trigger
    /// that fails to compile is treated as never-matching (the script is skipped)
    /// via the shared regex cache's never-match fallback. Only call when
    /// `has_trigger()` is true to avoid computing the searchable text needlessly.
    pub fn trigger_matches(&self, in_scope_text: &str) -> bool {
        match self.trigger_regex.as_deref() {
            None => true,
            Some(p) if p.trim().is_empty() => true,
            Some(p) => regex_cache::get(p).is_match(in_scope_text),
        }
    }
}

/// Why a source was not found valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotValid {
    /// It does not compile: Python's own message.
    #[error("{0}")]
    Refused(String),
    /// The sandbox could not check it now; the source may be fine.
    #[error("{0}")]
    Unchecked(String),
}

/// Loads the script sandbox. A service calls it as it starts, so a machine that cannot run
/// scripts says so then and not on a request.
pub fn init() -> Result<(), String> {
    streamscope_sandbox::init().map_err(|e| e.to_string())
}

/// Runs transform programs in the process's one script sandbox.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScriptEngine;

/// What tells one version of a script from another.
pub fn source_hash(source: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(source.as_bytes()))
}

/// One `trigger_regex` match a span script is asked about.
struct Span {
    start: usize,
    end: usize,
    matched: String,
    groups: Vec<Option<String>>,
    before: String,
    after: String,
}

impl ScriptEngine {
    pub fn new() -> Self {
        Self
    }

    /// Checks that a source compiles.
    pub fn validate(&self, source: &str) -> Result<(), NotValid> {
        use streamscope_sandbox::Error;
        streamscope_sandbox::check(source).map_err(|e| match e {
            Error::Unavailable(_) => NotValid::Unchecked(e.to_string()),
            refused => NotValid::Refused(refused.to_string()),
        })
    }

    /// Runs a script once over a whole sample context.
    pub fn test_execute(&self, source: &str, mut ctx: RequestContext) -> Result<RequestContext, String> {
        let returned = run(source, Mode::Once, &ctx.project_for_scope("global"), &mut Budget::new())?;
        ctx.merge_from_scope("global", returned)?;
        Ok(ctx)
    }

    /// Runs a span script over every text of a sample context, as the gateway would.
    pub fn test_execute_span(
        &self,
        source: &str,
        trigger_regex: &str,
        mut ctx: RequestContext,
    ) -> Result<RequestContext, String> {
        run_spans(source, trigger_regex, &mut Budget::new(), |f| ctx.apply_text_transform("global", f))?;
        Ok(ctx)
    }

    /// Execute a chain of transform programs on a RequestContext.
    ///
    /// Programs are grouped by scope and run in fixed order:
    /// global → system_prompt → messages → tools.
    /// Within each scope, programs run by priority (lower = first).
    /// Disabled programs are skipped. Failed scripts log a warning and are skipped (fail-open).
    ///
    /// Each scope receives a **projected** context with only its writable fields.
    /// After execution, only writable fields are merged back (enforced scope isolation).
    ///
    /// Returns the modified context plus per-program structured outcomes
    /// (`Vec<TransformProgramRef>`), per-step diffs, and structured injection blocks.
    /// Per-program user-facing badges are emitted by the caller from these outcomes.
    #[allow(clippy::type_complexity)]
    pub fn execute_chain(
        &self,
        programs: &[TransformProgram],
        mut ctx: RequestContext,
        capture_diffs: bool,
        model_alias: Option<&str>,
        fail_mode: ScriptFailMode,
    ) -> Result<(RequestContext, Vec<TransformProgramRef>, Vec<TransformStepDiff>, Vec<crate::proxy::content::InjectionBlock>), AppError> {
        let mut program_outcomes: Vec<TransformProgramRef> = Vec::new();
        let mut step_diffs = Vec::new();
        let mut injection_blocks = Vec::new();
        // One budget for the whole chain: its scripts together are bounded, whatever the request carries.
        let mut budget = Budget::new();

        for &scope_name in SCOPE_ORDER {
            // Collect request-phase programs for this scope, sorted by priority
            let mut scope_programs: Vec<&TransformProgram> = programs
                .iter()
                // A program whose filter excludes this request is skipped
                // (deny-first semantics — see `TransformProgram::matches_filter`).
                .filter(|p| p.scope == scope_name && p.runs_on_request(model_alias, ctx.app_id.as_deref()))
                .collect();
            scope_programs.sort_by_key(|p| p.priority);

            for program in scope_programs {
                // Fast-find trigger: skip the script unless its `trigger_regex`
                // (if any) matches this scope's content. A skipped script records
                // no outcome, exactly like a filter miss. The searchable text is
                // computed only when a trigger is present.
                if program.has_trigger()
                    && !program.trigger_matches(&ctx.scope_searchable_text(scope_name)) {
                    continue;
                }

                // Snapshot before execution (for change detection + optional diff)
                let before = ctx.snapshot();

                // Execute. Span mode rewrites each writable text field of the
                // scope in place (once per `trigger_regex` match); full mode runs
                // the script once over the projected scope and merges back.
                let exec: Result<(), String> = if program.is_span() {
                    run_spans(&program.source, program.trigger_regex.as_deref().unwrap_or_default(), &mut budget, |f| {
                        ctx.apply_text_transform(scope_name, f)
                    })
                } else {
                    run(&program.source, Mode::Once, &ctx.project_for_scope(scope_name), &mut budget)
                        .and_then(|returned| ctx.merge_from_scope(scope_name, returned))
                };

                match exec {
                    Ok(()) => {
                        // Drain labels added by this script (no longer
                        // surfaced in audit; kept clear for next program).
                        ctx.labels.clear();

                        // Auto-detect modification → record outcome
                        let after = ctx.snapshot();
                        let modified = before != after;
                        program_outcomes.push(TransformProgramRef {
                            name: program.name.clone(),
                            phase: Phase::Request,
                            outcome: if modified {
                                TransformProgramOutcome::Modified
                            } else {
                                TransformProgramOutcome::Passed
                            },
                        });
                        if modified {
                            // Capture unified diff if enabled
                            if capture_diffs
                                && let Some(diff_text) = before.diff(&after) {
                                    step_diffs.push(TransformStepDiff {
                                        name: program.name.clone(),
                                        diff: diff_text,
                                    });
                                }

                            // Capture structured injection blocks
                            if before.system_prompt != after.system_prompt {
                                let action_content = match (&before.system_prompt, &after.system_prompt) {
                                    (None, Some(new)) => Some(("create", new.clone())),
                                    (Some(old), Some(new)) if new.starts_with(old.as_str()) => {
                                        Some(("append", new[old.len()..].to_string()))
                                    }
                                    (Some(old), Some(new)) if new.ends_with(old.as_str()) => {
                                        Some(("prepend", new[..new.len() - old.len()].to_string()))
                                    }
                                    (Some(_), Some(new)) => Some(("replace", new.clone())),
                                    (Some(_), None) => Some(("remove", String::new())),
                                    _ => None,
                                };
                                if let Some((action, content)) = action_content {
                                    injection_blocks.push(crate::proxy::content::InjectionBlock {
                                        transform: program.name.clone(),
                                        scope: scope_name.to_string(),
                                        field: "system_prompt".to_string(),
                                        action: action.to_string(),
                                        content,
                                    });
                                }
                            }
                            if before.messages != after.messages {
                                injection_blocks.push(crate::proxy::content::InjectionBlock {
                                    transform: program.name.clone(),
                                    scope: scope_name.to_string(),
                                    field: "messages".to_string(),
                                    action: if after.messages.len() != before.messages.len() { "resize" } else { "modify" }.to_string(),
                                    content: format!("{} → {} messages", before.messages.len(), after.messages.len()),
                                });
                            }
                            if before.tools != after.tools {
                                // Snapshot tools are `(name, description, parameters_json)` —
                                // bag-diff by name only so a description-only mutation
                                // doesn't read as both a removal AND an add of the
                                // same tool.
                                let before_names: std::collections::HashSet<&str> =
                                    before.tools.iter().map(|(n, _, _)| n.as_str()).collect();
                                let after_names: std::collections::HashSet<&str> =
                                    after.tools.iter().map(|(n, _, _)| n.as_str()).collect();
                                let removed: Vec<String> = before
                                    .tools
                                    .iter()
                                    .filter(|(n, _, _)| !after_names.contains(n.as_str()))
                                    .map(|(n, _, _)| n.clone())
                                    .collect();
                                let added: Vec<String> = after
                                    .tools
                                    .iter()
                                    .filter(|(n, _, _)| !before_names.contains(n.as_str()))
                                    .map(|(n, _, _)| n.clone())
                                    .collect();
                                if !removed.is_empty() {
                                    injection_blocks.push(crate::proxy::content::InjectionBlock {
                                        transform: program.name.clone(),
                                        scope: scope_name.to_string(),
                                        field: "tools".to_string(),
                                        action: "remove".to_string(),
                                        content: removed.join(", "),
                                    });
                                }
                                if !added.is_empty() {
                                    injection_blocks.push(crate::proxy::content::InjectionBlock {
                                        transform: program.name.clone(),
                                        scope: scope_name.to_string(),
                                        field: "tools".to_string(),
                                        action: "add".to_string(),
                                        content: added.join(", "),
                                    });
                                }
                            }
                        }
                    }
                    // The error's text is left out: it can quote the content the script ran on.
                    Err(_) => {
                        match fail_mode {
                            ScriptFailMode::Open => {
                                tracing::warn!(
                                    program_id = %program.id,
                                    program_name = %program.name,
                                    "transform script failed, skipping (fail-open)"
                                );
                                program_outcomes.push(TransformProgramRef {
                                    name: program.name.clone(),
                                    phase: Phase::Request,
                                    outcome: TransformProgramOutcome::Errored,
                                });
                            }
                            ScriptFailMode::Closed => {
                                tracing::error!(
                                    program_id = %program.id,
                                    program_name = %program.name,
                                    "transform script failed, aborting request (fail-closed)"
                                );
                                // No script text here: it is logged, and a traceback quotes the
                                // content the script ran on.
                                return Err(AppError::Internal(format!(
                                    "request script `{}` failed in fail-closed mode",
                                    program.name
                                )));
                            }
                        }
                    }
                }
            }
        }

        Ok((ctx, program_outcomes, step_diffs, injection_blocks))
    }

    /// Execute a chain of response-phase transform programs on a ResponseBlockContext.
    ///
    /// Programs are grouped by scope and run in fixed order:
    /// global → text → tool → thinking.
    /// Programs whose scope doesn't match the block type are skipped.
    /// Within each scope, programs run by priority (lower = first).
    ///
    /// Returns (modified context, per-program outcomes, step diffs).
    /// Per-program user-facing badges are emitted by the caller from the outcomes.
    #[allow(clippy::type_complexity)]
    pub fn execute_response_chain(
        &self,
        programs: &[TransformProgram],
        mut ctx: ResponseBlockContext,
        model_alias: Option<&str>,
        capture_diffs: bool,
        fail_mode: ScriptFailMode,
        budget: &mut Budget,
    ) -> Result<(ResponseBlockContext, Vec<TransformProgramRef>, Vec<TransformStepDiff>), AppError>
    {
        let mut program_outcomes: Vec<TransformProgramRef> = Vec::new();
        let mut step_diffs = Vec::new();

        // A `tool`-scope script writes `ctx.arguments` as a free-form string;
        // each write is validated below so a malformed value is never carried
        // into the next program or the protocol merge-back.
        let is_tool_block = ctx.block_type == "tool_use";

        for &scope_name in RESPONSE_SCOPE_ORDER {
            // Collect programs for this scope, sorted by priority
            let mut scope_programs: Vec<&TransformProgram> = programs
                .iter()
                .filter(|p| p.phase == "response" && p.scope == scope_name)
                .collect();
            scope_programs.sort_by_key(|p| p.priority);

            for program in scope_programs {
                // Skip programs whose filter excludes this request (deny-first
                // semantics — see `TransformProgram::matches_filter`).
                if !program.applies_to_model(model_alias) {
                    continue;
                }
                if !program.applies_to_app(ctx.app_id.as_deref()) {
                    continue;
                }

                // Skip programs whose scope doesn't match the block type
                if !scope_matches_block_type(scope_name, &ctx.block_type) {
                    continue;
                }
                // Fast-find trigger: skip unless `trigger_regex` (if any) matches
                // this block's in-scope content (computed only when present).
                if program.has_trigger()
                    && !program.trigger_matches(&ctx.scope_searchable_text(scope_name)) {
                    continue;
                }

                // Snapshot before execution (for change detection + diff)
                let before = ctx.clone();

                // Execute. Span mode rewrites the scope's writable text in place
                // (once per `trigger_regex` match); full mode runs the script once
                // over the projected scope and merges writable fields back.
                let exec: Result<(), String> = if program.is_span() {
                    run_spans(&program.source, program.trigger_regex.as_deref().unwrap_or_default(), budget, |f| {
                        ctx.apply_text_transform(scope_name, f)
                    })
                } else {
                    run(&program.source, Mode::Once, &ctx.project_for_scope(scope_name), budget)
                        .and_then(|returned| ctx.merge_from_scope(scope_name, returned))
                };

                match exec {
                    Ok(()) => {
                        ctx.labels.clear();

                        // Validate a tool-scope script's `arguments` write at
                        // the moment it happens — this is the single check
                        // both the streaming (`BlockAccumulator`) and
                        // non-streaming (`apply_response_scripts_json`) paths
                        // funnel through. Tool-call arguments must decode to a
                        // JSON object on every wire protocol; a malformed
                        // value would otherwise be silently dropped (Anthropic
                        // / Gemini object fields) or spliced onto the wire
                        // unchecked (Chat Completions / Responses string
                        // fields). On reject, `script_fail_mode` decides: open
                        // reverts to the pre-script value and marks the
                        // program errored; closed aborts the block.
                        let arguments_rejected = is_tool_block
                            && ctx.arguments != before.arguments
                            && ctx
                                .arguments
                                .as_deref()
                                .is_some_and(|a| !tool_arguments_decode_to_object(a));
                        if arguments_rejected {
                            match fail_mode {
                                ScriptFailMode::Open => {
                                    tracing::warn!(
                                        program_id = %program.id,
                                        program_name = %program.name,
                                        "response transform script wrote invalid JSON \
                                         tool arguments, reverting to the pre-script \
                                         value (fail-open)"
                                    );
                                    ctx.arguments = before.arguments.clone();
                                }
                                ScriptFailMode::Closed => {
                                    tracing::error!(
                                        program_id = %program.id,
                                        program_name = %program.name,
                                        "response transform script wrote invalid JSON \
                                         tool arguments, aborting block (fail-closed)"
                                    );
                                    return Err(AppError::Internal(format!(
                                        "response script `{}` produced invalid \
                                         JSON tool arguments",
                                        program.name
                                    )));
                                }
                            }
                        }

                        // Auto-detect modification → record outcome + optional diff.
                        // After a fail-open revert `arguments` matches `before`, so a
                        // rejected-only program reports `Errored` with no spurious diff.
                        let modified = ctx.was_modified(&before);
                        program_outcomes.push(TransformProgramRef {
                            name: program.name.clone(),
                            phase: Phase::Response,
                            outcome: if arguments_rejected {
                                TransformProgramOutcome::Errored
                            } else if modified {
                                TransformProgramOutcome::Modified
                            } else {
                                TransformProgramOutcome::Passed
                            },
                        });
                        if modified && capture_diffs {
                            let diff_text = generate_response_diff(&before, &ctx);
                            step_diffs.push(TransformStepDiff {
                                name: program.name.clone(),
                                diff: diff_text,
                            });
                        }
                    }
                    Err(e) => {
                        match fail_mode {
                            ScriptFailMode::Open => {
                                tracing::warn!(
                                    program_id = %program.id,
                                    program_name = %program.name,
                                    "response transform script failed, skipping (fail-open)"
                                );
                                program_outcomes.push(TransformProgramRef {
                                    name: program.name.clone(),
                                    phase: Phase::Response,
                                    outcome: TransformProgramOutcome::Errored,
                                });
                            }
                            ScriptFailMode::Closed => {
                                tracing::error!(
                                    program_id = %program.id,
                                    program_name = %program.name,
                                    "response transform script failed, aborting block (fail-closed)"
                                );
                                return Err(AppError::Internal(format!(
                                    "response script `{}` failed in fail-closed mode: {e}",
                                    program.name
                                )));
                            }
                        }
                    }
                }
            }
        }

        Ok((ctx, program_outcomes, step_diffs))
    }
}

fn run(source: &str, mode: Mode, input: &Input<'_>, budget: &mut Budget) -> Result<Value, String> {
    if source.contains("redact_pii") {
        // Built on first use, which takes longer than a script may run.
        crate::guardrail::pii_recognizers::engine();
    }
    streamscope_sandbox::run(source, mode, input, redact_pii, budget).map_err(|e| e.to_string())
}

/// `redact_pii(text)` in a script: every personal-information type the guardrail knows, masked in place.
fn redact_pii(text: &str) -> String {
    let rules = crate::guardrail::PiiRules::default();
    let findings = crate::guardrail::detect_pii(text, &rules);
    crate::guardrail::redact(text, &findings, &rules.redaction_placeholder)
}

/// Runs a span script over each text `each_text` visits: `transform(m)` is asked about every match of
/// `trigger` in all of them, in runs of a bounded share of them ([`span_chunks`]), and its answers
/// are put back.
///
/// `each_text` is called twice, to find the matches and then to write, and must visit the same texts.
fn run_spans<F>(source: &str, trigger: &str, budget: &mut Budget, mut each_text: F) -> Result<(), String>
where
    F: FnMut(&mut dyn FnMut(&str) -> Result<Option<String>, String>) -> Result<bool, String>,
{
    let regex = regex_cache::get(trigger);
    let mut texts: Vec<Vec<Span>> = Vec::new();
    let mut found = 0;
    each_text(&mut |text| {
        // Never more than a chain can answer: the matches are found one text at a time and the
        // count is checked before each, so text made of matches cannot make it hold them all.
        let room = MAX_SPANS.saturating_sub(found);
        let in_text = spans(&regex, text, room + 1);
        found += in_text.len();
        if found > MAX_SPANS {
            return Err(format!("the trigger matched more than {MAX_SPANS} times: more than one request's scripts can answer"));
        }
        texts.push(in_text);
        Ok(None)
    })?;
    let all: Vec<&Span> = texts.iter().flatten().collect();
    // All read before any is written: a refused answer, or a run that fails, changes nothing.
    let mut answers = Vec::with_capacity(all.len());
    for chunk in span_chunks(&all) {
        let mut input = Input::default();
        input.list(chunk.len());
        for span in chunk {
            input.object(4);
            input.key("matched").text(&span.matched);
            input.key("groups").list(span.groups.len());
            for group in &span.groups {
                input.optional_text(group.as_deref());
            }
            input.key("before").text(&span.before);
            input.key("after").text(&span.after);
        }
        let Value::List(answered) = run(source, Mode::Each, &input, budget)? else {
            return Err("the script sandbox answered a span script without a list".to_owned());
        };
        if answered.len() != chunk.len() {
            return Err("the script sandbox answered a span script with too few or too many answers".to_owned());
        }
        for answer in answered {
            answers.push(replacement(answer)?);
        }
    }
    if answers.is_empty() {
        return Ok(());
    }
    let mut answers = answers.into_iter();
    let mut texts = texts.iter();
    each_text(&mut |text| {
        let mut edited = None::<String>;
        let edits: Vec<_> = texts.next().into_iter().flatten().zip(answers.by_ref()).collect();
        // From the end, so the places before an edit stay right.
        for (span, answer) in edits.into_iter().rev() {
            if let Some(answer) = answer.filter(|a| *a != span.matched) {
                edited.get_or_insert_with(|| text.to_owned()).replace_range(span.start..span.end, &answer);
            }
        }
        Ok(edited)
    })?;
    Ok(())
}

/// Matches one run is asked about.
const SPANS_PER_RUN: usize = 256;
/// Matches one chain may be asked about: more fail the script before any is found past it.
const MAX_SPANS: usize = 16 * SPANS_PER_RUN;
/// Text one run is given, about: a match over it has a run of its own.
const SPAN_BYTES_PER_RUN: usize = 1 << 20;

/// Splits the matches into runs, so each has the time and memory of one run whatever the
/// conversation's length.
fn span_chunks<'s, 'a>(all: &'s [&'a Span]) -> Vec<&'s [&'a Span]> {
    let mut chunks = Vec::new();
    let (mut from, mut bytes) = (0, 0);
    for (at, span) in all.iter().enumerate() {
        let size = span.matched.len()
            + span.before.len()
            + span.after.len()
            + span.groups.iter().flatten().map(String::len).sum::<usize>();
        if at > from && (at - from == SPANS_PER_RUN || bytes + size > SPAN_BYTES_PER_RUN) {
            chunks.push(&all[from..at]);
            (from, bytes) = (at, 0);
        }
        bytes += size;
    }
    if from < all.len() {
        chunks.push(&all[from..]);
    }
    chunks
}

/// The first `most` non-empty matches of `regex` in `text`.
fn spans(regex: &regex::Regex, text: &str, most: usize) -> Vec<Span> {
    let window = |start: usize, end: usize| {
        let from = text.floor_char_boundary(start.saturating_sub(SPAN_CONTEXT_WINDOW));
        let to = text.floor_char_boundary((end + SPAN_CONTEXT_WINDOW).min(text.len()));
        (text[from..start].to_owned(), text[end..to].to_owned())
    };
    regex
        .captures_iter(text)
        // An empty match (`a*` between two letters) is nothing to rewrite.
        .filter_map(|found| found.get(0).filter(|m| !m.is_empty()).map(|whole| (whole, found)))
        .map(|(whole, found)| {
            let (before, after) = window(whole.start(), whole.end());
            Span {
                start: whole.start(),
                end: whole.end(),
                matched: whole.as_str().to_owned(),
                groups: found.iter().skip(1).map(|g| g.map(|g| g.as_str().to_owned())).collect(),
                before,
                after,
            }
        })
        .take(most)
        .collect()
}

/// A span script's answer: a string replaces the match, `{"drop": True}` removes it, `{"replace": text}`
/// replaces it, `None` leaves it.
fn replacement(answer: Value) -> Result<Option<String>, String> {
    match answer {
        Value::Null => Ok(None),
        Value::Text(text) => Ok(Some(text)),
        Value::Map(_) => {
            let mut answer = Returned::new("the answer", answer)?;
            if answer.flag("drop")? { Ok(Some(String::new())) } else { answer.optional_text("replace") }
        }
        other => Err(format!("transform(m) must return a string, a dict or None, not {}", returned::kind(&other))),
    }
}

#[cfg(test)]
mod tests;
