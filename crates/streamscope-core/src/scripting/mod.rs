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

/// A transform program — a compiled script with metadata.
#[derive(Debug, Clone)]
pub struct TransformProgram {
    pub id: String,
    pub name: String,
    pub source: String,
    pub phase: String,
    pub scope: String,
    pub priority: i32,
    pub enabled: bool,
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
    /// Profile scope. `None` → **shared**: the program applies to every transform
    /// profile's effective set (the baseline; builtins live here). `Some(P)` →
    /// **specific** to profile P. The snapshot bucketer fans shared programs into
    /// every reachable profile's bucket; a workspace assigned transform=Off gets
    /// no programs at all (not even the baseline).
    pub profile_id: Option<uuid::Uuid>,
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
        self.enabled
            && self.phase == "request"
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
                .filter(|p| p.enabled && p.phase == "response" && p.scope == scope_name)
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
    let settings = crate::guardrail::PiiSettings { enabled: true, ..Default::default() };
    let findings = crate::guardrail::detect_pii(text, &settings);
    crate::guardrail::redact(text, &findings, &settings.redaction_placeholder)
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
mod tests {
    use super::*;
    use crate::scripting::context::{ScriptMessage, ScriptTool};
    use std::collections::HashMap;

    fn span_of(bytes: usize) -> Span {
        Span { start: 0, end: 0, matched: "x".repeat(bytes), groups: vec![], before: String::new(), after: String::new() }
    }

    fn chunk_sizes(spans: &[Span]) -> Vec<usize> {
        let all: Vec<&Span> = spans.iter().collect();
        span_chunks(&all).iter().map(|c| c.len()).collect()
    }

    #[test]
    fn span_runs_hold_at_most_their_count_of_matches() {
        assert!(chunk_sizes(&[]).is_empty());
        let one = || span_of(1);
        assert_eq!(chunk_sizes(&std::iter::repeat_with(one).take(SPANS_PER_RUN).collect::<Vec<_>>()), [SPANS_PER_RUN]);
        assert_eq!(chunk_sizes(&std::iter::repeat_with(one).take(SPANS_PER_RUN + 1).collect::<Vec<_>>()), [SPANS_PER_RUN, 1]);
    }

    #[test]
    fn span_runs_hold_at_most_their_bytes_and_a_larger_match_runs_alone() {
        let half = SPAN_BYTES_PER_RUN / 2;
        assert_eq!(chunk_sizes(&[span_of(half), span_of(half)]), [2], "up to the bytes themselves");
        assert_eq!(chunk_sizes(&[span_of(half), span_of(half + 1)]), [1, 1]);
        let mut grouped = span_of(half);
        grouped.groups = vec![Some("g".into()), None];
        grouped.before = "b".into();
        grouped.after = "a".into();
        assert_eq!(chunk_sizes(&[grouped, span_of(half - 2)]), [1, 1], "groups and both sides count");
        assert_eq!(chunk_sizes(&[span_of(SPAN_BYTES_PER_RUN + 1), span_of(1)]), [1, 1]);
    }

    #[test]
    fn a_span_script_answers_every_match_across_runs() {
        let words = (0..SPANS_PER_RUN * 2 + 3).map(|n| format!("w{n}")).collect::<Vec<_>>().join(" ");
        let mut ctx = sample_ctx();
        ctx.messages[1].content = words.clone();
        let source = "def transform(m):\n    return m['matched'].upper()";
        let out = ScriptEngine::new().test_execute_span(source, r"w\d+", ctx).expect("runs");
        assert_eq!(out.messages[1].content, words.to_uppercase());
    }

    #[test]
    fn a_chain_is_asked_about_its_most_matches_and_refused_past_them() {
        let source = "def transform(m):\n    return m['matched'].upper()";
        // Across two texts, as the count runs over every text a chain visits.
        let run_over = |count: usize| {
            let words: Vec<String> = (0..count).map(|n| format!("w{n}")).collect();
            let (first, second) = words.split_at(count / 2);
            let mut ctx = sample_ctx();
            ctx.messages[0].content = first.join(" ");
            ctx.messages[1].content = second.join(" ");
            ScriptEngine::new().test_execute_span(source, r"w\d+", ctx)
        };
        let out = run_over(MAX_SPANS).expect("the most a chain answers");
        assert!(out.messages[1].content.starts_with('W'), "answered");
        let refused = run_over(MAX_SPANS + 1).expect_err("one past it");
        assert!(refused.contains("matched more than"), "{refused}");
    }

    fn sample_ctx() -> RequestContext {
        RequestContext {
            system_prompt: Some("Be helpful.".to_string()),
            messages: vec![
                ScriptMessage {
                    role: "assistant".to_string(),
                    content: "How can I help?".to_string(),
                    tool_call_id: None,
                    tool_calls: vec![],
                    origin: None,
                },
                ScriptMessage {
                    role: "user".to_string(),
                    content: "Hello!".to_string(),
                    tool_call_id: None,
                    tool_calls: vec![],
                    origin: None,
                },
            ],
            tools: vec![
                ScriptTool {
                    name: "web_search".to_string(),
                    description: Some("Search the web".to_string()),
                    parameters_json: None,
                    is_gateway_substituted: false, kind: None, config_json: None, origin: None,
                },
                ScriptTool {
                    name: "get_weather".to_string(),
                    description: Some("Get weather".to_string()),
                    parameters_json: Some(r#"{"type":"object"}"#.to_string()),
                    is_gateway_substituted: false, kind: None, config_json: None, origin: None,
                },
            ],
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: Some("test-app".to_string()),
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    fn make_program(name: &str, source: &str, scope: &str, priority: i32) -> TransformProgram {
        TransformProgram {
            id: name.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            phase: "request".to_string(),
            scope: scope.to_string(),
            priority,
            enabled: true,
            version_hash: "v1".to_string(),
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        }
    }

    fn make_span_program(name: &str, source: &str, trigger: &str) -> TransformProgram {
        let mut p = make_program(name, source, "messages", 100);
        p.trigger_regex = Some(trigger.to_string());
        p.match_mode = Some("span".to_string());
        p
    }

    /// The text after `program` ran over a message holding `text`, or `None` when it recorded no change.
    fn span_text(program: &TransformProgram, text: &str) -> Result<Option<String>, AppError> {
        let mut ctx = sample_ctx();
        ctx.messages[1].content = text.to_string();
        let (result, outcomes, _, _) =
            ScriptEngine::new().execute_chain(std::slice::from_ref(program), ctx, false, None, ScriptFailMode::Closed)?;
        let modified = outcomes.iter().any(|o| o.outcome == TransformProgramOutcome::Modified);
        let content = &result.messages[1].content;
        assert_eq!(modified, content != text, "the recorded outcome follows the text");
        Ok(modified.then(|| content.clone()))
    }

    /// The scripts the upgrade to Python leaves in place of a supplied script's old source, until the
    /// seed writes the new one: each runs and changes nothing.
    #[test]
    fn the_upgrades_placeholder_scripts_run_and_change_nothing() {
        let migration = include_str!("../../../../migrations/039_rollback_barrier_python_scripts.sql");
        let sources: Vec<String> = migration
            .split("E'")
            .skip(1)
            .map(|rest| rest.split_once('\'').expect("a closed literal").0.replace("\\n", "\n"))
            .collect();
        assert_eq!(sources.len(), 2, "{sources:?}");
        let (span, whole) = (&sources[0], &sources[1]);
        assert_eq!(span_text(&make_span_program("p", span, "World"), "Hello World").unwrap(), None);
        let engine = ScriptEngine::new();
        for scope in ["global", "system_prompt", "messages", "tools"] {
            let (result, outcomes, _, _) = engine
                .execute_chain(&[make_program("p", whole, scope, 10)], sample_ctx(), false, None, ScriptFailMode::Closed)
                .unwrap();
            assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Passed, "{scope}");
            assert_eq!(format!("{result:?}"), format!("{:?}", sample_ctx()), "{scope}");
        }
    }

    #[test]
    fn span_single_match_replaces() {
        let p = make_span_program("redact", "def transform(m): return 'X'", "secret");
        assert_eq!(
            span_text(&p, "a secret here").unwrap().as_deref(),
            Some("a X here")
        );
    }

    #[test]
    fn span_multi_match_right_to_left() {
        let p = make_span_program("up", "def transform(m): return m['matched'].upper()", "[a-z]+@[a-z]+");
        assert_eq!(
            span_text(&p, "x a@b y c@d z").unwrap().as_deref(),
            Some("x A@B y C@D z")
        );
    }

    #[test]
    fn span_no_match_returns_none() {
        let p = make_span_program("noop", "def transform(m): return 'X'", "zzz");
        assert_eq!(span_text(&p, "nothing here").unwrap(), None);
    }

    #[test]
    fn span_unchanged_return_records_nothing() {
        // Returning the match itself is a no-op (no edit recorded).
        let p = make_span_program("id", "def transform(m): return m['matched']", "foo");
        assert_eq!(span_text(&p, "foo bar foo").unwrap(), None);
    }

    #[test]
    fn span_drop_removes_span() {
        let p = make_span_program("drop", "def transform(m): return {'drop': True}", "X+");
        assert_eq!(span_text(&p, "aXXb").unwrap().as_deref(), Some("ab"));
    }

    #[test]
    fn span_capture_groups_and_replace_map() {
        // Swap `a=b` → `b=a` using capture groups, returned via `{'replace': ...}`.
        let p = make_span_program(
            "swap",
            "def transform(m): return {'replace': m['groups'][1] + '=' + m['groups'][0]}",
            "([a-z]+)=([a-z]+)",
        );
        assert_eq!(span_text(&p, "foo=bar").unwrap().as_deref(), Some("bar=foo"));
    }

    #[test]
    fn span_utf8_multibyte_splice() {
        // Multibyte chars around the ASCII match must survive the byte-offset splice.
        let p = make_span_program("r", "def transform(m): return 'Z'", "cat");
        assert_eq!(
            span_text(&p, "héllo cat wörld 🦀 cat").unwrap().as_deref(),
            Some("héllo Z wörld 🦀 Z")
        );
    }

    #[test]
    fn span_zero_width_match_guard() {
        // `a*` matches empty positions everywhere; zero-width matches are skipped
        // (no rewrite, no runaway) — only the non-empty run is replaced.
        let p = make_span_program("z", "def transform(m): return 'X'", "a*");
        assert_eq!(span_text(&p, "baaab").unwrap().as_deref(), Some("bXb"));
    }

    #[test]
    fn span_none_leaves_the_match() {
        let p = make_span_program("some", "def transform(m): return None if m['matched'] == 'a1' else 'X'", "a[0-9]");
        assert_eq!(span_text(&p, "a1 a2").unwrap().as_deref(), Some("a1 X"));
    }

    /// The script reads the text around the match, and `None` for a group that took no part.
    #[test]
    fn span_context_and_absent_group() {
        let p = make_span_program(
            "context",
            "def transform(m): return m['before'] + '|' + str(m['groups']) + '|' + m['after']",
            "cat(s)?",
        );
        assert_eq!(span_text(&p, "<cat>").unwrap().as_deref(), Some("<<|[None]|>>"));
        assert_eq!(span_text(&p, "<cats>").unwrap().as_deref(), Some("<<|['s']|>>"));
    }

    /// An answer of the wrong type is an error, and the answers beside it are not written either.
    #[test]
    fn span_wrong_answer_changes_nothing() {
        let p = make_span_program("wrong", "def transform(m): return 'X' if m['matched'] == 'a1' else 7", "a[0-9]");
        assert!(span_text(&p, "a1 a2").is_err());
        // The reason, which the chain's error leaves out (it is logged): the span step itself.
        let mut ctx = sample_ctx();
        ctx.messages[1].content = "a1 a2".to_string();
        let err = ScriptEngine::new().test_execute_span(&p.source, "a[0-9]", ctx).unwrap_err();
        assert!(err.contains("not an int"), "{err}");

        let mut ctx = sample_ctx();
        ctx.messages[0].content = "a1".to_string();
        ctx.messages[1].content = "a2".to_string();
        let (result, outcomes, _, _) =
            ScriptEngine::new().execute_chain(std::slice::from_ref(&p), ctx, false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Errored);
        assert_eq!(result.messages[0].content, "a1");
        assert_eq!(result.messages[1].content, "a2");
        assert_eq!(span_text(&p, "a1").unwrap().as_deref(), Some("X"));
    }

    #[test]
    fn identity_transform() {
        let engine = ScriptEngine::new();
        let program = make_program("identity", "def transform(ctx): return ctx", "global", 100);

        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.system_prompt.as_deref(), Some("Be helpful."));
        assert_eq!(result.messages.len(), 2);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].name, "identity");
        assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Passed);
    }

    #[test]
    fn system_prompt_injection() {
        let engine = ScriptEngine::new();
        let program = make_program(
            "guardrail",
            r#"
def transform(ctx):
    prompt = ctx['system_prompt']
    if prompt is None:
        ctx['system_prompt'] = 'Safety first.'
    else:
        ctx['system_prompt'] = 'Safety first.\n\n' + prompt
    return ctx
"#,
            "system_prompt",
            10,
        );

        let (result, _, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(result.system_prompt.unwrap().starts_with("Safety first."));
    }

    #[test]
    fn tool_removal_script() {
        let engine = ScriptEngine::new();
        let program = make_program(
            "tool_filter",
            r#"
def transform(ctx):
    unsupported = ['web_search']
    ctx['tools'] = [t for t in ctx['tools'] if t['name'] not in unsupported]
    return ctx
"#,
            "tools",
            50,
        );

        let (result, _, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.tools.len(), 1);
        assert_eq!(result.tools[0].name, "get_weather");
    }

    #[test]
    fn message_filtering_script() {
        let engine = ScriptEngine::new();
        let program = make_program(
            "compression",
            r#"
def transform(ctx):
    limit = 1
    if len(ctx['messages']) > limit:
        ctx['messages'] = [ctx['messages'][-1]]
    return ctx
"#,
            "messages",
            900,
        );

        let (result, _, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].content, "Hello!");
    }

    #[test]
    fn scope_ordering_global_before_scoped() {
        let engine = ScriptEngine::new();

        // Global script sets metadata
        let global_prog = make_program(
            "first",
            r#"
def transform(ctx):
    ctx['metadata']['order'] = 'global'
    return ctx
"#,
            "global",
            10,
        );

        // Tools-scoped script appends
        let tools_prog = make_program(
            "second",
            r#"
def transform(ctx):
    prev = ctx['metadata'].get('order')
    ctx['metadata']['order'] = 'tools' if prev is None else prev + ',tools'
    return ctx
"#,
            "tools",
            10,
        );

        let (result, outcomes, _, _) =
            engine.execute_chain(&[tools_prog, global_prog], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        // Global runs first regardless of input order
        assert_eq!(result.metadata.get("order").unwrap(), "global,tools");
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].name, "first");
        assert_eq!(outcomes[1].name, "second");
    }

    #[test]
    fn priority_within_scope() {
        let engine = ScriptEngine::new();

        let prog_a = make_program(
            "first",
            r#"
def transform(ctx):
    ctx['metadata']['order'] = 'first'
    return ctx
"#,
            "global",
            10,
        );

        let prog_b = make_program(
            "second",
            r#"
def transform(ctx):
    prev = ctx['metadata'].get('order')
    ctx['metadata']['order'] = 'second' if prev is None else prev + ',second'
    return ctx
"#,
            "global",
            20,
        );

        let (result, outcomes, _, _) =
            engine.execute_chain(&[prog_a, prog_b], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("order").unwrap(), "first,second");
        assert_eq!(outcomes.len(), 2);
    }

    #[test]
    fn scope_isolation_tools_cannot_see_messages() {
        let engine = ScriptEngine::new();

        // Tools-scoped script tries to read messages — should not see them
        let program = make_program(
            "tools_only",
            r#"
def transform(ctx):
    # messages is not in this scope
    ctx['metadata']['saw_messages'] = 'true' if 'messages' in ctx else 'false'
    return ctx
"#,
            "tools",
            10,
        );

        let (result, _, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("saw_messages").unwrap(), "false");
        // Messages should be unchanged
        assert_eq!(result.messages.len(), 2);
    }

    #[test]
    fn scope_isolation_messages_cannot_see_tools() {
        let engine = ScriptEngine::new();

        // Messages-scoped script tries to read tools — should not see them
        let program = make_program(
            "messages_only",
            r#"
def transform(ctx):
    ctx['metadata']['saw_tools'] = 'true' if 'tools' in ctx else 'false'
    return ctx
"#,
            "messages",
            10,
        );

        let (result, _, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("saw_tools").unwrap(), "false");
        // Tools should be unchanged
        assert_eq!(result.tools.len(), 2);
    }

    #[test]
    fn disabled_program_skipped() {
        let engine = ScriptEngine::new();
        let mut program = make_program("disabled", "def transform(ctx): return ctx", "global", 100);
        program.enabled = false;

        let (_, outcomes, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(outcomes.is_empty());
    }

    #[test]
    fn failed_script_is_skipped_fail_open() {
        let engine = ScriptEngine::new();
        let bad_program = make_program(
            "broken",
            r#"
def transform(ctx):
    x = 1 / 0
    return ctx
"#,
            "global",
            10,
        );

        let good_program = make_program("identity", "def transform(ctx): return ctx", "global", 20);

        let (result, outcomes, _, _) = engine
            .execute_chain(&[bad_program, good_program], sample_ctx(), false, None, ScriptFailMode::Open)
            .unwrap();
        assert!(outcomes.iter().any(|o| o.name == "broken" && o.outcome == TransformProgramOutcome::Errored));
        assert!(outcomes.iter().any(|o| o.name == "identity" && o.outcome == TransformProgramOutcome::Passed));
        assert_eq!(result.messages.len(), 2);
    }

    #[test]
    fn validate_valid_script() {
        let engine = ScriptEngine::new();
        assert!(engine.validate("def transform(ctx): return ctx").is_ok());
    }

    #[test]
    fn validate_invalid_script() {
        let engine = ScriptEngine::new();
        assert!(engine.validate("def transform(ctx: broken").is_err());
    }

    #[test]
    fn test_execute_runs_script() {
        let engine = ScriptEngine::new();
        let result = engine
            .test_execute(
                r#"
def transform(ctx):
    ctx['model'] = 'modified'
    return ctx
"#,
                sample_ctx(),
            )
            .unwrap();
        assert_eq!(result.model, "modified");
    }

    #[test]
    fn execution_limit_enforced() {
        let engine = ScriptEngine::new();
        let source = r#"
def transform(ctx):
    i = 0
    while True:
        i += 1
"#;
        let program = make_program("infinite", source, "global", 100);

        let (_, outcomes, _, _) = engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(outcomes.iter().any(|o| o.outcome == TransformProgramOutcome::Errored));
        let err = engine.test_execute(source, sample_ctx()).unwrap_err();
        assert!(err.contains("more work than one run allows"), "{err}");
    }

    /// Prints what a whole script step costs over a conversation of 160K tokens (about 640 KB in 110
    /// messages): the context's way into the sandbox and back, the run, and the change's record. A
    /// measurement: run it alone on an idle host.
    #[test]
    #[ignore = "a measurement: run alone on an idle host"]
    fn a_long_conversation_step_costs() {
        let text = "word ".repeat(1200);
        let mut ctx = sample_ctx();
        ctx.messages = (0..110)
            .map(|n| ScriptMessage {
                role: if n % 2 == 0 { "user" } else { "assistant" }.to_string(),
                content: format!("{n} {text}"),
                tool_call_id: None,
                tool_calls: vec![],
                origin: None,
            })
            .collect();
        let engine = ScriptEngine::new();
        let program = make_program("bench", "def transform(ctx):\n    ctx['metadata']['bench'] = 'heavy'\n    return ctx\n", "global", 100);
        let step = |ctx: RequestContext| {
            engine.execute_chain(std::slice::from_ref(&program), ctx, false, None, ScriptFailMode::Closed).unwrap()
        };
        step(ctx.clone());
        let rounds = 50;
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            step(ctx.clone());
        }
        println!("160K conversation: {:.2} ms a step", started.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds));
    }

    /// Prints how long `redact_pii` takes per byte, on text with and without personal information:
    /// the sandbox charges a helper's work by its size. A measurement: run it alone on an idle host.
    #[test]
    #[ignore = "a measurement: run alone on an idle host"]
    fn redact_pii_time_per_byte() {
        let _ = redact_pii("warm up dana@example.com");
        for (what, unit) in [
            ("prose", "The quick brown fox jumps over the lazy dog near the river bank. "),
            ("dense", "dana@example.com 555-867-5309 123-45-6789 4111 1111 1111 1111 "),
        ] {
            let text = unit.repeat((4 << 20) / unit.len());
            let started = std::time::Instant::now();
            let out = redact_pii(&text);
            let ns = started.elapsed().as_nanos() as f64;
            println!("{what}: {:.1} ns per byte over {} bytes ({} out)", ns / text.len() as f64, text.len(), out.len());
        }
    }

    #[test]
    fn pii_redaction_from_script() {
        let engine = ScriptEngine::new();
        let result = engine
            .test_execute(
                r#"
def transform(ctx):
    for m in ctx['messages']:
        m['content'] = redact_pii(m['content'])
    return ctx
"#,
                RequestContext {
                    messages: vec![ScriptMessage {
                        role: "user".to_string(),
                        content: "Email me at test@example.com".to_string(),
                        tool_call_id: None,
                        tool_calls: vec![],
                        origin: None,
                    }],
                    ..sample_ctx()
                },
            )
            .unwrap();
        assert!(result.messages[0].content.contains("[REDACTED:EMAIL_ADDRESS]"));
        assert!(!result.messages[0].content.contains("test@example.com"));
    }

    #[test]
    fn compression_script() {
        let engine = ScriptEngine::new();
        let mut ctx = sample_ctx();
        // Create messages with long content to exceed 80% of a small context window
        // Each message ~100 chars → ~25 tokens. 10 messages → ~250 tokens.
        // Set context_window = 200 so 250 > 160 (80%) triggers compression.
        ctx.messages = (0..10)
            .map(|i| ScriptMessage {
                role: if i % 2 == 0 { "user" } else { "assistant" }.to_string(),
                content: format!("message {i} with some padding text to make it longer for token estimation purposes here"),
                tool_call_id: None,
                tool_calls: vec![],
                origin: None,
            })
            .collect();
        ctx.metadata
            .insert("context_window".to_string(), "200".to_string());

        let result = engine
            .test_execute(
                r#"
def transform(ctx):
    window = ctx['metadata'].get('context_window')
    if window is None or int(window) <= 0:
        return ctx
    messages = ctx['messages']
    estimated_tokens = sum(len(m['content']) for m in messages) // 4
    if estimated_tokens <= int(window) * 80 // 100 or len(messages) < 2:
        return ctx
    last_user = max((i for i, m in enumerate(messages) if m['role'] == 'user'), default=-1)
    if last_user < 0:
        return ctx
    prior = ''.join('[' + m['role'] + ']: ' + m['content'] + '\n' for m in messages[:last_user])
    compressed = 'CONTEXT:\n' + prior + '\nREQUEST:\n' + messages[last_user]['content']
    ctx['messages'] = [{'role': 'user', 'content': compressed, 'tool_call_id': None}]
    ctx['metadata']['compression'] = 'applied'
    return ctx
"#,
                ctx,
            )
            .unwrap();
        // Should be compressed to a single user message
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].role, "user");
        assert!(result.messages[0].content.contains("CONTEXT:"));
        assert!(result.messages[0].content.contains("REQUEST:"));
        assert_eq!(
            result.metadata.get("compression").unwrap(),
            "applied"
        );
    }

    #[test]
    fn model_filter_skips_non_matching() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "gpt_only",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.model_filter = Some("gpt-4o, gpt-4o-mini".to_string());

        // sample_ctx() has model = "gpt-4o" — should match
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program.clone()], sample_ctx(), false, Some("gpt-4o"), ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
        assert!(outcomes.iter().any(|o| o.name == "gpt_only"));

        // Different model alias — should be skipped
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, Some("claude-3"), ScriptFailMode::Open).unwrap();
        assert!(!result.metadata.contains_key("ran"));
        assert!(outcomes.is_empty());
    }

    #[test]
    fn app_filter_skips_non_matching() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "opencode_only",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.app_filter = Some("opencode".to_string());

        // sample_ctx() has app_id = Some("test-app") — should NOT match
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program.clone()], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(!result.metadata.contains_key("ran"));
        assert!(outcomes.is_empty());

        // Context with matching app_id
        let mut ctx = sample_ctx();
        ctx.app_id = Some("opencode".to_string());
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], ctx, false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
        assert!(outcomes.iter().any(|o| o.name == "opencode_only"));
    }

    #[test]
    fn trigger_regex_gates_request_script() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "redact_on_at",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.trigger_regex = Some("@".to_string());

        // sample_ctx content has no "@" → script is skipped, no outcome recorded.
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program.clone()], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(!result.metadata.contains_key("ran"));
        assert!(outcomes.is_empty());

        // A message containing an email → trigger matches → script runs.
        let mut ctx = sample_ctx();
        ctx.messages[1].content = "Email me at a@b.com".to_string();
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], ctx, false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
        assert!(outcomes.iter().any(|o| o.name == "redact_on_at"));
    }

    #[test]
    fn blank_trigger_always_runs() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "always",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        // A blank trigger is treated as "no trigger" — runs unconditionally.
        program.trigger_regex = Some("   ".to_string());
        let (result, _, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
    }

    #[test]
    fn invalid_trigger_skips_script() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "never",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        // An invalid pattern degrades to never-match — the script is skipped,
        // never a panic or a compile error at run time.
        program.trigger_regex = Some("[unterminated".to_string());
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(!result.metadata.contains_key("ran"));
        assert!(outcomes.is_empty());
    }

    #[test]
    fn empty_filter_matches_all() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "test",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.model_filter = Some(String::new());
        program.app_filter = Some(String::new());

        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, Some("anything"), ScriptFailMode::Open).unwrap();
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
        assert!(!outcomes.is_empty());
    }

    #[test]
    fn matches_filter_unit() {
        fn check(filter: Option<&str>, value: Option<&str>, expected: bool, label: &str) {
            let f = filter.map(|s| s.to_string());
            assert_eq!(
                TransformProgram::matches_filter(&f, value),
                expected,
                "{label}: filter={filter:?} value={value:?}"
            );
        }
        // Empty / None filter — match all
        check(None, Some("x"), true, "none-filter matches");
        check(None, None, true, "none-filter + none-value matches");
        check(Some(""), Some("anything"), true, "empty-filter matches");
        check(Some("   "), Some("anything"), true, "whitespace-only filter matches");

        // Pure positive (allowlist)
        check(Some("gpt-4o"), Some("gpt-4o"), true, "positive hit");
        check(Some("gpt-4o"), Some("claude-3"), false, "positive miss");
        check(Some("gpt-4o,claude-3"), Some("claude-3"), true, "positive list hit");
        check(Some(" gpt-4o , claude-3 "), Some("gpt-4o"), true, "whitespace tolerated");
        check(Some("librechat"), None, false, "positive list + unknown value");

        // Pure negative (denylist)
        check(Some("!x"), Some("x"), false, "negative hit");
        check(Some("!x"), Some("y"), true, "negative miss");
        check(Some("!streamscope-agent"), None, true, "purely-negative + unknown value");
        check(Some(" ! streamscope-agent "), Some("streamscope-agent"), false, "negative w/ space");

        // Mixed
        check(Some("librechat,!streamscope-agent"), Some("librechat"), true, "mixed: positive hit, negative miss");
        check(Some("librechat,!streamscope-agent"), Some("streamscope-agent"), false, "mixed: negative wins");
        check(Some("librechat,!streamscope-agent"), Some("opencode"), false, "mixed: positive list unsatisfied");
        check(Some("librechat,!agent"), None, false, "mixed + unknown");

        // Contradictory — negative wins (deny-first)
        check(Some("x,!x"), Some("x"), false, "contradictory: deny wins");
    }

    // ── Response-phase execute_response_chain tests ──

    fn make_response_program(
        name: &str,
        source: &str,
        scope: &str,
        priority: i32,
    ) -> TransformProgram {
        TransformProgram {
            id: name.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            phase: "response".to_string(),
            scope: scope.to_string(),
            priority,
            enabled: true,
            version_hash: "v1".to_string(),
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        }
    }

    /// The blocks of one answer share its budget: once earlier blocks' scripts spent it, a later
    /// block's script is refused, and fails as the fail mode says.
    #[test]
    fn the_blocks_of_one_answer_share_its_budget() {
        let engine = ScriptEngine::new();
        let busy = make_response_program(
            "busy",
            "def transform(ctx):\n    n = 0\n    for i in range(300000):\n        n += i\n    return ctx",
            "text",
            100,
        );
        let mut answer = Budget::new();
        let mut errored_at = None;
        for block in 0..4000 {
            let (_, outcomes, _) = engine
                .execute_response_chain(std::slice::from_ref(&busy), sample_text_block(), None, false, ScriptFailMode::Open, &mut answer)
                .unwrap();
            if outcomes[0].outcome == TransformProgramOutcome::Errored {
                errored_at = Some(block);
                break;
            }
        }
        let spent_at = errored_at.expect("four thousand blocks of work never spent one answer's budget");
        assert!(spent_at > 0, "the first block ran");
        // Another answer starts whole.
        let (_, outcomes, _) = engine
            .execute_response_chain(std::slice::from_ref(&busy), sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert_ne!(outcomes[0].outcome, TransformProgramOutcome::Errored);
    }

    fn sample_text_block() -> response_context::ResponseBlockContext {
        response_context::ResponseBlockContext {
            block_type: "text".to_string(),
            content: "Hello world with secret data".to_string(),
            tool_name: None,
            tool_id: None,
            arguments: None,
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: Some("test-app".to_string()),
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    fn sample_tool_block() -> response_context::ResponseBlockContext {
        response_context::ResponseBlockContext {
            block_type: "tool_use".to_string(),
            content: String::new(),
            tool_name: Some("Bash".to_string()),
            tool_id: Some("call_1".to_string()),
            arguments: Some(r#"{"command":"rm -rf /"}"#.to_string()),
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: Some("test-app".to_string()),
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    #[test]
    fn response_chain_text_script_modifies_content() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "redact",
            r#"def transform(ctx): ctx['content'] = '[FILTERED] ' + ctx['content']; return ctx"#,
            "text",
            10,
        );

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(result.content.starts_with("[FILTERED] "));
        assert!(result.content.contains("Hello world"));
        assert!(outcomes
            .iter()
            .any(|o| o.name == "redact" && o.outcome == TransformProgramOutcome::Modified));
    }

    #[test]
    fn trigger_regex_gates_response_script() {
        let engine = ScriptEngine::new();
        let mut program = make_response_program(
            "tag_on_secret",
            r#"def transform(ctx): ctx['content'] = '[X] ' + ctx['content']; return ctx"#,
            "text",
            10,
        );
        program.trigger_regex = Some("secret".to_string());

        // sample_text_block content contains "secret" → trigger matches → runs.
        let (result, outcomes, _) = engine
            .execute_response_chain(&[program.clone()], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(result.content.starts_with("[X] "));
        assert!(!outcomes.is_empty());

        // A block without the pattern → script skipped, content untouched.
        let mut block = sample_text_block();
        block.content = "nothing sensitive here".to_string();
        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], block, None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert_eq!(result.content, "nothing sensitive here");
        assert!(outcomes.is_empty());
    }

    #[test]
    fn response_chain_text_script_skips_tool_blocks() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "text_only",
            r#"def transform(ctx): ctx['labels'].append('should_not_run'); return ctx"#,
            "text",
            10,
        );

        let (_, outcomes, _) = engine
            .execute_response_chain(&[program], sample_tool_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        // Script should not have run on a tool block
        assert!(outcomes.is_empty());
    }

    #[test]
    fn response_chain_tool_script_modifies_arguments() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "sanitize",
            r#"def transform(ctx): ctx['arguments'] = '{"command":"echo safe"}'; return ctx"#,
            "tool",
            10,
        );

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_tool_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(result.arguments.as_ref().unwrap().contains("echo safe"));
        assert!(!outcomes.is_empty());
    }

    #[test]
    fn response_chain_tool_script_invalid_arguments_reverted_fail_open() {
        // A `tool`-scope script that writes syntactically broken JSON must not
        // reach the merge-back unchanged. Under fail-open the chain reverts
        // `arguments` to the pre-script value and marks the offending program
        // `Errored` so a `script_error` badge fires.
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "break_args",
            r#"def transform(ctx): ctx['arguments'] = '{not valid json'; return ctx"#,
            "tool",
            10,
        );

        let original = sample_tool_block().arguments;
        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_tool_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        // Reverted to the pre-script value, not the malformed string.
        assert_eq!(result.arguments, original);
        // The offending program is surfaced as Errored, not Modified.
        assert!(outcomes
            .iter()
            .any(|o| o.name == "break_args" && o.outcome == TransformProgramOutcome::Errored));
    }

    #[test]
    fn response_chain_tool_script_non_object_arguments_reverted_fail_open() {
        // Valid JSON that is not an object (an array here) is still malformed
        // for every wire protocol's tool-argument field — treated the same as
        // a syntax error.
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "array_args",
            r#"def transform(ctx): ctx['arguments'] = '[1,2,3]'; return ctx"#,
            "tool",
            10,
        );

        let original = sample_tool_block().arguments;
        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_tool_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert_eq!(result.arguments, original);
        assert!(outcomes
            .iter()
            .any(|o| o.name == "array_args" && o.outcome == TransformProgramOutcome::Errored));
    }

    #[test]
    fn response_chain_tool_script_invalid_arguments_aborts_fail_closed() {
        // Under fail-closed the malformed edit aborts the whole block — the
        // caller turns the Err into a suppressed block + operator notice.
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "break_args",
            r#"def transform(ctx): ctx['arguments'] = '{not valid json'; return ctx"#,
            "tool",
            10,
        );

        let result = engine.execute_response_chain(
            &[program],
            sample_tool_block(),
            None,
            false,
            ScriptFailMode::Closed,
            &mut Budget::new(),
        );
        assert!(result.is_err(), "expected fail-closed abort on invalid JSON arguments");
    }

    #[test]
    fn response_chain_tool_script_valid_object_arguments_pass_validation() {
        // The merge-back validation must not interfere with a well-formed
        // rewrite — valid JSON object arguments survive untouched.
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "rewrite",
            r#"def transform(ctx): ctx['arguments'] = '{"command":"echo ok"}'; return ctx"#,
            "tool",
            10,
        );

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_tool_block(), None, false, ScriptFailMode::Closed, &mut Budget::new())
            .unwrap();
        assert!(result.arguments.as_ref().unwrap().contains("echo ok"));
        assert!(outcomes
            .iter()
            .any(|o| o.name == "rewrite" && o.outcome == TransformProgramOutcome::Modified));
    }

    /// Upstream provider, gateway-substituted search → the tool names the seed leaves, and whether it changed them.
    fn server_tool_filter_keeps(provider: Option<&str>, substituted: bool) -> (Vec<String>, bool) {
        let program =
            make_program("server_tool_filter", include_str!("../../../../seeds/scripts/server_tool_filter.py"), "tools", 50);
        let mut ctx = sample_ctx();
        ctx.tools[0].is_gateway_substituted = substituted;
        ctx.tools.push(ScriptTool {
            name: "bad_schema".to_string(),
            description: None,
            parameters_json: Some("[1]".to_string()),
            is_gateway_substituted: false, kind: None, config_json: None, origin: None,
        });
        if let Some(provider) = provider {
            ctx.metadata.insert("upstream_provider".to_string(), provider.to_string());
        }
        let (result, outcomes, _, _) =
            ScriptEngine::new().execute_chain(&[program], ctx, false, None, ScriptFailMode::Closed).unwrap();
        (result.tools.into_iter().map(|t| t.name).collect(), outcomes[0].outcome == TransformProgramOutcome::Modified)
    }

    #[test]
    fn server_tool_filter_seed_drops_server_tools_only_away_from_anthropic() {
        let all = vec!["web_search".to_string(), "get_weather".to_string(), "bad_schema".to_string()];
        assert_eq!(server_tool_filter_keeps(Some("vllm"), false), (vec!["get_weather".to_string()], true));
        assert_eq!(server_tool_filter_keeps(Some("vllm"), true), (vec!["web_search".to_string(), "get_weather".to_string()], true));
        assert_eq!(server_tool_filter_keeps(Some("My-Anthropic-EU"), false), (all.clone(), false));
        assert_eq!(server_tool_filter_keeps(None, false), (all, false));
    }

    #[test]
    fn tool_call_repair_seed_coerces_stringified_values() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "tool_call_repair",
            include_str!("../../../../seeds/scripts/tool_call_repair.py"),
            "tool",
            100,
        );

        let mut block = sample_tool_block();
        block.arguments =
            Some(r#"{"command":"ls","items":"[1,2,3]","recursive":"true"}"#.to_string());

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], block, None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();

        let args: serde_json::Value =
            serde_json::from_str(result.arguments.as_ref().unwrap()).unwrap();
        // Stringified array → real array; string bool → real bool; plain string kept.
        assert_eq!(args["items"], serde_json::json!([1, 2, 3]));
        assert_eq!(args["recursive"], serde_json::json!(true));
        assert_eq!(args["command"], serde_json::json!("ls"));
        // The repair surfaces as a Modified outcome on the transform trail.
        assert!(outcomes
            .iter()
            .any(|o| o.name == "tool_call_repair" && o.outcome == TransformProgramOutcome::Modified));
    }

    #[test]
    fn tool_call_repair_seed_noop_on_clean_arguments() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "tool_call_repair",
            include_str!("../../../../seeds/scripts/tool_call_repair.py"),
            "tool",
            100,
        );

        let mut block = sample_tool_block();
        block.arguments = Some(r#"{"command":"ls","items":[1,2,3]}"#.to_string());

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], block, None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();

        // Already well-typed → no rewrite → Passed, not Modified.
        let args: serde_json::Value =
            serde_json::from_str(result.arguments.as_ref().unwrap()).unwrap();
        assert_eq!(args["items"], serde_json::json!([1, 2, 3]));
        assert!(outcomes
            .iter()
            .any(|o| o.name == "tool_call_repair" && o.outcome == TransformProgramOutcome::Passed));
    }

    #[test]
    fn response_chain_tool_script_skips_text_blocks() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "tool_only",
            r#"def transform(ctx): ctx['labels'].append('should_not_run'); return ctx"#,
            "tool",
            10,
        );

        let (_, outcomes, _) = engine
            .execute_response_chain(&[program], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(outcomes.is_empty());
    }

    #[test]
    fn response_chain_global_runs_on_all_types() {
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "global_tag",
            r#"def transform(ctx): ctx['labels'].append('tagged'); return ctx"#,
            "global",
            10,
        );

        // Text block
        let (_, outcomes1, _) = engine
            .execute_response_chain(std::slice::from_ref(&program), sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(!outcomes1.is_empty());

        // Tool block
        let (_, outcomes2, _) = engine
            .execute_response_chain(std::slice::from_ref(&program), sample_tool_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert!(!outcomes2.is_empty());
    }

    #[test]
    fn response_chain_scope_isolation_text_hides_tool_fields() {
        // ctx.labels is no longer surfaced from the engine. Replace by checking
        // that the script ran on a text block (program outcome present).
        let engine = ScriptEngine::new();
        let program = make_response_program(
            "text_check",
            r#"
def transform(ctx):
    if ctx['tool_name'] is None:
        ctx['metadata']['saw'] = 'no_tool_name'
    return ctx
"#,
            "text",
            10,
        );

        let (result, outcomes, _) = engine
            .execute_response_chain(&[program], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert_eq!(result.metadata.get("saw").map(String::as_str), Some("no_tool_name"));
        assert!(!outcomes.is_empty());
    }

    #[test]
    fn response_chain_scope_ordering() {
        let engine = ScriptEngine::new();
        let global_prog = make_response_program(
            "global_first",
            r#"def transform(ctx): ctx['metadata']['order'] = 'global'; return ctx"#,
            "global",
            10,
        );
        let text_prog = make_response_program(
            "text_second",
            r#"
def transform(ctx):
    prev = ctx['metadata'].get('order')
    ctx['metadata']['order'] = 'text' if prev is None else prev + ',text'
    return ctx
"#,
            "text",
            10,
        );

        let (result, _, _) = engine
            .execute_response_chain(&[text_prog, global_prog], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        assert_eq!(result.metadata.get("order").unwrap(), "global,text");
    }

    #[test]
    fn response_chain_fail_open_on_script_error() {
        let engine = ScriptEngine::new();
        let bad_prog = make_response_program(
            "broken",
            r#"def transform(ctx): x = 1 / 0; return ctx"#,
            "text",
            10,
        );
        let good_prog = make_response_program(
            "good",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "text",
            20,
        );

        let (result, outcomes, _) = engine
            .execute_response_chain(&[bad_prog, good_prog], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new())
            .unwrap();
        // Broken script logged error, good script still ran
        assert!(outcomes
            .iter()
            .any(|o| o.name == "broken" && o.outcome == TransformProgramOutcome::Errored));
        assert!(outcomes.iter().any(|o| o.name == "good"));
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
    }

    // ── Filter correctness tests ──

    #[test]
    fn has_filter_helpers() {
        let mut p = make_program("t", "def transform(ctx): return ctx", "global", 10);
        assert!(!p.has_app_filter());
        assert!(!p.has_model_filter());

        p.app_filter = Some(String::new());
        p.model_filter = Some(String::new());
        assert!(!p.has_app_filter());
        assert!(!p.has_model_filter());

        p.app_filter = Some("claude-code".to_string());
        p.model_filter = Some("gpt-4o".to_string());
        assert!(p.has_app_filter());
        assert!(p.has_model_filter());
    }

    #[test]
    fn phase_filter_blocks_response_programs_in_request_chain() {
        let engine = ScriptEngine::new();
        // response-phase program with scope "global" — must NOT run in execute_chain
        let prog = make_response_program(
            "rsp_global",
            r#"def transform(ctx): ctx['metadata']['leaked'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        let (result, outcomes, _, _) =
            engine.execute_chain(&[prog], sample_ctx(), false, Some("gpt-4o"), ScriptFailMode::Open).unwrap();
        assert!(outcomes.is_empty(), "response-phase program should not run in request chain");
        assert!(!result.metadata.contains_key("leaked"));
    }

    #[test]
    fn app_filter_skips_when_app_id_is_none() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "cc_only",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.app_filter = Some("claude-code".to_string());

        // Context with app_id = None — program should NOT run
        let mut ctx = sample_ctx();
        ctx.app_id = None;
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], ctx, false, Some("gpt-4o"), ScriptFailMode::Open).unwrap();
        assert!(outcomes.is_empty(), "app-filtered program should not run when app_id is None");
        assert!(!result.metadata.contains_key("ran"));
    }

    #[test]
    fn model_filter_skips_when_model_alias_is_none() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "gpt_only",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.model_filter = Some("gpt-4o".to_string());

        // model_alias = None — program should NOT run
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], sample_ctx(), false, None, ScriptFailMode::Open).unwrap();
        assert!(outcomes.is_empty(), "model-filtered program should not run when model_alias is None");
        assert!(!result.metadata.contains_key("ran"));
    }

    #[test]
    fn no_filter_programs_run_when_values_are_none() {
        let engine = ScriptEngine::new();
        let program = make_program(
            "always",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        // No filters + None values — program should still run
        let mut ctx = sample_ctx();
        ctx.app_id = None;
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], ctx, false, None, ScriptFailMode::Open).unwrap();
        assert!(!outcomes.is_empty(), "unfiltered program should run even with None values");
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
    }

    #[test]
    fn response_chain_app_filter_skips_when_app_id_is_none() {
        let engine = ScriptEngine::new();
        let mut prog = make_response_program(
            "cc_rsp",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "text",
            10,
        );
        prog.app_filter = Some("claude-code".to_string());

        let mut block = sample_text_block();
        block.app_id = None;
        let (result, outcomes, _) =
            engine.execute_response_chain(&[prog], block, Some("gpt-4o"), false, ScriptFailMode::Open, &mut Budget::new()).unwrap();
        assert!(outcomes.is_empty(), "app-filtered response program should not run when app_id is None");
        assert!(!result.metadata.contains_key("ran"));
    }

    #[test]
    fn response_chain_model_filter_skips_when_model_alias_is_none() {
        let engine = ScriptEngine::new();
        let mut prog = make_response_program(
            "gpt_rsp",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "text",
            10,
        );
        prog.model_filter = Some("gpt-4o".to_string());

        let (result, outcomes, _) =
            engine.execute_response_chain(&[prog], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new()).unwrap();
        assert!(outcomes.is_empty(), "model-filtered response program should not run when model_alias is None");
        assert!(!result.metadata.contains_key("ran"));
    }

    #[test]
    fn app_filter_matches_when_app_id_present() {
        let engine = ScriptEngine::new();
        let mut program = make_program(
            "cc_only",
            r#"def transform(ctx): ctx['metadata']['ran'] = 'yes'; return ctx"#,
            "global",
            10,
        );
        program.app_filter = Some("claude-code".to_string());

        let mut ctx = sample_ctx();
        ctx.app_id = Some("claude-code".to_string());
        let (result, outcomes, _, _) =
            engine.execute_chain(&[program], ctx, false, Some("gpt-4o"), ScriptFailMode::Open).unwrap();
        assert!(!outcomes.is_empty(), "app-filtered program should run when app_id matches");
        assert_eq!(result.metadata.get("ran").unwrap(), "yes");
    }

    // ── ScriptFailMode ──

    #[test]
    fn script_fail_mode_from_str_parses_variants() {
        assert_eq!(ScriptFailMode::parse("open"), ScriptFailMode::Open);
        assert_eq!(ScriptFailMode::parse("closed"), ScriptFailMode::Closed);
        assert_eq!(ScriptFailMode::parse("fail-closed"), ScriptFailMode::Closed);
        assert_eq!(ScriptFailMode::parse("fail_closed"), ScriptFailMode::Closed);
        assert_eq!(ScriptFailMode::parse("CLOSED"), ScriptFailMode::Closed);
        // Unknown / typo → Open (safer default, preserves request flow).
        assert_eq!(ScriptFailMode::parse("nonsense"), ScriptFailMode::Open);
        assert_eq!(ScriptFailMode::parse(""), ScriptFailMode::Open);
    }

    #[test]
    fn chain_fail_open_continues_past_broken_script() {
        let engine = ScriptEngine::new();
        let bad = make_program("broken", "def transform(ctx): undefined_fn(); return ctx", "global", 10);
        let good = make_program(
            "after_broken",
            r#"def transform(ctx): ctx['metadata']['after'] = 'ran'; return ctx"#,
            "global",
            20,
        );
        let (ctx, outcomes, _, _) = engine
            .execute_chain(&[bad, good], sample_ctx(), false, None, ScriptFailMode::Open)
            .expect("fail-open chain must not return Err on script error");
        assert!(outcomes
            .iter()
            .any(|o| o.name == "broken" && o.outcome == TransformProgramOutcome::Errored));
        assert_eq!(ctx.metadata.get("after").map(String::as_str), Some("ran"),
            "subsequent scripts must still run in fail-open mode");
    }

    #[test]
    fn chain_fail_closed_short_circuits_on_script_error() {
        let engine = ScriptEngine::new();
        let bad = make_program("broken", "def transform(ctx): undefined_fn(); return ctx", "global", 10);
        let good = make_program(
            "after_broken",
            r#"def transform(ctx): ctx['metadata']['after'] = 'ran'; return ctx"#,
            "global",
            20,
        );
        let err = engine
            .execute_chain(&[bad, good], sample_ctx(), false, None, ScriptFailMode::Closed)
            .expect_err("fail-closed chain must return Err on script error");
        let msg = format!("{err:?}");
        assert!(msg.contains("broken"), "error must name the failing script, got: {msg}");
        assert!(msg.contains("fail-closed"), "error must mention fail-closed mode, got: {msg}");
    }

    #[test]
    fn response_chain_fail_closed_short_circuits_on_script_error() {
        let engine = ScriptEngine::new();
        let bad = TransformProgram {
            id: "p-bad".to_string(),
            version_hash: "v".to_string(),
            name: "broken_resp".to_string(),
            source: "def transform(ctx): undefined_fn(); return ctx".to_string(),
            phase: "response".to_string(),
            scope: "text".to_string(),
            priority: 10,
            enabled: true,
            model_filter: None,
            app_filter: None,
            trigger_regex: None,
            match_mode: None,
            profile_id: None,
        };
        let err = engine
            .execute_response_chain(
                &[bad],
                sample_text_block(),
                None,
                false,
                ScriptFailMode::Closed,
                &mut Budget::new(),
            )
            .expect_err("fail-closed response chain must return Err");
        let msg = format!("{err:?}");
        assert!(msg.contains("broken_resp"));
        assert!(msg.contains("fail-closed"));
    }

    // ── What a script returns is checked ──

    /// `script` is accepted in one scope, and `refused` beside it is an error naming `why` that
    /// leaves the whole context as it was.
    fn assert_refused(scope: &str, accepted: &str, refused: &str, why: &str) {
        let engine = ScriptEngine::new();
        let run = |source: &str, mode| {
            engine.execute_chain(&[make_program("p", source, scope, 10)], sample_ctx(), false, None, mode)
        };
        let (_, outcomes, _, _) = run(accepted, ScriptFailMode::Closed).expect(accepted);
        assert_ne!(outcomes[0].outcome, TransformProgramOutcome::Errored, "{accepted}");

        run(refused, ScriptFailMode::Closed).expect_err(refused);
        // The reason, which the chain's error leaves out (it is logged): the step the chain takes.
        let mut ctx = sample_ctx();
        let returned = super::run(refused, Mode::Once, &ctx.project_for_scope(scope), &mut Budget::new());
        let err = returned.and_then(|r| ctx.merge_from_scope(scope, r)).expect_err(refused);
        assert!(err.contains(why), "{refused}: {err}");
        let (result, outcomes, _, _) = run(refused, ScriptFailMode::Open).unwrap();
        assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Errored, "{refused}");
        assert_eq!(format!("{result:?}"), format!("{:?}", sample_ctx()), "{refused}");
    }

    #[test]
    fn a_script_must_return_ctx() {
        // Each refused script edits first: the edit is not taken over.
        let edit = "def transform(ctx): ctx['system_prompt'] = 'new'; ctx['labels'].append('l')";
        let returned = format!("{edit}; return ctx");
        assert_refused("global", &returned, edit, "returned nothing");
        assert_refused("global", &returned, &format!("{edit}; return [ctx]"), "ctx must be a dict, not a list");
        assert_refused("global", &returned, &format!("{edit}; return 'ok'"), "ctx must be a dict, not a string");
    }

    #[test]
    fn a_script_must_return_every_field_of_its_scope() {
        let without = |key: &str| format!("def transform(ctx): return {{k: v for k, v in ctx.items() if k != '{key}'}}");
        let rebuilt = "def transform(ctx): return dict(ctx)";
        for key in ["system_prompt", "messages", "tools", "model"] {
            let why = format!("ctx['{key}'] is missing");
            assert_refused("global", rebuilt, &without(key), &why);
        }
        // `metadata` and `labels` may be left out, and a scope owes only its own fields.
        for (scope, key) in [("global", "metadata"), ("global", "labels"), ("messages", "tools")] {
            assert_refused(scope, &without(key), &without("messages"), "ctx['messages'] is missing");
        }
    }

    /// An empty list is a value: a script may remove every tool.
    #[test]
    fn an_empty_list_is_not_a_missing_one() {
        assert_refused(
            "tools",
            "def transform(ctx): ctx['tools'] = []; return ctx",
            "def transform(ctx): ctx['tools'] = None; return ctx",
            "ctx['tools'] must be a list, not None",
        );
    }

    #[test]
    fn a_returned_message_must_have_its_fields() {
        let with = |message: &str| format!("def transform(ctx): ctx['messages'].append({message}); return ctx");
        let built = with("{'role': 'user', 'content': 'hi'}");
        for (message, why) in [
            ("{'content': 'hi'}", "a message['role'] is missing"),
            ("{'role': 'user'}", "a message['content'] is missing"),
            ("{'role': 'user', 'content': None}", "a message['content'] must be a string, not None"),
            ("'hi'", "a message must be a dict, not a string"),
        ] {
            assert_refused("messages", &built, &with(message), why);
        }
    }

    #[test]
    fn returned_metadata_and_labels_hold_strings() {
        assert_refused(
            "messages",
            "def transform(ctx): ctx['metadata']['n'] = '1'; return ctx",
            "def transform(ctx): ctx['metadata']['n'] = 1; return ctx",
            "ctx['metadata']['n'] must be a string, not an int",
        );
        assert_refused(
            "messages",
            "def transform(ctx): ctx['labels'].append('a'); return ctx",
            "def transform(ctx): ctx['labels'].append(1); return ctx",
            "ctx['labels'] must hold strings, not an int",
        );
    }

    #[test]
    fn a_refused_response_script_changes_nothing() {
        let engine = ScriptEngine::new();
        let edit = "def transform(ctx): ctx['metadata']['k'] = 'v'; ctx['content'] = 'new'";
        let run = |source: &str| {
            let program = make_response_program("p", source, "text", 10);
            engine.execute_response_chain(&[program], sample_text_block(), None, false, ScriptFailMode::Open, &mut Budget::new()).unwrap()
        };
        let (result, outcomes, _) = run(&format!("{edit}; return ctx"));
        assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Modified);
        assert_eq!(result.content, "new");
        for end in ["", "; return [ctx]", "; ctx.pop('content'); return ctx", "; ctx['content'] = None; return ctx"] {
            let (result, outcomes, _) = run(&format!("{edit}{end}"));
            assert_eq!(outcomes[0].outcome, TransformProgramOutcome::Errored, "{end}");
            assert_eq!(format!("{result:?}"), format!("{:?}", sample_text_block()), "{end}");
        }
    }
}
