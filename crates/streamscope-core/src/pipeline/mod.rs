//! Request and response transform pipeline.
//!
//! Orchestrates all modifications to LLM requests and responses. Request-phase
//! transforms run after routing in fixed order: tool policy enforcement, the
//! script chain (by scope and priority), stream options injection, and tool name
//! sanitization. Response-phase transforms run during SSE streaming via the
//! [`response_blocks::BlockAccumulator`].
//!
//! Protocol translation between API formats lives in [`translate`]. JSON
//! response healing for malformed output lives in [`healing`].

pub mod capabilities;
pub mod healing;
pub mod inbound_scan;
pub mod loop_guard;
pub mod web_replay;
pub mod request;
pub mod response;
pub mod response_blocks;
pub mod response_pipeline;
pub mod sanitize;
pub mod tool_descriptions;
pub mod translate;

use crate::api::ApiRequest;
use crate::audit::badge::{AuditBadge, BadgeBuilder};
use crate::auth::UserContext;
use crate::error::AppError;
use crate::guardrail::{Checkpoint, ExpertResult, GuardrailSettings, Unchecked, Withheld};
use crate::scripting::{ScriptEngine, TransformProgram};

pub use request::{
    scan_inbound_request, InboundGuardrailOutcome, TransformFlags, TransformResult,
};

/// Everything the request phase produced: the transform chain's result and the
/// inbound guardrail's outcome, still separate so callers can drain each side's
/// detail (diffs, steps) into their own audit shapes.
pub struct RequestPhaseOutcome {
    pub transform: TransformResult,
    pub guardrail: InboundGuardrailOutcome,
}

impl RequestPhaseOutcome {
    /// The combined badge set for the audit row: the transform chain's badges
    /// with the guardrail's merged in, and the unified `Modified` chip stamped
    /// when guardrail enforce mutated a message. Drains both badge sources;
    /// call once. `refused`: the caller forwards nothing of this request, so
    /// nothing went out changed. Not every caller refuses what
    /// [`InboundGuardrailOutcome::refuse`] names: one that waits
    /// ([`inbound_scan::Observing::Waits`]) answers with what was replaced.
    pub fn merged_badges(&mut self, refused: bool) -> BadgeBuilder {
        let mut badges = std::mem::take(&mut self.transform.badges);
        for badge in std::mem::take(&mut self.guardrail.badges) {
            badges.add(badge);
        }
        if self.guardrail.messages_modified && !refused {
            badges.add_modified();
        }
        badges
    }
}

/// A request phase that ended with nothing to forward.
#[derive(Debug)]
pub struct RequestPhaseFailure {
    pub error: AppError,
    /// What the guardrail had found by then, for the failed request's row: a
    /// finding it does not carry is not reported again.
    pub badges: Vec<AuditBadge>,
    /// What it still reads, for the same row.
    pub beside: Option<inbound_scan::InboundScan>,
}

impl From<AppError> for Box<RequestPhaseFailure> {
    fn from(error: AppError) -> Self {
        Box::new(RequestPhaseFailure { error, badges: Vec::new(), beside: None })
    }
}

/// Run the full request phase on `request` in place: the transform chain
/// (gateway-owned field strip → tool policy → script chain →
/// stream-options injection → tool-name sanitization → the history's tool
/// references pointed at the final declarations, see
/// [`request::transform_request`]) followed by the
/// inbound-prompt guardrail ([`scan_inbound_request`]) and, beside it, the check
/// of what the tools say of themselves ([`tool_descriptions`]). This is the one entry
/// point shared by the forwarding proxy path and the out-of-band `/v1/analyze`
/// RPC, so both apply identical policy in identical order.
#[expect(clippy::too_many_arguments)]
pub async fn run_request_phase(
    request: &mut ApiRequest,
    user: &UserContext,
    reader: &crate::guardrail::Reader,
    script_engine: &ScriptEngine,
    active_programs: &[TransformProgram],
    guardrail: &GuardrailSettings,
    app_id: Option<&str>,
    context_window: Option<i32>,
    upstream_provider: Option<&str>,
    needs_translation: bool,
    capture_diffs: bool,
    tool_rules: &[crate::config::tool_rules::Rule],
    tool_enforcement: crate::config::tool_enforcement::ToolEnforcement,
    field_profiles: Option<&crate::config::tool_rules::FieldProfileSet>,
    mcp_config: Option<&crate::config::mcp::McpConfig>,
    sanitize_tool_names: bool,
    script_fail_mode: crate::scripting::ScriptFailMode,
    request_content: Option<&crate::proxy::content::RequestContent>,
    conversation: Option<uuid::Uuid>,
    loop_guard: &crate::config::loop_guard::LoopGuardSettings,
    observing: inbound_scan::Observing,
) -> Result<RequestPhaseOutcome, Box<RequestPhaseFailure>> {
    // The loop guard reads the history as the client sent it, before any
    // transform edits it.
    let tool_loop = loop_guard::evaluate(request, loop_guard);
    let mut transform = request::transform_request(
        request,
        user,
        script_engine,
        active_programs,
        app_id,
        context_window,
        upstream_provider,
        needs_translation,
        capture_diffs,
        tool_rules,
        tool_enforcement,
        field_profiles,
        mcp_config,
        sanitize_tool_names,
        script_fail_mode,
    )
    .await?;

    // The inbound guardrail's keys, built only for a request it screens. Those
    // of `request_content` name the client's items; once the request was
    // rewritten before this phase (`None`), or the transform chain rewrote a
    // message or added or removed an item (a tool policy's notice as a new
    // system message), they no longer name what is forwarded, so they are
    // taken from the request as it now stands.
    let screen_keys = guardrail.request_checks().any().then(|| {
        let items = crate::api::domain_request::DomainRequest::conversation_len(request);
        match request_content {
            Some(content) if !transform.flags.messages_modified && content.link_hashes.len() == items => {
                content.screen_keys()
            }
            _ => crate::proxy::content::screen_keys_of(request),
        }
    });
    // The tools as they are forwarded: policy, scripts and substitutions are done.
    let of_tools = guardrail.injection(Checkpoint::ToolDescriptions);
    let tools = match of_tools {
        Some(_) => tool_descriptions::collect(request)?,
        None => Vec::new(),
    };
    let (inbound, mut tools) = tokio::join!(
        request::scan_inbound_request(request, guardrail, reader, conversation, screen_keys.as_deref(), observing),
        tool_descriptions::screen(of_tools, tools, reader, conversation, observing),
    );
    let mut guardrail = match inbound {
        Ok(inbound) => inbound,
        Err(error) => return Err(Box::new(RequestPhaseFailure { error, badges: tools.badges, beside: tools.beside })),
    };
    // One that waits is refused by its caller, or by nobody.
    if guardrail.refuse.is_some() && matches!(observing, inbound_scan::Observing::Beside { .. }) {
        // When a check gave no answer, the request is refused for whatever it did not read.
        let unanswered = guardrail.refuse == Some(Withheld::Unavailable);
        let of_it = |r: &ExpertResult| r.place == Checkpoint::UserMessages || (unanswered && r.unchecked.is_some_and(|why| why != Unchecked::TooLong));
        reader.results().refused(of_it);
    }
    let strips = std::mem::take(&mut tools.strips);
    guardrail.join(tools);
    if !strips.is_empty() {
        if let Err(error) = tool_descriptions::withhold(request, &strips) {
            return Err(Box::new(RequestPhaseFailure { error, badges: guardrail.badges, beside: guardrail.beside }));
        }
        transform.flags.tools_modified = true;
        transform.badges.add_modified();
    }

    // Its note is written last, after the guardrail screened the client's
    // content: the gateway's own text is never screened as the user's. Where
    // the guardrail withheld content, the note (which speaks of results the
    // model can no longer read) is not written: recorded as due.
    if let Some(verdict) = tool_loop {
        record_tool_loop(request, verdict, &mut transform, guardrail.messages_modified);
    }

    Ok(RequestPhaseOutcome {
        transform,
        guardrail,
    })
}


/// Apply the loop guard's verdict ([`loop_guard::settle`]) and record what
/// happened: the badge, and for a rewrite, its injection blocks and the
/// `Modified` chip.
fn record_tool_loop(
    request: &mut ApiRequest,
    verdict: loop_guard::LoopVerdict,
    transform: &mut TransformResult,
    content_withheld: bool,
) {
    let (verdict, changes) = if content_withheld && verdict.action != loop_guard::ToolLoopAction::Detected {
        let due = Some(verdict.action);
        (loop_guard::LoopVerdict { action: loop_guard::ToolLoopAction::Detected, would: due, ..verdict }, Vec::new())
    } else {
        loop_guard::settle(request, &verdict)
    };
    for (field, action, content, scope) in changes {
        transform.injection_blocks.push(crate::proxy::content::InjectionBlock {
            transform: "loop_guard".to_string(),
            scope: scope.to_string(),
            field,
            action: action.to_string(),
            content,
        });
        transform.badges.add_modified();
    }
    let finding = verdict.finding;
    transform.badges.add(crate::audit::AuditBadge::ToolLoop {
        streak: finding.streak,
        call_streak: finding.call_streak,
        cycle_len: finding.cycle_len,
        tools: finding.tools,
        action: verdict.action,
        would: verdict.would,
        capped: finding.capped,
    });
}
