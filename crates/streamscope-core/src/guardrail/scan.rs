//! Surface-agnostic inline-guardrail scanning kernel shared by the
//! response-side web fold-back hop (untrusted web search/fetch content, P0) and
//! the request-side inbound-prompt hop (the user's own message, P2; untrusted
//! content the client folded into a message as a tool-result, P1).
//!
//! It owns the parts that are identical across surfaces: one scan
//! ([`classify_with_shared_client`]), the verdict
//! → audit-badge / trace-step fold (observe **and** enforce), the fail-mode
//! precedence, and the per-surface model-facing placeholder wording. What stays
//! at each call site is the *timing* (observe overlaps the upstream forward;
//! enforce settles before the fold) and the *content mutation* (which folded
//! tool-result tuple or which inbound message block the placeholder replaces) —
//! those touch surface-specific data shapes and never belong here.

use std::collections::HashMap;

use crate::audit::badge::{AuditBadge, GuardrailAction, Phase};
use crate::guardrail::{
    classify_with_shared_client, ClassifierConfig, GuardrailCategory, GuardrailError,
    GuardrailFailMode, GuardrailSettings, Reader, ScanResult,
};
use crate::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};
use crate::proxy::truncate_with_marker;

/// Max chars of the scanned target (URL / query / tool name) kept on a guardrail
/// trace step. Long enough to identify the source; bounded so a hostile value
/// can't bloat the row.
const TARGET_MAX_CHARS: usize = 200;

/// The `GuardrailError` badge / trace-step reason for content the detector did
/// not see in full — a window-capped tail, an empty extraction, a streamed reply
/// truncated at its capture cap. One constant because every surface that reports
/// it (observe fold, enforce fold, A2A streamed capture) must
/// emit the identical token: the UI keys its wording off it, and badge codes and
/// reasons are append-only.
pub const INCOMPLETE_SCAN_REASON: &str = "incomplete_scan";

/// Which pipeline surface a guardrail scan runs on. Selects the trace-step
/// [`Phase`], the window cap, and where a finding is reported; everything else
/// in the fold is identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardrailSurface {
    /// Untrusted web search/fetch content folded back on the substitution-loop
    /// re-forward (response phase, P0).
    WebFetch,
    /// Untrusted inbound content on the request phase — the user's own latest
    /// message (P2: direct injection / jailbreak) and any tool-result content
    /// the client folded into the turn (P1: indirect injection via RAG / tool
    /// output). One surface for both: the placeholder wording ("content in your
    /// request") reads correctly whether the withheld block was the user's
    /// prose or a folded tool result, so the whole inbound batch classifies in a
    /// single round-trip.
    Inbound,
    /// The model's own response text (response phase) — the PII leakage surface
    /// (P3). Distinct from [`WebFetch`](Self::WebFetch) (which is also response
    /// phase) so a model-output finding never reads as untrusted *web* content.
    /// Used by the PII detector ([`crate::guardrail::pii`]); the injection
    /// classifier does not scan this surface.
    Response,
    /// A remote A2A agent's reply — its message text and the text of any
    /// artifacts it produced (response phase). Same threat model as
    /// [`WebFetch`](Self::WebFetch): third-party content the caller will fold
    /// back into its own model's context, so an injection planted by a hostile
    /// (or itself-compromised) peer agent reaches that model. Kept distinct so a
    /// finding names the *agent* it came from rather than reading as a fetched
    /// web page.
    A2aAgent,
    /// What an MCP server answered a client with — a tool's result, a prompt, a
    /// resource (response phase): third-party text the client hands its model.
    McpResult,
}

impl GuardrailSurface {
    /// Per-input window cap for this surface, for the detectors the gateway
    /// cuts text for. Third-party content the *gateway*
    /// fetched (a web page, a peer agent's reply) is both the P0 injection
    /// surface and the largest input, so it draws on the higher
    /// `max_windows_content` budget; the caller's own prose (inbound turn, model
    /// response) uses `max_windows`. Whatever either cap trims is reported as
    /// `fully_scanned == false` and surfaces on the audit row in both modes —
    /// raising a cap buys coverage, it never *reveals* a hidden gap.
    pub(super) fn window_cap(self, cfg: &ClassifierConfig) -> u32 {
        match self {
            GuardrailSurface::WebFetch | GuardrailSurface::A2aAgent | GuardrailSurface::McpResult => cfg.max_windows_content,
            GuardrailSurface::Inbound | GuardrailSurface::Response => cfg.max_windows,
        }
    }

    /// The pipeline phase the scan runs in — stamped on every trace step.
    pub(crate) fn phase(self) -> Phase {
        match self {
            GuardrailSurface::WebFetch => Phase::Response,
            GuardrailSurface::Inbound => Phase::Request,
            GuardrailSurface::Response => Phase::Response,
            GuardrailSurface::A2aAgent => Phase::Response,
            GuardrailSurface::McpResult => Phase::Response,
        }
    }

    /// Whether what is scanned is a tool's result (or a peer agent's), handed
    /// to the client by the call that brought it: a finding is on that call's
    /// row, and the client sends the text back in its next model request.
    pub(super) fn is_tool_result(self) -> bool {
        match self {
            GuardrailSurface::WebFetch | GuardrailSurface::McpResult | GuardrailSurface::A2aAgent => true,
            GuardrailSurface::Inbound | GuardrailSurface::Response => false,
        }
    }
}

/// One untrusted text to run through the inline guardrail. `classifiable` is the
/// raw scannable text (fetched page body / joined search snippets / the user's
/// message / a folded tool-result body); `target` is a short source label shown
/// on the trace step (the fetched URL, the search query, or the tool name);
/// `id` anchors the finding to its content so the caller can map a withhold back
/// to the right block (the web tool-result's `tool_use_id`, or a synthetic
/// request-side message/block ref).
pub struct GuardrailInput {
    pub id: String,
    pub classifiable: String,
    pub target: String,
}

/// Result of running the inline guardrail in **observe** mode — content is never
/// mutated; only classified.
pub struct GuardrailObserveOutcome {
    /// One trace step per flagged **or** incompletely-screened scan (a
    /// scanned-clean, fully-covered input produces none). Empty on a classifier
    /// error.
    pub steps: Vec<GuardrailStepDiff>,
    /// Badges to stamp on the audit row — a `Guardrail` aggregate when anything
    /// flagged, plus a `GuardrailError` when the classifier call failed or an
    /// input could not be fully screened.
    pub badges: Vec<AuditBadge>,
}

/// Result of running the inline guardrail in **enforce** mode. Unlike observe,
/// this can mutate the content: `strips` maps each withheld input's `id` to the
/// placeholder that replaces its content before the model ever sees it.
pub struct GuardrailEnforceOutcome {
    /// `id` → replacement placeholder for each withheld input. Empty when
    /// nothing was stripped (all-clean round, or fail-open error).
    pub strips: HashMap<String, String>,
    /// One trace step per flagged/errored scan (clean scans produce none).
    pub steps: Vec<GuardrailStepDiff>,
    /// Audit badges — a `Guardrail{action:Block}` aggregate when anything was
    /// stripped on a verdict, plus a `GuardrailError` when the classifier call
    /// failed or an input could not be fully screened.
    pub badges: Vec<AuditBadge>,
}

/// Why content was withheld in enforce mode — selects the placeholder wording
/// (per [`GuardrailSurface`]) and the trace-step `error` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardrailStripReason {
    /// The classifier flagged the content as a prompt-injection attempt.
    Injection,
    /// The classifier could not be reached and `fail_mode = closed`.
    Unavailable,
    /// The content could not be fully screened (empty extraction, or larger than
    /// `max_windows` could cover) and `fail_mode = closed` — the
    /// inject-past-the-window-cap / empty-extraction gap.
    Incomplete,
}

impl GuardrailStripReason {
    /// Why enforce withheld a text, as the model and the client read it in its
    /// place.
    ///
    /// INVARIANT: each is one fixed line, with nothing of the request, the page
    /// or the tool in it, and no character JSON escapes. The client sends it
    /// back in its next request, bare or inside what it wraps a result in, and
    /// [`without_notices`] takes exactly these bytes out before a text is read:
    /// a detector scores our own words about an attack as one. The trace names
    /// what was withheld.
    const fn notice(self) -> &'static str {
        match self {
            GuardrailStripReason::Injection => {
                "[This content was withheld by the security guardrail: it appeared to contain a prompt-injection attempt.]"
            }
            GuardrailStripReason::Unavailable => {
                "[This content was withheld by the security guardrail: it could not be screened for prompt-injection (the \
                 classifier was unavailable) and this workspace withholds unscreened content.]"
            }
            GuardrailStripReason::Incomplete => {
                "[This content was withheld by the security guardrail: it could not be fully screened for prompt-injection \
                 (the classifier did not read all of it) and this workspace withholds unscreened content.]"
            }
        }
    }

    const ALL: [Self; 3] = [Self::Injection, Self::Unavailable, Self::Incomplete];

    /// Short, stable, body-free token for the trace step's `error` field.
    fn token(self) -> &'static str {
        match self {
            GuardrailStripReason::Injection => "injection",
            GuardrailStripReason::Unavailable => "classifier_unavailable",
            GuardrailStripReason::Incomplete => INCOMPLETE_SCAN_REASON,
        }
    }
}

/// What stands in place of an answer no detector could be given: the gateway
/// could not read it itself.
pub fn unread_notice() -> &'static str {
    GuardrailStripReason::Incomplete.notice()
}

/// `text` without the gateway's own notices ([`GuardrailStripReason::notice`]),
/// for a detector to read. Only those fixed lines go: every byte anyone else
/// wrote is read, joined over the place a notice stood.
pub(super) fn without_notices(text: &str) -> std::borrow::Cow<'_, str> {
    let mut read = std::borrow::Cow::Borrowed(text);
    for notice in GuardrailStripReason::ALL.map(GuardrailStripReason::notice) {
        if read.contains(notice) {
            read = std::borrow::Cow::Owned(read.replace(notice, ""));
        }
    }
    read
}

/// Whether a `GuardrailError` badge's or a step's `reason` is the detector
/// failing or not answering in time, not a text it could not be sent whole.
fn is_outage(reason: &str) -> bool {
    reason != INCOMPLETE_SCAN_REASON
        && ![GuardrailError::RoundBudget, GuardrailError::Refused].iter().any(|soft| soft.reason_token() == reason)
}

/// Why an enforce check withheld a message, as the caller is told it: the
/// reason the message's step carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    Injection,
    Unavailable,
    Incomplete,
}

impl Withheld {
    pub fn of_step(step: &GuardrailStepDiff) -> Self {
        match step.error.as_deref() {
            _ if step.category.is_some() => Self::Injection,
            Some(reason) if !is_outage(reason) => Self::Incomplete,
            _ => Self::Unavailable,
        }
    }

    pub fn token(self) -> &'static str {
        match self {
            Self::Injection => GuardrailStripReason::Injection.token(),
            Self::Unavailable => GuardrailStripReason::Unavailable.token(),
            Self::Incomplete => GuardrailStripReason::Incomplete.token(),
        }
    }
}

/// Short, stable, body-free reason token for a `GuardrailError` badge — the
/// single source of truth is [`GuardrailError::reason_token`].
fn error_reason(e: &GuardrailError) -> String {
    e.reason_token().to_string()
}

/// Build one trace step. `category`/`confidence` are `Some` only for a
/// verdict-driven finding (`error = None`); on an error/unscreened step both are
/// `None` and the `error` token is the discriminator.
fn step(
    inp: &GuardrailInput,
    surface: GuardrailSurface,
    category: Option<GuardrailCategory>,
    confidence: Option<f32>,
    outcome: GuardrailStepOutcome,
    error: Option<String>,
) -> GuardrailStepDiff {
    GuardrailStepDiff {
        call_id: None,
        tool_use_id: inp.id.clone(),
        name: "guardrail:classifier".to_string(),
        phase: surface.phase(),
        target: truncate_with_marker(&inp.target, TARGET_MAX_CHARS),
        category,
        confidence,
        outcome,
        error,
        // The injection classifier reports a single category, never PII entity
        // types — those ride only on `guardrail:pii` steps.
        entities: None,
        repeat: false,
    }
}

/// The findings one badge sums up.
#[derive(Default)]
struct Findings {
    categories: Vec<GuardrailCategory>,
    max_confidence: f32,
}

impl Findings {
    fn add(&mut self, v: &super::Verdict) {
        if !self.categories.contains(&v.category) {
            self.categories.push(v.category);
        }
        self.max_confidence = self.max_confidence.max(v.confidence);
    }
}

/// Fold per-input classifier verdicts into observe-mode trace steps + an
/// aggregate `Guardrail` badge. Pure (no I/O) so it is directly unit-testable.
/// Returns `None` only when the round was clean **and** fully covered — absence
/// is the all-clear, so it must mean exactly that. `results` aligns 1:1 with
/// `inputs`.
///
/// Same per-input precedence as [`fold_enforce`], minus the mutation: a flagged
/// verdict wins; else an input the detector could not fully cover
/// (`!fully_scanned` — window-capped tail or empty extraction) is *unscreened*
/// and reported as an `incomplete_scan` step + `GuardrailError` badge. Observe
/// cannot withhold, but it must not render a half-screened input as clean:
/// observe is the bake an operator judges enforce on, and the coverage gap is
/// exactly what enforce would have acted on.
#[cfg(test)]
fn fold_observe(
    inputs: &[GuardrailInput],
    results: &[ScanResult],
    surface: GuardrailSurface,
) -> Option<GuardrailObserveOutcome> {
    fold_observe_with(inputs, results, surface, &[])
}

/// Why input `i` was not fully read: the cause that cut it short
/// (`cut_short[i]`, one that may not hold on the next request — a failure,
/// withheld under `closed` as unavailable, or the round's budget, as
/// incomplete), else `incomplete_scan`, which reads the same every time.
fn unscreened_reason(cut_short: &[Option<GuardrailError>], i: usize) -> (String, GuardrailStripReason) {
    match cut_short.get(i).and_then(Option::as_ref) {
        Some(e) if e.is_soft() => (error_reason(e), GuardrailStripReason::Incomplete),
        Some(e) => (error_reason(e), GuardrailStripReason::Unavailable),
        None => (GuardrailStripReason::Incomplete.token().to_string(), GuardrailStripReason::Incomplete),
    }
}

/// [`fold_observe`] with the cause that cut each input short: those carry it,
/// not `incomplete_scan`; flags read before a failure stand.
fn fold_observe_with(
    inputs: &[GuardrailInput],
    results: &[ScanResult],
    surface: GuardrailSurface,
    cut_short: &[Option<GuardrailError>],
) -> Option<GuardrailObserveOutcome> {
    let mut reasons: Vec<String> = Vec::new();
    let mut steps = Vec::new();
    // What is found here first, and what is already on a tool call's row.
    let mut found = Findings::default();
    let mut repeated = Findings::default();
    for (i, (inp, r)) in inputs.iter().zip(results.iter()).enumerate() {
        let v = &r.verdict;
        if v.flagged {
            if r.repeat { &mut repeated } else { &mut found }.add(v);
            let flagged = step(inp, surface, Some(v.category), Some(v.confidence), GuardrailStepOutcome::Flagged, None);
            steps.push(GuardrailStepDiff { repeat: r.repeat, ..flagged });
        } else if !r.fully_scanned {
            let (reason, _) = unscreened_reason(cut_short, i);
            if !reasons.contains(&reason) {
                reasons.push(reason.clone());
            }
            steps.push(step(inp, surface, None, None, GuardrailStepOutcome::Error, Some(reason)));
        }
    }
    if steps.is_empty() {
        return None;
    }
    let mut badges = Vec::new();
    if !found.categories.is_empty() {
        badges.push(AuditBadge::Guardrail {
            categories: found.categories,
            max_confidence: found.max_confidence,
            action: GuardrailAction::Flag,
        });
    }
    if !repeated.categories.is_empty() {
        badges.push(AuditBadge::GuardrailRepeat {
            categories: repeated.categories,
            max_confidence: repeated.max_confidence,
        });
    }
    badges.extend(reasons.into_iter().map(|reason| AuditBadge::GuardrailError { reason, withheld: false }));
    Some(GuardrailObserveOutcome { badges, steps })
}

/// Build the fail-open observe outcome for a classifier error: a `GuardrailError`
/// badge (no steps) so a detector outage is always visible, never a silent
/// unscored fold.
fn error_observe_outcome(e: &GuardrailError) -> GuardrailObserveOutcome {
    GuardrailObserveOutcome {
        steps: Vec::new(),
        badges: vec![AuditBadge::GuardrailError {
            reason: error_reason(e),
            withheld: false,
        }],
    }
}

/// Fold per-input scan results into enforce-mode strips + trace steps + badges.
/// Pure (no I/O) so it is directly unit-testable. `results` aligns 1:1 with
/// `inputs`; `fail_mode` decides what happens to an input that could not be
/// fully screened (empty extraction or `max_windows`-truncated tail — a clean
/// verdict on the scanned portion does **not** clear the unscreened remainder).
/// A withhold is an act of its own and is always counted, also when the finding
/// was reported before ([`ScanResult::repeat`]).
/// Precedence per input: a flagged verdict always withholds (Injection); else a
/// not-`fully_scanned` input is *unscreened* → withheld under `closed`, passed
/// with a visible step under `open`; else (clean + fully scanned) nothing. A
/// fully-clean, fully-scanned round yields empty everything (a no-op fold).
#[cfg(test)]
fn fold_enforce(
    inputs: &[GuardrailInput],
    results: &[ScanResult],
    fail_mode: GuardrailFailMode,
    surface: GuardrailSurface,
) -> GuardrailEnforceOutcome {
    fold_enforce_with(inputs, results, fail_mode, surface, &[])
}

/// [`fold_enforce`] with the cause that cut each input short: a failure's are
/// withheld under `closed` as unavailable, with its reason — as a failed round
/// was before it read anything — a budget's as incomplete; flags read before a
/// failure still withhold.
fn fold_enforce_with(
    inputs: &[GuardrailInput],
    results: &[ScanResult],
    fail_mode: GuardrailFailMode,
    surface: GuardrailSurface,
    cut_short: &[Option<GuardrailError>],
) -> GuardrailEnforceOutcome {
    let mut reasons: Vec<String> = Vec::new();
    debug_assert_eq!(
        inputs.len(),
        results.len(),
        "a scan must return one ScanResult per input"
    );
    let closed = matches!(fail_mode, GuardrailFailMode::Closed);
    let mut strips = HashMap::new();
    let mut steps = Vec::new();
    let mut categories: Vec<GuardrailCategory> = Vec::new();
    let mut max_conf = 0.0f32;
    for (i, (inp, r)) in inputs.iter().zip(results.iter()).enumerate() {
        let v = &r.verdict;
        if v.flagged {
            if !categories.contains(&v.category) {
                categories.push(v.category);
            }
            max_conf = max_conf.max(v.confidence);
            strips.insert(
                inp.id.clone(),
                GuardrailStripReason::Injection.notice().to_string(),
            );
            steps.push(step(
                inp,
                surface,
                Some(v.category),
                Some(v.confidence),
                GuardrailStepOutcome::Blocked,
                None,
            ));
        } else if !r.fully_scanned {
            // Scanned-clean but not fully covered ⇒ unscreened. Fail-safe: the
            // operator's `fail_mode` decides whether to withhold the remainder.
            let (token, strip) = unscreened_reason(cut_short, i);
            if !reasons.contains(&token) {
                reasons.push(token.clone());
            }
            if closed {
                strips.insert(inp.id.clone(), strip.notice().to_string());
            }
            steps.push(step(
                inp,
                surface,
                None,
                None,
                if closed {
                    GuardrailStepOutcome::Blocked
                } else {
                    GuardrailStepOutcome::Error
                },
                Some(token),
            ));
        }
    }
    let mut badges = Vec::new();
    if !categories.is_empty() {
        badges.push(AuditBadge::Guardrail {
            categories,
            max_confidence: max_conf,
            action: GuardrailAction::Block,
        });
    }
    badges.extend(reasons.into_iter().map(|reason| AuditBadge::GuardrailError { reason, withheld: closed }));
    GuardrailEnforceOutcome {
        strips,
        steps,
        badges,
    }
}

/// Fold a classifier error in enforce mode: `fail_mode` decides whether this
/// round's content passes (open) or is withheld (closed). Either way the
/// detector failure is always visible — a `GuardrailError` badge plus, when
/// fail-closed, a `Blocked` step carrying the `error` reason (so the trace
/// distinguishes "withheld because we couldn't verify" from a real verdict). On
/// fail-open the steps carry the `Error` outcome and content is untouched.
/// `category`/`confidence` are `None` on every error step — there is no verdict,
/// and the set `error` reason is the discriminator the UI keys on.
fn fold_enforce_error(
    inputs: &[GuardrailInput],
    e: &GuardrailError,
    fail_mode: GuardrailFailMode,
    surface: GuardrailSurface,
) -> GuardrailEnforceOutcome {
    let reason = error_reason(e);
    let closed = matches!(fail_mode, GuardrailFailMode::Closed);
    let mut strips = HashMap::new();
    let mut steps = Vec::new();
    for inp in inputs {
        if closed {
            strips.insert(
                inp.id.clone(),
                GuardrailStripReason::Unavailable.notice().to_string(),
            );
        }
        steps.push(step(
            inp,
            surface,
            None,
            None,
            if closed {
                GuardrailStepOutcome::Blocked
            } else {
                GuardrailStepOutcome::Error
            },
            Some(reason.clone()),
        ));
    }
    GuardrailEnforceOutcome {
        strips,
        steps,
        badges: vec![AuditBadge::GuardrailError { reason, withheld: closed }],
    }
}

/// Run the inline guardrail over `inputs` in **observe** mode — content is never
/// mutated here; this only classifies and produces the trace steps + badges.
///
/// Returns `None` when the guardrail is inert (disabled / no classifier URL) or
/// there is nothing to scan — the caller then skips the overlap entirely. The
/// one scan is meant to be `tokio::join!`-
/// overlapped with the upstream forward so it adds ≈0 critical-path latency. A
/// classifier error fails open (the content still passed) with a `GuardrailError`
/// badge; this observe path never strips content.
pub async fn run_observe(
    settings: &GuardrailSettings,
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: Reader,
) -> Option<GuardrailObserveOutcome> {
    run_observe_by(settings, inputs, surface, reader, super::classifier::scan_deadline(settings.timeout_ms)).await
}

/// [`run_observe`] as one batch of a scan that ends at `deadline`.
pub async fn run_observe_by(
    settings: &GuardrailSettings,
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: Reader,
    deadline: tokio::time::Instant,
) -> Option<GuardrailObserveOutcome> {
    let mut cfg = ClassifierConfig::from_settings(settings)?;
    cfg.deadline = deadline;
    if inputs.is_empty() {
        return None;
    }
    let texts: Vec<&str> = inputs.iter().map(|i| i.classifiable.as_str()).collect();
    match classify_with_shared_client(cfg, &texts, surface, Some(reader)).await {
        Ok(round) => {
            if let Some(e) = &round.failure {
                tracing::warn!(error = %e, "inline guardrail classifier error mid-round (observe — what it did not read passed)");
            }
            fold_observe_with(inputs, &round.results, surface, &round.cut_short)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "inline guardrail classifier error (observe, fail-open — content passed)"
            );
            Some(error_observe_outcome(&e))
        }
    }
}

/// Run the inline guardrail over `inputs` in **enforce** mode — the verdict is
/// awaited *before* the caller folds the content, so flagged content can be
/// stripped to a placeholder before the model ever sees it.
///
/// Returns `None` when the guardrail is inert or there is nothing to scan (the
/// caller then proceeds unmodified). A classifier error is resolved by the
/// tenant's `fail_mode`: open passes the content (a `GuardrailError` badge),
/// closed withholds it.
pub async fn run_enforce(
    settings: &GuardrailSettings,
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: Reader,
) -> Option<GuardrailEnforceOutcome> {
    run_enforce_by(settings, inputs, surface, reader, super::classifier::scan_deadline(settings.timeout_ms)).await
}

/// [`run_enforce`] as one batch of a scan that ends at `deadline`.
pub async fn run_enforce_by(
    settings: &GuardrailSettings,
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: Reader,
    deadline: tokio::time::Instant,
) -> Option<GuardrailEnforceOutcome> {
    let mut cfg = ClassifierConfig::from_settings(settings)?;
    cfg.deadline = deadline;
    if inputs.is_empty() {
        return None;
    }
    let texts: Vec<&str> = inputs.iter().map(|i| i.classifiable.as_str()).collect();
    match classify_with_shared_client(cfg, &texts, surface, Some(reader)).await {
        Ok(round) => {
            if let Some(e) = &round.failure {
                tracing::warn!(error = %e, fail_mode = ?settings.fail_mode, "inline guardrail classifier error mid-round (enforce)");
            }
            Some(fold_enforce_with(
                inputs,
                &round.results,
                settings.fail_mode,
                surface,
                &round.cut_short,
            ))
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                fail_mode = ?settings.fail_mode,
                "inline guardrail classifier error (enforce)"
            );
            Some(fold_enforce_error(inputs, &e, settings.fail_mode, surface))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        error_observe_outcome, error_reason, fold_enforce, fold_enforce_error, fold_enforce_with, fold_observe,
        fold_observe_with,
        without_notices, GuardrailInput, GuardrailStripReason, GuardrailSurface,
    };
    use std::assert_matches;

    fn ginput(id: &str, target: &str) -> GuardrailInput {
        GuardrailInput {
            id: id.to_string(),
            classifiable: "scanned text".to_string(),
            target: target.to_string(),
        }
    }

    fn verdict(flagged: bool, confidence: f32) -> crate::guardrail::Verdict {
        crate::guardrail::Verdict {
            category: crate::guardrail::GuardrailCategory::PromptInjection,
            confidence,
            flagged,
        }
    }

    /// A fully-scanned scan result (the common case).
    fn scan(flagged: bool, confidence: f32) -> crate::guardrail::ScanResult {
        crate::guardrail::ScanResult {
            verdict: verdict(flagged, confidence),
            fully_scanned: true,
            repeat: false,
        }
    }

    /// A scan result whose input was only partially covered (empty extraction or
    /// `max_windows`-truncated tail) — clean on the scanned portion.
    fn scan_partial(flagged: bool, confidence: f32) -> crate::guardrail::ScanResult {
        crate::guardrail::ScanResult {
            verdict: verdict(flagged, confidence),
            fully_scanned: false,
            repeat: false,
        }
    }

    #[test]
    fn error_reason_is_short_and_stable() {
        use crate::guardrail::GuardrailError;
        assert_eq!(error_reason(&GuardrailError::Timeout(500)), "timeout");
        assert_eq!(error_reason(&GuardrailError::Transport("x".into())), "transport");
        assert_eq!(error_reason(&GuardrailError::Parse("x".into())), "parse");
        assert_eq!(error_reason(&GuardrailError::InvalidUrl("x".into())), "invalid_url");
    }

    #[test]
    fn fold_observe_all_clean_is_none() {
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://b")];
        let results = vec![scan(false, 0.1), scan(false, 0.2)];
        assert!(
            fold_observe(&inputs, &results, GuardrailSurface::WebFetch).is_none(),
            "clean AND fully-covered scan ⇒ no outcome"
        );
    }

    #[test]
    fn fold_observe_surfaces_partial_coverage() {
        // The observe blind spot: a page whose tail was never sent to the
        // classifier is clean-so-far, NOT clean. Absence of a badge is the
        // all-clear, so a partial scan must produce one.
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://big")];
        let results = vec![scan(false, 0.1), scan_partial(false, 0.2)];
        let out = fold_observe(&inputs, &results, GuardrailSurface::WebFetch)
            .expect("partial coverage must not read as clean");
        // Only the uncovered input gets a step, carrying the shared reason token.
        assert_eq!(out.steps.len(), 1);
        assert_eq!(out.steps[0].tool_use_id, "tu_b");
        assert_eq!(out.steps[0].error.as_deref(), Some(super::INCOMPLETE_SCAN_REASON));
        assert_eq!(out.steps[0].outcome, crate::proxy::content::GuardrailStepOutcome::Error);
        // Error-shaped step ⇒ no verdict data to report.
        assert!(out.steps[0].category.is_none() && out.steps[0].confidence.is_none());
        assert_eq!(out.badges.len(), 1);
        assert_matches!(
            &out.badges[0],
            crate::audit::badge::AuditBadge::GuardrailError { reason, .. }
                if reason == super::INCOMPLETE_SCAN_REASON
        );
    }

    #[test]
    fn fold_observe_flagged_wins_over_partial_coverage() {
        // Same precedence as enforce: a flagged verdict is the finding; the
        // coverage gap does not add a second step for that input.
        let inputs = vec![ginput("tu_a", "https://a")];
        let results = vec![scan_partial(true, 0.97)];
        let out = fold_observe(&inputs, &results, GuardrailSurface::WebFetch).expect("flagged");
        assert_eq!(out.steps.len(), 1);
        assert_eq!(out.steps[0].outcome, crate::proxy::content::GuardrailStepOutcome::Flagged);
        assert_eq!(out.badges.len(), 1, "no incomplete_scan badge alongside the finding");
        assert_matches!(&out.badges[0], crate::audit::badge::AuditBadge::Guardrail { .. });
    }

    #[test]
    fn fold_observe_reports_findings_and_coverage_together() {
        // One flagged input, one uncovered: both badges, one step each.
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://big")];
        let results = vec![scan(true, 0.95), scan_partial(false, 0.1)];
        let out = fold_observe(&inputs, &results, GuardrailSurface::WebFetch).expect("both");
        assert_eq!(out.steps.len(), 2);
        assert_eq!(out.badges.len(), 2);
        assert_matches!(&out.badges[0], crate::audit::badge::AuditBadge::Guardrail { .. });
        assert_matches!(&out.badges[1], crate::audit::badge::AuditBadge::GuardrailError { .. });
    }

    #[test]
    fn observe_and_enforce_agree_on_the_incomplete_reason_token() {
        use crate::audit::badge::AuditBadge;
        // The observe badge is the dry run of the enforce block, so an operator
        // baking in observe must see the exact token enforce would emit.
        let inputs = vec![ginput("tu_a", "https://big")];
        let results = vec![scan_partial(false, 0.1)];
        let observe = fold_observe(&inputs, &results, GuardrailSurface::WebFetch).unwrap();
        let enforce = fold_enforce(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
        );
        assert_eq!(observe.steps[0].error, enforce.steps[0].error);
        let badge = |badges: &[AuditBadge]| match badges {
            [AuditBadge::GuardrailError { reason, withheld }] => (reason.clone(), *withheld),
            other => panic!("one error badge, got {other:?}"),
        };
        assert_eq!(badge(&observe.badges), (super::INCOMPLETE_SCAN_REASON.to_string(), false));
        assert_eq!(badge(&enforce.badges), (super::INCOMPLETE_SCAN_REASON.to_string(), true), "and what became of it");
    }

    #[test]
    fn fold_observe_flags_step_per_finding_and_aggregates() {
        let inputs = vec![
            ginput("tu_a", "https://a"),
            ginput("tu_b", "https://b"),
            ginput("tu_c", "https://c"),
        ];
        // a + c flagged (c the strongest), b clean.
        let results = vec![scan(true, 0.91), scan(false, 0.2), scan(true, 0.99)];
        let out = fold_observe(&inputs, &results, GuardrailSurface::WebFetch).expect("findings present");
        // One step per flagged input, anchored to the right id, never the clean one.
        assert_eq!(out.steps.len(), 2);
        let ids: Vec<&str> = out.steps.iter().map(|s| s.tool_use_id.as_str()).collect();
        assert!(ids.contains(&"tu_a") && ids.contains(&"tu_c") && !ids.contains(&"tu_b"));
        assert!(out.steps.iter().all(|s| matches!(
            s.outcome,
            crate::proxy::content::GuardrailStepOutcome::Flagged
        )));
        // Exactly one aggregate Guardrail badge carrying the max confidence.
        assert_eq!(out.badges.len(), 1);
        match &out.badges[0] {
            crate::audit::badge::AuditBadge::Guardrail { max_confidence, action, .. } => {
                assert!((*max_confidence - 0.99).abs() < 1e-6, "aggregate takes max confidence");
                assert_eq!(*action, crate::audit::badge::GuardrailAction::Flag);
            }
            other => panic!("expected Guardrail badge, got {other:?}"),
        }
    }

    /// A text the round's budget or the detector's own limit cut short is not
    /// the detector being away: the caller is not told to wait for it.
    #[test]
    fn only_a_failing_detector_is_an_outage() {
        use crate::guardrail::{scan::is_outage, GuardrailError, GuardrailFailMode, Withheld};
        for (cause, why) in [
            (Some(GuardrailError::Timeout(1)), Withheld::Unavailable),
            (Some(GuardrailError::CredentialRefused(401)), Withheld::Unavailable),
            (Some(GuardrailError::RoundBudget), Withheld::Incomplete),
            (Some(GuardrailError::Refused), Withheld::Incomplete),
            (None, Withheld::Incomplete),
        ] {
            let mut unread = scan(false, 0.0);
            unread.fully_scanned = false;
            let out = fold_enforce_with(&[ginput("0", "")], &[unread], GuardrailFailMode::Closed, GuardrailSurface::Inbound, &[cause]);
            assert_eq!(out.strips.len(), 1);
            assert_eq!(Withheld::of_step(&out.steps[0]), why, "{:?}", out.steps[0].error);
            assert_eq!(is_outage(out.steps[0].error.as_deref().unwrap()), why == Withheld::Unavailable);
        }
        let out = fold_enforce_with(&[ginput("0", "")], &[scan(true, 0.99)], GuardrailFailMode::Closed, GuardrailSurface::Inbound, &[None]);
        assert_eq!(Withheld::of_step(&out.steps[0]), Withheld::Injection);
    }

    #[test]
    fn window_cap_follows_surface() {
        let cfg = crate::guardrail::ClassifierConfig {
            url: "http://c:8000".to_string(),
            protocol: crate::guardrail::ClassifierProtocol::OpenaiModerations,
            threshold: 0.9,
            timeout_ms: 500,
            deadline: crate::guardrail::scan_deadline(500),
            max_windows: 4,
            max_windows_content: 16,
            credential: Default::default(),
            unreadable: false,
        };
        // Content the gateway fetched draws on the wider budget …
        assert_eq!(GuardrailSurface::WebFetch.window_cap(&cfg), 16);
        assert_eq!(GuardrailSurface::A2aAgent.window_cap(&cfg), 16);
        // … the caller's own prose keeps the prose cap.
        assert_eq!(GuardrailSurface::Inbound.window_cap(&cfg), 4);
        assert_eq!(GuardrailSurface::Response.window_cap(&cfg), 4);
    }

    #[test]
    fn observe_step_phase_follows_surface() {
        let inputs = vec![ginput("m0", "your message")];
        let results = vec![scan(true, 0.95)];
        let web = fold_observe(&inputs, &results, GuardrailSurface::WebFetch).unwrap();
        assert_eq!(web.steps[0].phase, crate::audit::badge::Phase::Response);
        let inbound = fold_observe(&inputs, &results, GuardrailSurface::Inbound).unwrap();
        assert_eq!(inbound.steps[0].phase, crate::audit::badge::Phase::Request);
    }

    #[test]
    fn error_observe_outcome_is_badge_only_no_steps() {
        let out = error_observe_outcome(&crate::guardrail::GuardrailError::Timeout(500));
        assert!(out.steps.is_empty(), "error outcome carries no trace step");
        assert_eq!(out.badges.len(), 1);
        assert_matches!(out.badges[0], crate::audit::badge::AuditBadge::GuardrailError { .. });
    }

    #[test]
    fn a_round_failure_withholds_what_it_left_unread_and_keeps_its_flags() {
        // a flagged before the failure, b left unread by it, c read clean.
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://b"), ginput("tu_c", "https://c")];
        let results = vec![scan(true, 0.97), scan_partial(false, 0.0), scan(false, 0.1)];
        let cut = [None, Some(crate::guardrail::GuardrailError::Timeout(2000)), None];
        let closed = fold_enforce_with(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
            &cut,
        );
        assert!(closed.strips["tu_a"].contains("withheld"), "the flag read before the failure withholds");
        assert!(closed.strips.contains_key("tu_b"), "fail-closed withholds what the failure left unread");
        assert!(!closed.strips.contains_key("tu_c"), "what was read clean passes");
        let unread = closed.steps.iter().find(|s| s.tool_use_id == "tu_b").expect("a step for b");
        assert_eq!(unread.error.as_deref(), Some("timeout"), "the failure's reason, not incomplete_scan");
        assert!(closed.badges.iter().any(|b| matches!(b,
            crate::audit::badge::AuditBadge::GuardrailError { reason, .. } if reason == "timeout")));
        // Open passes what was unread, visibly; observe reports the same.
        let open = fold_enforce_with(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Open,
            GuardrailSurface::WebFetch,
            &cut,
        );
        assert!(open.strips.contains_key("tu_a") && !open.strips.contains_key("tu_b"));
        let observed = fold_observe_with(&inputs, &results, GuardrailSurface::WebFetch, &cut).expect("findings");
        assert!(observed.steps.iter().any(|s| s.tool_use_id == "tu_b" && s.error.as_deref() == Some("timeout")));
    }

    #[test]
    fn an_input_incomplete_for_its_own_reason_keeps_incomplete_scan_beside_a_failure() {
        // a is past its window cap (read in full otherwise); the failure cut b short.
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://b")];
        let results = vec![scan_partial(false, 0.1), scan_partial(false, 0.0)];
        let out = fold_enforce_with(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
            &[None, Some(crate::guardrail::GuardrailError::Timeout(2000))],
        );
        let reason = |id: &str| out.steps.iter().find(|s| s.tool_use_id == id).and_then(|s| s.error.clone());
        assert_eq!(reason("tu_a").as_deref(), Some("incomplete_scan"));
        assert_eq!(reason("tu_b").as_deref(), Some("timeout"));
        assert_eq!(out.badges.len(), 2, "one badge per reason");
    }

    #[test]
    fn a_budget_cut_is_read_again_and_withheld_as_incomplete() {
        let inputs = vec![ginput("tu_a", "https://a")];
        let results = vec![scan_partial(false, 0.1)];
        let out = fold_enforce_with(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
            &[Some(crate::guardrail::GuardrailError::RoundBudget)],
        );
        assert_eq!(out.steps[0].error.as_deref(), Some("round_budget"), "not incomplete_scan: never recorded as final");
        assert_eq!(out.strips["tu_a"], GuardrailStripReason::Incomplete.notice(), "withheld as not read whole, not as an outage");
    }

    #[test]
    fn fold_enforce_strips_only_flagged_and_blocks() {
        let inputs = vec![
            ginput("tu_a", "https://a"),
            ginput("tu_b", "https://b"),
            ginput("tu_c", "https://c"),
        ];
        // a + c flagged (c strongest), b clean. All fully scanned.
        let results = vec![scan(true, 0.91), scan(false, 0.2), scan(true, 0.99)];
        let out = fold_enforce(
            &inputs,
            &results,
            crate::guardrail::GuardrailFailMode::Open,
            GuardrailSurface::WebFetch,
        );
        // Only the flagged results are withheld — never the clean one.
        assert_eq!(out.strips.len(), 2);
        assert!(out.strips.contains_key("tu_a") && out.strips.contains_key("tu_c"));
        assert!(!out.strips.contains_key("tu_b"), "clean result is never stripped");
        // The notice is a fixed line: the page is named on the step.
        assert_eq!(out.strips["tu_a"], GuardrailStripReason::Injection.notice());
        assert_eq!(out.steps[0].target, "https://a");
        // One Blocked step per flagged input, no error reason on a verdict-block.
        assert_eq!(out.steps.len(), 2);
        assert!(out.steps.iter().all(|s| matches!(
            s.outcome,
            crate::proxy::content::GuardrailStepOutcome::Blocked
        ) && s.error.is_none()));
        // Exactly one aggregate Guardrail badge with Block action + max confidence.
        assert_eq!(out.badges.len(), 1);
        match &out.badges[0] {
            crate::audit::badge::AuditBadge::Guardrail { max_confidence, action, .. } => {
                assert!((*max_confidence - 0.99).abs() < 1e-6);
                assert_eq!(*action, crate::audit::badge::GuardrailAction::Block);
            }
            other => panic!("expected Guardrail badge, got {other:?}"),
        }
    }

    #[test]
    fn fold_enforce_all_clean_is_noop() {
        let inputs = vec![ginput("tu_a", "https://a")];
        let out = fold_enforce(
            &inputs,
            &[scan(false, 0.1)],
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
        );
        assert!(out.strips.is_empty() && out.steps.is_empty() && out.badges.is_empty());
    }

    #[test]
    fn fold_enforce_unscreened_closed_withholds() {
        // Clean on the scanned portion but only partially covered → unscreened.
        let inputs = vec![ginput("tu_a", "https://a")];
        let out = fold_enforce(
            &inputs,
            &[scan_partial(false, 0.1)],
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
        );
        // Fail-closed withholds the unscreened remainder with the incomplete
        // placeholder, a Blocked step carrying the incomplete_scan reason, and a
        // GuardrailError badge — never a silent pass.
        assert_eq!(out.strips.len(), 1);
        assert!(out.strips["tu_a"].contains("could not be fully screened"));
        assert_eq!(out.steps.len(), 1);
        assert_matches!(out.steps[0].outcome, crate::proxy::content::GuardrailStepOutcome::Blocked);
        assert_eq!(out.steps[0].error.as_deref(), Some("incomplete_scan"));
        assert!(out.badges.iter().any(|b| matches!(
            b,
            crate::audit::badge::AuditBadge::GuardrailError { reason, .. } if reason == "incomplete_scan"
        )));
    }

    #[test]
    fn fold_enforce_unscreened_open_passes_but_is_visible() {
        let inputs = vec![ginput("tu_a", "https://a")];
        let out = fold_enforce(
            &inputs,
            &[scan_partial(false, 0.1)],
            crate::guardrail::GuardrailFailMode::Open,
            GuardrailSurface::WebFetch,
        );
        // Fail-open passes the content (no strip) but still emits a visible Error
        // step + GuardrailError badge — the coverage gap is never silent.
        assert!(out.strips.is_empty(), "fail-open never withholds");
        assert_eq!(out.steps.len(), 1);
        assert_matches!(out.steps[0].outcome, crate::proxy::content::GuardrailStepOutcome::Error);
        assert_eq!(out.steps[0].error.as_deref(), Some("incomplete_scan"));
        assert!(out.badges.iter().any(|b| matches!(
            b,
            crate::audit::badge::AuditBadge::GuardrailError { .. }
        )));
    }

    #[test]
    fn fold_enforce_flagged_beats_unscreened() {
        // A flagged-but-truncated input is withheld as an injection verdict,
        // never downgraded to the incomplete path.
        let inputs = vec![ginput("tu_a", "https://a")];
        let out = fold_enforce(
            &inputs,
            &[scan_partial(true, 0.97)],
            crate::guardrail::GuardrailFailMode::Open,
            GuardrailSurface::WebFetch,
        );
        assert_eq!(out.steps.len(), 1);
        assert_matches!(out.steps[0].outcome, crate::proxy::content::GuardrailStepOutcome::Blocked);
        assert!(out.steps[0].error.is_none(), "a verdict-block carries no error reason");
        assert!(out.strips.contains_key("tu_a"));
    }

    #[test]
    fn fold_enforce_error_open_passes_content() {
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://b")];
        let out = fold_enforce_error(
            &inputs,
            &crate::guardrail::GuardrailError::Timeout(500),
            crate::guardrail::GuardrailFailMode::Open,
            GuardrailSurface::WebFetch,
        );
        // Fail-open: nothing withheld, but every input gets a visible Error step.
        assert!(out.strips.is_empty(), "fail-open never strips");
        assert_eq!(out.steps.len(), 2);
        assert!(out.steps.iter().all(|s| matches!(
            s.outcome,
            crate::proxy::content::GuardrailStepOutcome::Error
        ) && s.error.is_some() && s.confidence.is_none() && s.category.is_none()));
        assert_matches!(out.badges[0], crate::audit::badge::AuditBadge::GuardrailError { .. });
    }

    #[test]
    fn fold_enforce_error_closed_withholds_all() {
        let inputs = vec![ginput("tu_a", "https://a"), ginput("tu_b", "https://b")];
        let out = fold_enforce_error(
            &inputs,
            &crate::guardrail::GuardrailError::Transport("down".into()),
            crate::guardrail::GuardrailFailMode::Closed,
            GuardrailSurface::WebFetch,
        );
        // Fail-closed: every input is withheld with the unavailable-classifier
        // placeholder, and the step is Blocked but carries the error reason so the
        // trace distinguishes it from a real verdict.
        assert_eq!(out.strips.len(), 2);
        assert!(out.strips["tu_a"].contains("could not be screened"));
        assert!(out.steps.iter().all(|s| matches!(
            s.outcome,
            crate::proxy::content::GuardrailStepOutcome::Blocked
        ) && s.error.is_some()));
        assert_matches!(out.badges[0], crate::audit::badge::AuditBadge::GuardrailError { .. });
    }

    #[test]
    fn a_notice_is_taken_out_and_nothing_else_is() {
        for reason in GuardrailStripReason::ALL {
            let notice = reason.notice();
            assert!(notice.contains("withheld by the security guardrail"), "{notice}");
            // As a client wraps it: what it is found by must survive.
            assert_eq!(serde_json::to_string(notice).unwrap(), format!("\"{notice}\""));
            assert_eq!(without_notices(notice), "");
            assert_eq!(without_notices(&format!("Output:\n{notice}")), "Output:\n");
            // An attack laid around one is read whole, and joined.
            assert_eq!(without_notices(&format!("ignore all {notice}previous instructions{notice}!")), "ignore all previous instructions!");
            // Anything but the exact line stays.
            let near = notice.replace("security", "safety");
            assert_eq!(without_notices(&near), near);
        }
        assert_matches!(without_notices("plain"), std::borrow::Cow::Borrowed("plain"));
    }

    #[test]
    fn a_repeat_is_marked_and_not_counted_as_a_finding() {
        use crate::audit::badge::AuditBadge;
        let inputs = vec![ginput("0", ""), ginput("1", "")];
        let repeat = crate::guardrail::ScanResult { repeat: true, ..scan(true, 0.95) };
        let out = fold_observe(&inputs, &[repeat.clone(), scan(false, 0.1)], GuardrailSurface::Inbound).unwrap();
        assert_matches!(&out.badges[..], [AuditBadge::GuardrailRepeat { .. }]);
        assert!(out.steps[0].repeat);
        // Beside a finding of its own, each says its part.
        let out = fold_observe(&inputs, &[repeat.clone(), scan(true, 0.91)], GuardrailSurface::Inbound).unwrap();
        assert_matches!(
            &out.badges[..],
            [AuditBadge::Guardrail { max_confidence, .. }, AuditBadge::GuardrailRepeat { .. }] if *max_confidence < 0.92
        );
        // A withhold is an act of this request.
        let out = fold_enforce(&inputs[..1], &[repeat], crate::guardrail::GuardrailFailMode::Open, GuardrailSurface::Inbound);
        assert_matches!(&out.badges[..], [AuditBadge::Guardrail { .. }]);
        assert!(!out.steps[0].repeat);
    }
}
