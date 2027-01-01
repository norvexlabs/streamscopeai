//! Surface-agnostic inline-guardrail scanning kernel shared by the
//! response-side web fold-back hop (untrusted web search/fetch content, P0) and
//! the request-side inbound-prompt hop (the user's own message, P2; untrusted
//! content the client folded into a message as a tool-result, P1).
//!
//! It owns the parts that are identical across surfaces: one scan
//! ([`classify_items`]), the verdict
//! → audit-badge / trace-step fold (observe **and** enforce), the fail-mode
//! precedence, and the per-surface model-facing placeholder wording. What stays
//! at each call site is the *timing* (observe overlaps the upstream forward;
//! enforce settles before the fold) and the *content mutation* (which folded
//! tool-result tuple or which inbound message block the placeholder replaces) —
//! those touch surface-specific data shapes and never belong here.

use std::collections::HashMap;

use crate::audit::badge::{AuditBadge, GuardrailAction, Phase};
use super::classifier::{classify_items, RoundWindows, MAX_ROUND_WINDOWS};
use super::question::{DetectorAction, DetectorResult, Item, Unchecked};
use crate::guardrail::{
    CheckKind, ClassifierConfig, GuardrailCategory, GuardrailError, GuardrailFailMode, DetectorCheck, Reader, Round,
    ScanResult, ToolReading,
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
    /// What a tool says of itself, in a model request or on an MCP list: a
    /// stranger's text the model takes as its instructions (request phase).
    /// Scanned through [`super::reported::scan`] alone.
    ToolDescription,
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
            GuardrailSurface::WebFetch
            | GuardrailSurface::A2aAgent
            | GuardrailSurface::McpResult
            | GuardrailSurface::ToolDescription => cfg.max_windows_content,
            GuardrailSurface::Inbound | GuardrailSurface::Response => cfg.max_windows,
        }
    }

    /// How many windows one round of this surface may read, over all its texts,
    /// and how it shares them when they are too few.
    ///
    /// A client that declares two hundred tools does so in every request, each
    /// a text of its own, so definitions have more: one left unread is withheld
    /// under a check that refuses what it cannot read. They are read whole, in
    /// order: only a whole reading is kept, so each request leaves fewer.
    pub(super) fn round_windows(self) -> RoundWindows {
        match self {
            GuardrailSurface::ToolDescription => RoundWindows { most: 4 * MAX_ROUND_WINDOWS, whole: true, at_once: 4 },
            GuardrailSurface::WebFetch
            | GuardrailSurface::A2aAgent
            | GuardrailSurface::McpResult
            | GuardrailSurface::Inbound
            | GuardrailSurface::Response => RoundWindows { most: MAX_ROUND_WINDOWS, whole: false, at_once: 1 },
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
            GuardrailSurface::ToolDescription => Phase::Request,
        }
    }

    /// Whether what is scanned is a tool's result (or a peer agent's), handed
    /// to the client by the call that brought it: a finding is on that call's
    /// row, and the client sends the text back in its next model request.
    pub(super) fn is_tool_result(self) -> bool {
        match self {
            GuardrailSurface::WebFetch | GuardrailSurface::McpResult | GuardrailSurface::A2aAgent => true,
            GuardrailSurface::Inbound | GuardrailSurface::Response | GuardrailSurface::ToolDescription => false,
        }
    }

    /// Whether what is scanned may be a tool's result sent back, whose finding
    /// is then the call's. A tool's description is not, however it reads:
    /// [`super::reported`] says which of those was reported.
    pub(super) fn carries_tool_results(self) -> bool {
        match self {
            GuardrailSurface::Inbound | GuardrailSurface::Response => true,
            GuardrailSurface::WebFetch
            | GuardrailSurface::McpResult
            | GuardrailSurface::A2aAgent
            | GuardrailSurface::ToolDescription => false,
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
#[derive(Debug, Clone)]
pub struct GuardrailInput {
    pub id: String,
    pub classifiable: String,
    pub target: String,
}

/// What a scan found, and what an enforcing check does about it.
#[derive(Debug, Default)]
pub struct CheckOutcome {
    /// `id` → what replaces its content, for each input an enforcing check
    /// withholds. Always empty for an observing one.
    pub strips: HashMap<String, String>,
    /// One trace step per flagged **or** incompletely-screened input (a clean,
    /// fully-read one produces none). An observing check gives none when the
    /// call failed as a whole.
    pub steps: Vec<GuardrailStepDiff>,
    /// Badges to stamp on the audit row — a `Guardrail` aggregate when anything
    /// flagged, plus a `GuardrailError` when the classifier call failed or an
    /// input could not be fully screened.
    pub badges: Vec<AuditBadge>,
    /// A call failed before any of its inputs was read.
    pub nothing_read: bool,
    /// What was found in which input, by its `id`: reported before or not.
    pub found: Vec<(String, CheckKind)>,
    /// What each detector said of each input, by the input's `id`.
    pub said: Vec<(String, DetectorResult)>,
}

impl CheckOutcome {
    /// What was said of each input that is withheld.
    pub fn withheld_by(&self) -> impl Iterator<Item = (&str, &DetectorResult)> {
        self.said.iter().filter(|(_, said)| said.action == DetectorAction::Replaced).map(|(id, said)| (id.as_str(), said))
    }

    /// These findings beside `other`'s.
    fn join(&mut self, other: Self) {
        for (id, notice) in other.strips {
            withhold(&mut self.strips, id, notice);
        }
        self.found.extend(other.found);
        self.said.extend(other.said);
        self.steps.extend(other.steps);
        for badge in other.badges {
            if !self.badges.contains(&badge) {
                self.badges.push(badge);
            }
        }
        self.nothing_read |= other.nothing_read;
    }
}

/// Replace the input `id` with `notice`. One that several checks withhold is
/// replaced once, for the first reason of [`GuardrailStripReason::ALL`].
pub(crate) fn withhold<K: std::hash::Hash + Eq>(strips: &mut HashMap<K, String>, id: K, notice: String) {
    let is_told = strips.get(&id).is_some_and(|held| GuardrailStripReason::rank(held) <= GuardrailStripReason::rank(&notice));
    if !is_told {
        strips.insert(id, notice);
    }
}

/// Why content was withheld in enforce mode — selects the placeholder wording
/// (per [`GuardrailSurface`]) and the trace-step `error` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardrailStripReason {
    /// The classifier flagged the content as a prompt-injection attempt.
    Injection,
    /// A question of the organisation found it.
    Policy,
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
            GuardrailStripReason::Policy => {
                "[This content was withheld by the security guardrail: a rule of this organization does not allow it.]"
            }
            GuardrailStripReason::Unavailable => {
                "[This content was withheld by the security guardrail: it could not be screened (the detector was \
                 unavailable) and this workspace withholds unscreened content.]"
            }
            GuardrailStripReason::Incomplete => {
                "[This content was withheld by the security guardrail: it could not be fully screened (the detector \
                 did not read all of it) and this workspace withholds unscreened content.]"
            }
        }
    }

    /// The first that holds is the one that is told: a finding before a text not
    /// read, and an attack before a rule.
    const ALL: [Self; 4] = [Self::Injection, Self::Policy, Self::Unavailable, Self::Incomplete];

    /// The place in [`Self::ALL`] of the reason `notice` tells.
    fn rank(notice: &str) -> usize {
        Self::ALL.iter().position(|reason| reason.notice() == notice).unwrap_or(Self::ALL.len())
    }

    /// Why a finding of `category` is withheld.
    fn of(category: GuardrailCategory) -> Self {
        if category == GuardrailCategory::Policy { Self::Policy } else { Self::Injection }
    }

    /// Short, stable, body-free token for the trace step's `error` field.
    fn token(self) -> &'static str {
        match self {
            GuardrailStripReason::Injection => "injection",
            GuardrailStripReason::Policy => "policy",
            GuardrailStripReason::Unavailable => "classifier_unavailable",
            GuardrailStripReason::Incomplete => INCOMPLETE_SCAN_REASON,
        }
    }
}

/// What a model reads in place of the result of a call that was refused for what
/// its arguments hold. A fixed line under the invariant of
/// [`GuardrailStripReason::notice`]: which kind of number it was is for the
/// audit, never for the model.
pub const ARGUMENTS_NOTICE: &str = "[This tool call was not made: its arguments hold a payment card, bank account or \
    national identity number, and this workspace does not send those to tools. Do not send the number in another form. \
    Ask the user how to continue.]";

/// Notices of releases before this one: a client still has them in its
/// conversations.
const EARLIER_NOTICES: [&str; 2] = [
    "[This content was withheld by the security guardrail: it could not be screened for prompt-injection (the \
     classifier was unavailable) and this workspace withholds unscreened content.]",
    "[This content was withheld by the security guardrail: it could not be fully screened for prompt-injection \
     (the classifier did not read all of it) and this workspace withholds unscreened content.]",
];

/// What stands in place of an answer no detector could be given: the gateway
/// could not read it itself.
pub fn unread_notice() -> &'static str {
    GuardrailStripReason::Incomplete.notice()
}

/// The lines the gateway itself writes, or once wrote, in place of what it withheld.
fn our_notices() -> impl Iterator<Item = &'static str> {
    GuardrailStripReason::ALL.map(GuardrailStripReason::notice).into_iter().chain([ARGUMENTS_NOTICE]).chain(EARLIER_NOTICES)
}

/// `text` without the gateway's own notices ([`GuardrailStripReason::notice`],
/// [`ARGUMENTS_NOTICE`], [`EARLIER_NOTICES`]), for a detector to read. Only those fixed lines go:
/// every byte anyone else wrote is read, joined over the place a notice stood.
pub(super) fn without_notices(text: &str) -> std::borrow::Cow<'_, str> {
    let mut read = std::borrow::Cow::Borrowed(text);
    for notice in our_notices() {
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
        && ![GuardrailError::TooMuchText, GuardrailError::OutOfTime, GuardrailError::Refused].iter().any(|soft| soft.reason_token() == reason)
}

/// Why an enforce check withheld a message, as the caller is told it: the
/// reason the message's step carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    Injection,
    /// For what a question of the organisation asks.
    Policy,
    Unavailable,
    Incomplete,
}

impl Withheld {
    /// Why the input `id` is withheld, of all the checks that read it; `None`
    /// when none withholds it. The order is [`GuardrailStripReason::ALL`]'s.
    pub fn of_input(steps: &[GuardrailStepDiff], id: &str) -> Option<Self> {
        let blocked = steps.iter().filter(|s| s.outcome == GuardrailStepOutcome::Blocked && s.tool_use_id == id);
        let reasons: Vec<Self> = blocked.map(Self::of_step).collect();
        [Self::Injection, Self::Policy, Self::Unavailable, Self::Incomplete].into_iter().find(|why| reasons.contains(why))
    }

    pub fn of_step(step: &GuardrailStepDiff) -> Self {
        match step.error.as_deref() {
            _ if step.category == Some(GuardrailCategory::Policy) => Self::Policy,
            _ if step.category.is_some() => Self::Injection,
            Some(reason) => Self::of_unread(reason),
            None => Self::Unavailable,
        }
    }

    /// Why a text was not read, from the `reason` of its badge or its step.
    pub(super) fn of_unread(reason: &str) -> Self {
        if is_outage(reason) { Self::Unavailable } else { Self::Incomplete }
    }

    pub fn token(self) -> &'static str {
        match self {
            Self::Injection => GuardrailStripReason::Injection.token(),
            Self::Policy => GuardrailStripReason::Policy.token(),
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
        detector: None,
        expert: None,
        phase: surface.phase(),
        target: truncate_with_marker(&inp.target, TARGET_MAX_CHARS),
        category,
        confidence,
        outcome,
        level: None,
        error,
        // The injection classifier reports a single category, never PII entity
        // types — those ride only on `guardrail:pii` steps.
        entities: None,
        repeat: false,
        found_at: None,
    }
}

/// The findings one badge sums up.
#[derive(Clone, Default)]
pub(super) struct Findings {
    pub(super) categories: Vec<GuardrailCategory>,
    pub(super) max_confidence: f32,
}

impl Findings {
    pub(super) fn add(&mut self, category: GuardrailCategory, confidence: f32) {
        if !self.categories.contains(&category) {
            self.categories.push(category);
        }
        self.max_confidence = self.max_confidence.max(confidence);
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
) -> Option<CheckOutcome> {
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
) -> Option<CheckOutcome> {
    let mut reasons: Vec<String> = Vec::new();
    let mut steps = Vec::new();
    // What is found here first, and what is already on a tool call's row.
    let mut found = Findings::default();
    let mut repeated = Findings::default();
    for (i, (inp, r)) in inputs.iter().zip(results.iter()).enumerate() {
        let v = &r.verdict;
        if v.flagged {
            if r.repeat { &mut repeated } else { &mut found }.add(v.category, v.confidence);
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
            level: None,
        });
    }
    if !repeated.categories.is_empty() {
        badges.push(AuditBadge::GuardrailRepeat {
            categories: repeated.categories,
            max_confidence: repeated.max_confidence,
            described: false,
            level: None,
        });
    }
    badges.extend(reasons.into_iter().map(|reason| AuditBadge::GuardrailError { reason, withheld: false }));
    Some(CheckOutcome { badges, steps, ..Default::default() })
}

/// Build the fail-open observe outcome for a classifier error: a `GuardrailError`
/// badge (no steps) so a detector outage is always visible, never a silent
/// unscored fold.
fn error_observe_outcome(e: &GuardrailError) -> CheckOutcome {
    CheckOutcome {
        badges: vec![AuditBadge::GuardrailError {
            reason: error_reason(e),
            withheld: false,
        }],
        nothing_read: true,
        ..Default::default()
    }
}

/// Fold per-input scan results into enforce-mode strips + trace steps + badges.
/// Pure (no I/O) so it is directly unit-testable. `results` aligns 1:1 with
/// `inputs`; `fail_mode` decides what happens to an input that could not be
/// fully screened (empty extraction or `max_windows`-truncated tail — a clean
/// verdict on the scanned portion does **not** clear the unscreened remainder).
/// A withhold is an act of its own and is always counted, also when the finding
/// was reported before ([`ScanResult::repeat`]).
/// Precedence per input: a flagged verdict always withholds; else a
/// not-`fully_scanned` input is *unscreened* → withheld under `closed`, passed
/// with a visible step under `open`; else (clean + fully scanned) nothing. A
/// fully-clean, fully-scanned round yields empty everything (a no-op fold).
#[cfg(test)]
fn fold_enforce(
    inputs: &[GuardrailInput],
    results: &[ScanResult],
    fail_mode: GuardrailFailMode,
    surface: GuardrailSurface,
) -> CheckOutcome {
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
) -> CheckOutcome {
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
                GuardrailStripReason::of(v.category).notice().to_string(),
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
            level: None,
        });
    }
    badges.extend(reasons.into_iter().map(|reason| AuditBadge::GuardrailError { reason, withheld: closed }));
    CheckOutcome { strips, steps, badges, ..Default::default() }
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
) -> CheckOutcome {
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
    CheckOutcome {
        strips,
        steps,
        badges: vec![AuditBadge::GuardrailError { reason, withheld: closed }],
        nothing_read: true,
        ..Default::default()
    }
}

/// Read `inputs` for each of `checks`, every one ending within its detector's
/// time ([`Reader::unhurried`] gives it more).
///
/// An enforcing check is awaited *before* the caller folds the content, so what
/// it withholds ([`CheckOutcome::strips`]) never reaches the model; an observing
/// one is meant to run beside the forward, adding no latency, and strips
/// nothing. A classifier error is always a badge; under an enforcing check
/// [`DetectorCheck::on_error`] says whether the content passes.
///
/// `None` only when there is nothing to read: a clean scan is an empty outcome.
pub async fn run_checks(
    checks: &[DetectorCheck],
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: &Reader,
) -> Option<CheckOutcome> {
    if checks.is_empty() || inputs.is_empty() {
        return None;
    }
    // Known before it is read: a client may send it on before its verdict.
    let kinds: Vec<CheckKind> = checks.iter().map(DetectorCheck::kind).collect();
    let announced: Vec<ToolReading> = if surface.is_tool_result() {
        inputs.iter().map(|i| ToolReading::announce(reader, &i.classifiable, kinds.iter().copied())).collect()
    } else {
        Vec::new()
    };
    let announced = &announced;

    // One scan for the checks that ask one detector, or one decision model.
    let mut groups: Vec<Vec<&DetectorCheck>> = Vec::new();
    for check in checks {
        match groups.iter_mut().find(|group| group[0].asks_as(check)) {
            Some(group) => group.push(check),
            None => groups.push(vec![check]),
        }
    }
    let scans = groups.into_iter().map(|group| async move {
        let deadline = group[0].deadline_from(tokio::time::Instant::now(), reader);
        let (of, named): (Vec<&DetectorCheck>, Vec<&GuardrailInput>) =
            inputs.iter().flat_map(|input| group.iter().map(move |check| (*check, input))).unzip();
        let out = read_for(&of, &named, surface, reader, deadline).await;
        out.iter().flat_map(|out| &out.said).for_each(|(_, said)| reader.results().add(said.clone()));
        for (reading, input) in announced.iter().zip(inputs) {
            for check in &group {
                let kind = check.kind();
                let found = out.as_ref().is_some_and(|out| out.found.iter().any(|(id, k)| *k == kind && *id == input.id));
                reading.settle(kind, found);
            }
        }
        out
    });
    futures::future::join_all(scans).await.into_iter().flatten().reduce(|mut all, out| {
        all.join(out);
        all
    })
}

/// [`run_checks`] where each input has its own check (`of` aligns 1:1 with
/// `inputs`), as one batch of a scan that ends at `deadline`. A text several
/// checks read is there once for each, under one `id`.
///
/// INVARIANT: every check of `of` asks one detector the same way, or one model
/// ([`DetectorCheck::asks_as`]): the texts are read in one call, and only what
/// becomes of each is its own check's.
pub async fn run_checks_by(
    of: &[DetectorCheck],
    inputs: &[GuardrailInput],
    surface: GuardrailSurface,
    reader: &Reader,
    deadline: tokio::time::Instant,
) -> Option<CheckOutcome> {
    let of: Vec<&DetectorCheck> = of.iter().collect();
    let inputs: Vec<&GuardrailInput> = inputs.iter().collect();
    let mut out = read_for(&of, &inputs, surface, reader, deadline).await?;
    for (_, said) in &mut out.said {
        said.item = reader.results().add_placed(said.clone());
    }
    Some(out)
}

/// The same, adding nothing to the request's results: the caller says what becomes
/// of [`CheckOutcome::said`].
pub(super) async fn read_for(
    of: &[&DetectorCheck],
    inputs: &[&GuardrailInput],
    surface: GuardrailSurface,
    reader: &Reader,
    deadline: tokio::time::Instant,
) -> Option<CheckOutcome> {
    debug_assert_eq!(of.len(), inputs.len(), "a check for each input");
    debug_assert!(of.windows(2).all(|pair| pair[0].asks_as(pair[1])), "one reader for all of them");
    if inputs.is_empty() {
        return None;
    }
    let who = of.first()?.who(reader, deadline);
    let items: Vec<Item<'_>> = inputs
        .iter()
        .zip(of)
        .map(|(input, check)| Item { text: &input.classifiable, kind: check.kind(), question: check.question() })
        .collect();
    let round = classify_items(&who, &items, surface, Some(reader)).await;
    let failed = round.as_ref().map_or_else(Some, |round| round.failure.as_ref());
    if let Some(e) = failed {
        tracing::warn!(
            error = %e,
            withheld = of.iter().any(|check| check.withholds_unread()),
            "inline guardrail classifier error (what it did not read passed, unless withheld)"
        );
    }
    let mut out = fold(of, inputs, &round, surface);
    out.said = tell(of, inputs, &round);
    Some(out)
}

/// What each check's detector said of its text.
fn tell(of: &[&DetectorCheck], inputs: &[&GuardrailInput], round: &Result<Round, GuardrailError>) -> Vec<(String, DetectorResult)> {
    let say = |(i, (check, input)): (usize, (&&DetectorCheck, &&GuardrailInput))| {
        let (read, cause) = match round {
            Ok(round) => (round.results.get(i), round.cut_short.get(i).and_then(Option::as_ref)),
            Err(e) => (None, Some(e)),
        };
        let flagged = read.is_some_and(|r| r.verdict.flagged);
        // A finding in what was read stands, whatever was not.
        let unchecked = (!flagged && !read.is_some_and(|r| r.fully_scanned)).then(|| Unchecked::of(cause));
        let action = match (flagged, unchecked) {
            (true, _) if check.enforces() => DetectorAction::Replaced,
            (true, _) if read.is_some_and(|r| r.repeat) => DetectorAction::Repeated,
            (true, _) => DetectorAction::Recorded,
            (false, Some(_)) if check.withholds_unread() => DetectorAction::Replaced,
            (false, Some(_)) => DetectorAction::NotChecked,
            (false, None) => DetectorAction::Passed,
        };
        let result = DetectorResult {
            probability: read.filter(|_| unchecked.is_none()).map(|r| r.verdict.confidence),
            flag_from: check.limit().filter(|_| unchecked.is_none()),
            unchecked,
            category: read.filter(|_| flagged).map(|r| r.verdict.category),
            flagged,
            action,
            ..check.unread(Unchecked::Failed)
        };
        let result = match read.and_then(|r| r.decision.clone()) {
            Some(decision) => decision.onto(result),
            None => result,
        };
        (input.id.clone(), result)
    };
    of.iter().zip(inputs).enumerate().map(say).collect()
}

/// Fold one reading for every input's own check. Inputs whose checks look for
/// the same and do the same with it are folded together: they share their
/// badges.
fn fold(
    of: &[&DetectorCheck],
    inputs: &[&GuardrailInput],
    round: &Result<Round, GuardrailError>,
    surface: GuardrailSurface,
) -> CheckOutcome {
    // What an unread text becomes says nothing of a check that only records.
    let treated = |check: &DetectorCheck| (check.kind(), check.level(), check.enforces(), check.withholds_unread());
    let mut ways: Vec<&DetectorCheck> = Vec::new();
    for check in of {
        if !ways.iter().any(|way| treated(way) == treated(check)) {
            ways.push(check);
        }
    }
    let mut out = CheckOutcome::default();
    for way in ways {
        let mine: Vec<usize> = (0..inputs.len()).filter(|i| of.get(*i).is_some_and(|c| treated(c) == treated(way))).collect();
        // A fold names an input and never reads its text.
        let named: Vec<GuardrailInput> = mine
            .iter()
            .map(|&i| GuardrailInput { id: inputs[i].id.clone(), classifiable: String::new(), target: inputs[i].target.clone() })
            .collect();
        let round = match round {
            Ok(round) => Ok(Round {
                results: mine.iter().filter_map(|&i| round.results.get(i).cloned()).collect(),
                failure: round.failure.clone(),
                cut_short: mine.iter().map(|&i| round.cut_short.get(i).cloned().flatten()).collect(),
            }),
            Err(e) => Err(e.clone()),
        };
        let mut folded = fold_as((way.enforces(), way.withholds_unread()), &named, &round, surface);
        // A guardrail badge is a classifier's. What a question found, or did not
        // read, is told by its own result (`tell`).
        if way.question().is_some() {
            folded.badges.clear();
        }
        folded.badges.iter_mut().for_each(|badge| badge.set_level(way.level()));
        // An enforcing check has the steps of a failed call already.
        if let (Err(e), true, false) = (&round, way.question().is_some(), way.enforces()) {
            let failed = |input| step(input, surface, None, None, GuardrailStepOutcome::Error, Some(error_reason(e)));
            folded.steps = named.iter().map(failed).collect();
        }
        // The step says who read: a detector that is renamed or deleted later
        // keeps the name it had.
        for step in &mut folded.steps {
            let name = Some(way.name().to_string());
            if way.question().is_some() { step.expert = name } else { step.detector = name }
            // An unread text is no finding of the detector's level.
            step.level = step.category.is_some().then(|| way.level());
        }
        if let Ok(round) = &round {
            let flagged = named.iter().zip(&round.results).filter(|(_, result)| result.verdict.flagged);
            folded.found = flagged.map(|(input, _)| (input.id.clone(), way.kind())).collect();
        }
        out.join(folded);
    }
    out
}

fn fold_as(
    (enforces, closed): (bool, bool),
    inputs: &[GuardrailInput],
    round: &Result<Round, GuardrailError>,
    surface: GuardrailSurface,
) -> CheckOutcome {
    let fail_mode = if closed { GuardrailFailMode::Closed } else { GuardrailFailMode::Open };
    match round {
        Ok(round) if enforces => fold_enforce_with(inputs, &round.results, fail_mode, surface, &round.cut_short),
        Ok(round) => fold_observe_with(inputs, &round.results, surface, &round.cut_short).unwrap_or_default(),
        Err(e) if enforces => fold_enforce_error(inputs, e, fail_mode, surface),
        Err(e) => error_observe_outcome(e),
    }
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
