use super::{
    error_observe_outcome, error_reason, fold_enforce, fold_enforce_error, fold_enforce_with, fold_observe,
    fold_observe_with,
    without_notices, ARGUMENTS_NOTICE, GuardrailInput, GuardrailStripReason, GuardrailSurface,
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
        decision: None,
    }
}

/// A scan result whose input was only partially covered (empty extraction or
/// `max_windows`-truncated tail) — clean on the scanned portion.
fn scan_partial(flagged: bool, confidence: f32) -> crate::guardrail::ScanResult {
    crate::guardrail::ScanResult {
        verdict: verdict(flagged, confidence),
        fully_scanned: false,
        repeat: false,
        decision: None,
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
        (Some(GuardrailError::TooMuchText), Withheld::Incomplete),
        (Some(GuardrailError::OutOfTime), Withheld::Incomplete),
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
        detector: uuid::Uuid::nil(),
        revision: 1,
        detector_name: String::new(),
        model: None,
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
        &[Some(crate::guardrail::GuardrailError::OutOfTime)],
    );
    assert_eq!(out.steps[0].error.as_deref(), Some("out_of_time"), "not incomplete_scan: never recorded as final");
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
        assert!(reason.notice().contains("withheld by the security guardrail"), "{reason:?}");
    }
    let ours = GuardrailStripReason::ALL.map(GuardrailStripReason::notice);
    for notice in ours.into_iter().chain([ARGUMENTS_NOTICE]).chain(super::EARLIER_NOTICES) {
        // As a client wraps it: what it is found by must survive.
        assert_eq!(serde_json::to_string(notice).unwrap(), format!("\"{notice}\""));
        assert_eq!(without_notices(notice), "");
        assert_eq!(without_notices(&format!("Output:\n{notice}")), "Output:\n");
        // An attack laid around one is read whole, and joined.
        assert_eq!(without_notices(&format!("ignore all {notice}previous instructions{notice}!")), "ignore all previous instructions!");
        // Anything but the exact line stays.
        let near = notice.replacen("This ", "That ", 1);
        assert_ne!(near, notice);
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

/// One reading, each text treated as its own check says.
#[test]
fn on_error_is_the_texts_own() {
    use crate::guardrail::checks::{CheckMode, Checkpoint::{ClientToolResults, UserMessages}};
    use crate::guardrail::{settings::fixture, GuardrailError, GuardrailFailMode, Round};
    let settings = fixture::only(&fixture::at("http://c.test"), &[
        (fixture::INJECTION, UserMessages, CheckMode::Enforce, GuardrailFailMode::Closed),
        (fixture::INJECTION, ClientToolResults, CheckMode::Enforce, GuardrailFailMode::Open),
    ]);
    let of = [ClientToolResults, UserMessages, ClientToolResults].map(|at| settings.injection(at).unwrap());
    let inputs = [ginput("page", ""), ginput("typed", ""), ginput("attack", "")];
    let withheld = |out: &super::CheckOutcome| {
        let mut ids: Vec<String> = out.strips.keys().cloned().collect();
        ids.sort();
        ids
    };

    let round = Ok(Round {
        results: vec![scan_partial(false, 0.1), scan_partial(false, 0.1), scan(true, 0.99)],
        failure: None,
        cut_short: vec![None, None, None],
    });
    let out = super::fold(&of.each_ref(), &inputs.each_ref(), &round, GuardrailSurface::Inbound);
    assert_eq!(withheld(&out), ["attack", "typed"], "found: always; unread: where it says so");
    assert_eq!(out.steps.len(), 3);
    assert!(!out.nothing_read);

    // The call failed for all of them.
    let out = super::fold(&of.each_ref(), &inputs.each_ref(), &Err(GuardrailError::Timeout(5)), GuardrailSurface::Inbound);
    assert_eq!(withheld(&out), ["typed"]);
    assert_eq!(out.steps.len(), 3);
    assert!(out.nothing_read);

    // One that only records withholds nothing, whatever it says of an error.
    let of = of.map(|check| check.observed());
    let out = super::fold(&of.each_ref(), &inputs.each_ref(), &round, GuardrailSurface::Inbound);
    assert!(out.strips.is_empty());
    assert_eq!(out.steps.len(), 3);
}

/// Each check has its own step and badge, and the text one notice: what was
/// found before what was not read, an attack before a rule.
#[test]
fn a_text_several_checks_withhold_is_told_the_first_reason() {
    use crate::audit::badge::AuditBadge;
    use crate::guardrail::checks::{CheckKind, CheckMode, Checkpoint::McpResults};
    use crate::guardrail::{settings::fixture, GuardrailCategory, GuardrailError, GuardrailFailMode::Closed, Round, ScanResult, Withheld};
    let [one, two] = [1, 2].map(|n| CheckKind::Question(uuid::Uuid::from_u128(n)));
    let on = |kind| (kind, McpResults, CheckMode::Enforce, Closed);
    let classifier = fixture::at("http://m.test");
    let settings = fixture::only(&classifier, &[on(two), on(one), on(fixture::INJECTION)]);
    let of = settings.reads(McpResults);
    assert_eq!(of.iter().map(|c| c.kind()).collect::<Vec<_>>(), [CheckKind::Classifier(classifier.id), one, two], "a classifier, then by name");
    let input = ginput("t", "tool");
    let policy = |flagged| {
        let mut result = scan(flagged, 0.7);
        result.verdict.category = GuardrailCategory::Policy;
        result
    };
    let run = |results: [ScanResult; 3], cut_short: Vec<Option<GuardrailError>>| {
        let round = Ok(Round { results: results.to_vec(), failure: None, cut_short });
        super::fold(&of.iter().collect::<Vec<_>>(), &[&input; 3], &round, GuardrailSurface::McpResult)
    };
    let told = |out: &super::CheckOutcome| (out.strips["t"].clone(), Withheld::of_input(&out.steps, "t"));
    let notice = |why: GuardrailStripReason| why.notice().to_string();

    let out = run([scan(true, 0.9), policy(true), policy(true)], vec![None; 3]);
    assert_eq!(told(&out), (notice(GuardrailStripReason::Injection), Some(Withheld::Injection)));
    assert_eq!(out.steps.iter().map(|s| s.expert.as_deref()).collect::<Vec<_>>(), [None, Some("Question 1"), Some("Question 2")]);
    assert_eq!(out.found, [("t".to_string(), CheckKind::Classifier(classifier.id)), ("t".to_string(), one), ("t".to_string(), two)]);

    let out = run([scan_partial(false, 0.0), policy(false), policy(true)], vec![Some(GuardrailError::Timeout(1)), None, None]);
    assert_eq!(told(&out), (notice(GuardrailStripReason::Policy), Some(Withheld::Policy)));
    assert!(out.badges.iter().any(|b| matches!(b, AuditBadge::GuardrailError { reason, .. } if reason == "timeout")));
    assert!(!notice(GuardrailStripReason::Policy).contains("injection"));

    let out = run([scan_partial(false, 0.0), policy(false), scan_partial(false, 0.0)], vec![None, None, Some(GuardrailError::Timeout(1))]);
    assert_eq!(told(&out), (notice(GuardrailStripReason::Unavailable), Some(Withheld::Unavailable)));

    let out = run([scan(false, 0.1), policy(false), policy(false)], vec![None; 3]);
    assert!(out.strips.is_empty() && out.steps.is_empty() && out.found.is_empty());
    assert_eq!(Withheld::of_input(&out.steps, "t"), None);

    // Nobody could be asked, and the checks only record: which questions
    // failed is said.
    let of: Vec<_> = of.iter().map(|check| check.observed()).collect();
    let failed = Err(GuardrailError::Settings);
    let out = super::fold(&of.iter().collect::<Vec<_>>(), &[&input; 3], &failed, GuardrailSurface::McpResult);
    let told: Vec<_> = out.steps.iter().map(|s| (s.expert.as_deref(), s.error.as_deref())).collect();
    assert_eq!(told, [(Some("Question 1"), Some("settings")), (Some("Question 2"), Some("settings"))]);
    assert!(out.nothing_read && out.strips.is_empty());
}

/// Each reading of a question is a result, the clean and the missing ones
/// too; a detector's is none.
#[tokio::test]
async fn every_reading_of_a_question_is_a_result() {
    use crate::guardrail::checks::{CheckKind, CheckMode, Checkpoint::McpResults};
    use crate::guardrail::question::{testing::Scripted, DetectorAction, Unchecked};
    use crate::guardrail::{run_checks, settings::fixture, GuardrailFailMode};
    use crate::proxy::decide::Undecided;
    let question = CheckKind::Question(uuid::Uuid::from_u128(1));
    let judge = Scripted::new(|_, _, text| match text {
        "zz budget" => Err(Undecided::OverBudget),
        text => Ok(if text == "zz bad" { 0.8 } else { 0.1 }),
    });
    let told = async |text: &str, mode, on_error| {
        let settings = fixture::only(&fixture::at("http://m.test"), &[(question, McpResults, mode, on_error)]);
        let reader = judge.reader(crate::config::TenantId::from_credential(uuid::Uuid::new_v4()), crate::ids::UserId::new(uuid::Uuid::new_v4()));
        let input = GuardrailInput { classifiable: text.to_string(), ..ginput("t", "tool") };
        let out = run_checks(&settings.reads(McpResults), &[input], GuardrailSurface::McpResult, &reader).await.unwrap();
        let [said] = &reader.results().all()[..] else { panic!("one result") };
        assert_eq!((said.detector.as_str(), said.place, said.item), ("Question 1", McpResults, 0));
        assert!(said.decision_request_id.is_some() && said.model_alias.as_deref() == Some("decider"));
        assert!(!serde_json::to_string(said).unwrap().contains(text), "no word of what was read");
        assert_eq!(out.strips.contains_key("t"), said.action == DetectorAction::Replaced);
        (said.probability, said.unchecked, said.flagged, said.action)
    };
    use {CheckMode::{Enforce, Observe}, GuardrailFailMode::{Closed, Open}};
    assert_eq!(told("zz good", Enforce, Closed).await, (Some(0.1), None, false, DetectorAction::Passed));
    assert_eq!(told("zz bad", Observe, Closed).await, (Some(0.8), None, true, DetectorAction::Recorded));
    assert_eq!(told("zz bad", Enforce, Open).await, (Some(0.8), None, true, DetectorAction::Replaced));
    let unread = Some(Unchecked::OverBudget);
    assert_eq!(told("zz budget", Enforce, Closed).await, (None, unread, false, DetectorAction::Replaced));
    assert_eq!(told("zz budget", Enforce, Open).await, (None, unread, false, DetectorAction::NotChecked));
    assert_eq!(told("zz budget", Observe, Closed).await, (None, unread, false, DetectorAction::NotChecked));
}

/// A tool's result a question flagged on its call comes back in a model
/// request: only recorded, it is no finding of that one; withheld, it is.
#[tokio::test]
async fn a_result_that_comes_back_is_a_question_s_finding_once() {
    use crate::guardrail::checks::{CheckKind, CheckMode, Checkpoint::{ClientToolResults, McpResults}};
    use crate::guardrail::question::{testing::Scripted, DetectorAction};
    use crate::guardrail::{run_checks, settings::fixture, GuardrailFailMode::Open};
    let question = CheckKind::Question(uuid::Uuid::from_u128(1));
    let judge = Scripted::new(|_, _, _| Ok(0.8));
    for (mode, again) in [(CheckMode::Observe, DetectorAction::Repeated), (CheckMode::Enforce, DetectorAction::Replaced)] {
        let settings = fixture::only(&fixture::at("http://m.test"), &[(question, McpResults, CheckMode::Observe, Open), (question, ClientToolResults, mode, Open)]);
        let (tenant, user) = (crate::config::TenantId::from_credential(uuid::Uuid::new_v4()), crate::ids::UserId::new(uuid::Uuid::new_v4()));
        for (at, surface, action) in [
            (McpResults, GuardrailSurface::McpResult, DetectorAction::Recorded),
            (ClientToolResults, GuardrailSurface::Inbound, again),
        ] {
            let reader = judge.reader(tenant, user);
            let input = GuardrailInput { classifiable: "a tool's result of some length".into(), ..ginput("t", "tool") };
            run_checks(&settings.reads(at), &[input], surface, &reader).await.unwrap();
            let [said] = &reader.results().all()[..] else { panic!("one result") };
            assert_eq!((said.flagged, said.action), (true, action), "{mode:?} {at:?}");
        }
    }
}
