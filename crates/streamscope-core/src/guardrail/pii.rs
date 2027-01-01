//! In-process PII detection + redaction kernel.
//!
//! A pure-Rust, synchronous detector that runs the two-stage recognizer table
//! ([`super::pii_recognizers`]) over text and returns precise findings. Unlike
//! the injection [`classifier`](super::classifier) (binary, async, windowed,
//! no spans), this is sub-millisecond, span-precise, and never leaves the
//! process — the high-value DLP entities (SSN, card, email, IBAN, …) are pure
//! regex + checksum.
//!
//! Flow: the combined Stage-1 [`RegexSet`](regex::RegexSet) gate skips the whole
//! no-PII case for free; on a hit each candidate runs its Stage-2 processor
//! (native validator or required context word), a context boost, the threshold,
//! and overlap resolution. [`redact`] masks findings in place
//! (`[REDACTED:US_SSN]`), splicing right-to-left so byte offsets stay stable.
//!
//! Offsets: regex yields **byte** offsets; [`PiiFinding`] exposes **char**
//! offsets (the audit/UI contract). [`redact`] re-derives byte positions from
//! char offsets so a multibyte message redacts to valid UTF-8.

use std::collections::HashMap;


use crate::audit::badge::{AuditBadge, GuardrailAction};
use crate::guardrail::checks::PiiRules;
use crate::guardrail::{DetectorResult, GuardrailCategory, GuardrailInput, GuardrailSurface, PiiCheck};
use crate::proxy::content::{FoundAt, FoundSpan, GuardrailStepDiff, GuardrailStepOutcome};

use super::pii_recognizers::{engine, Processor};

/// Bytes of surrounding text scanned on each side of a candidate for context
/// words (boosts pattern-only/native scores; gates a `ContextRequired` one).
pub(super) const CONTEXT_WINDOW_BYTES: usize = 48;

/// Score added when a recognizer's context word appears near a candidate.
pub(super) const CONTEXT_BOOST: f32 = 0.4;

/// One detected PII span. Offsets are **char** indices into the scanned text
/// (not bytes) so the audit trail and UI render correctly over multibyte input.
#[derive(Debug, Clone, PartialEq)]
pub struct PiiFinding {
    pub entity_type: &'static str,
    pub start: usize,
    pub end: usize,
    pub score: f32,
}

/// Detect PII spans in `text`. Returns char-offset findings, overlap-resolved
/// (higher score wins, then longer span), sorted by position. Empty when the
/// entity allowlist excludes everything, or nothing clears the threshold.
pub fn detect_pii(text: &str, rules: &PiiRules) -> Vec<PiiFinding> {
    resolve_overlaps(matches(text, rules), text)
}

/// The entity whose digits are looked for among others ([`card_in`]).
pub(super) const CARD: &str = "CREDIT_CARD";

/// Every match of `text` that clears the threshold, those that overlap
/// included: `(byte_start, byte_end, entity, score)`, in no order.
pub(super) fn matches(text: &str, rules: &PiiRules) -> Vec<(usize, usize, &'static str, f32)> {
    let eng = engine();
    if text.is_empty() || eng.set.is_empty() {
        return Vec::new();
    }
    let matched: Vec<usize> = eng.set.matches(text).into_iter().collect();
    if matched.is_empty() {
        return Vec::new();
    }

    let mut raw = Vec::new();

    for set_idx in matched {
        let (ri, pi) = eng.set_map[set_idx];
        let rec = &eng.recognizers[ri];
        if !rules.entities.iter().any(|e| e == &rec.entity_type) {
            continue;
        }
        let entity: &'static str = rec.entity_type.as_str();
        let pat = &rec.patterns[pi];
        let mut from = 0;
        while let Some(m) = pat.regex.find_at(text, from).filter(|m| !m.is_empty()) {
            let number = match &rec.processor {
                Processor::Native(validate) if entity == CARD => {
                    card_in(m.as_str(), *validate).map(|at| m.start() + at.start..m.start() + at.end)
                }
                Processor::Native(validate) if validate(m.as_str()) => Some(m.range()),
                Processor::Native(_) => None,
                Processor::None | Processor::ContextRequired { .. } => Some(m.range()),
            };
            let Some(std::ops::Range { start, end }) = number else {
                from = m.end();
                continue;
            };
            from = end;
            let context = surrounding(text, start, end);
            let context_lc = context.to_lowercase();
            let (accept, base) = match &rec.processor {
                Processor::None | Processor::Native(_) => (true, pat.score),
                Processor::ContextRequired { any, score } => {
                    (any.iter().any(|w| context_lc.contains(w.as_str())), *score)
                }
            };
            if !accept {
                continue;
            }
            // A `ContextRequired` score already counts the context; the
            // ±N context boost applies only to pattern-only / native findings.
            let mut score = base;
            if !matches!(rec.processor, Processor::ContextRequired { .. })
                && has_context(&context_lc, &rec.context)
            {
                score = (score + CONTEXT_BOOST).min(1.0);
            }
            if score < rules.threshold {
                continue;
            }
            raw.push((start, end, entity, score));
        }
    }

    raw
}

/// How the digits of a card are grouped when they are written apart.
const CARD_GROUPS: &[&[usize]] = &[
    // In fours, with what is left in a last group: every length from 13 to 19. The usual 16
    // come before 17 and 18: two digits after them are more often the month they expire.
    &[4, 4, 4, 4, 3], &[4, 4, 4, 4], &[4, 4, 4, 4, 2], &[4, 4, 4, 4, 1], &[4, 4, 4, 3], &[4, 4, 4, 2], &[4, 4, 4, 1],
    // As American Express and Diners Club print them. Not 4-3-3-3, the first Visa cards: a
    // row of sizes or coordinates is written so.
    &[4, 6, 5], &[4, 6, 4],
];

/// Whether a card network numbers its cards like `digits`: the first digits, and how
/// many there are. An identifier, a time or a counter seldom starts like one. The cards
/// airlines give (15 digits after a 1) are left out: too much else is written so.
fn of_a_network(digits: &str) -> bool {
    let first = |n: usize| digits.get(..n).and_then(|d| d.parse::<u32>().ok()).unwrap_or(0);
    match digits.len() {
        13 => first(1) == 4,
        14 => matches!(first(2), 30 | 36 | 38 | 39),
        15 => matches!(first(2), 34 | 37),
        16 => {
            first(1) == 4
                || matches!(first(2), 35 | 36 | 50..=58 | 60 | 62..=65 | 67 | 81 | 82)
                || matches!(first(4), 2200..=2204 | 2221..=2720 | 9792)
        }
        17..=19 => first(1) == 4 || matches!(first(2), 35 | 36 | 50 | 56..=58 | 60 | 62..=65 | 67 | 81) || matches!(first(4), 2200..=2204),
        _ => false,
    }
}

/// The card in `candidate`, a run of digits: the pattern takes the digits beside a card
/// (its expiry date, its security code) for the card's own, and any row of numbers for
/// one (the coordinates of a drawing, the start of a UUID).
///
/// Only digits written as a card is count: in one piece, in [`CARD_GROUPS`], or the whole
/// candidate in groups of four digits or more; and numbered as a network numbers them. One
/// run in ten passes the checksum, so any other part of a row of numbers would often be taken
/// for a card, and would cut through the number that is there.
fn card_in(candidate: &str, validate: fn(&str) -> bool) -> Option<std::ops::Range<usize>> {
    let mut groups: Vec<std::ops::Range<usize>> = Vec::new();
    let mut at = 0;
    for group in candidate.split([' ', '-']) {
        groups.push(at..at + group.len());
        at += group.len() + 1;
    }
    let card_at = |card: std::ops::Range<usize>| {
        let digits: String = candidate[card.clone()].chars().filter(char::is_ascii_digit).collect();
        (of_a_network(&digits) && validate(&digits)).then_some(card)
    };
    let written_apart = (0..groups.len()).find_map(|first| {
        let one = (13..=19).contains(&groups[first].len()).then_some(1);
        let apart = CARD_GROUPS.iter().filter(|sizes| {
            groups.get(first..first + sizes.len()).is_some_and(|g| g.iter().map(|r| r.len()).eq(sizes.iter().copied()))
        });
        one.into_iter().chain(apart.map(|sizes| sizes.len())).find_map(|count| {
            card_at(groups[first].start..groups[first + count - 1].end)
        })
    });
    written_apart.or_else(|| if groups.iter().all(|g| g.len() >= 4) { card_at(0..candidate.len()) } else { None })
}

/// Drop findings whose char span overlaps any of `byte_spans` (byte ranges
/// over the SAME `text` that produced the findings). Used to exclude PII inside
/// framework-injected volatile blocks (e.g. Claude Code's `<system-reminder>`)
/// from an inbound user-message scan — the user did not author that context, so
/// it must not be flagged or masked as their data leaving the tenant. Offsets
/// stay in the original-text coordinate system, so the surviving findings still
/// redact correctly over the full content (the injected block is preserved).
fn drop_findings_in_spans(
    findings: Vec<PiiFinding>,
    text: &str,
    byte_spans: &[(usize, usize)],
) -> Vec<PiiFinding> {
    if byte_spans.is_empty() || findings.is_empty() {
        return findings;
    }
    // Convert each byte span to a char span once (findings carry char offsets).
    let char_spans: Vec<(usize, usize)> = byte_spans
        .iter()
        .map(|&(bs, be)| (text[..bs].chars().count(), text[..be].chars().count()))
        .collect();
    findings
        .into_iter()
        .filter(|f| !char_spans.iter().any(|&(cs, ce)| f.start < ce && cs < f.end))
        .collect()
}

/// PII findings in `inp.classifiable`, excluding framework-injected volatile
/// blocks on the **inbound** surface (the user's own prose only). Other surfaces
/// scan the full text.
fn detect_inbound_aware(
    inp: &GuardrailInput,
    rules: &PiiRules,
    surface: GuardrailSurface,
) -> Vec<PiiFinding> {
    let findings = detect_pii(&inp.classifiable, rules);
    if surface != GuardrailSurface::Inbound {
        return findings;
    }
    let spans = crate::proxy::content::volatile_byte_spans(&inp.classifiable);
    drop_findings_in_spans(findings, &inp.classifiable, &spans)
}

/// Resolve overlapping byte-span candidates (higher score, then longer span
/// wins) and convert the survivors to char-offset findings sorted by position.
fn resolve_overlaps(
    mut raw: Vec<(usize, usize, &'static str, f32)>,
    text: &str,
) -> Vec<PiiFinding> {
    // Strongest first; on a tie the longer span wins.
    raw.sort_by(|a, b| {
        b.3.partial_cmp(&a.3)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then((b.1 - b.0).cmp(&(a.1 - a.0)))
    });
    // The accepted spans by start. They never overlap, so a candidate can only
    // meet its two neighbours: the last one starting before its end.
    let mut accepted: std::collections::BTreeMap<usize, (usize, &'static str, f32)> = std::collections::BTreeMap::new();
    for (start, end, entity, score) in raw {
        let overlaps = accepted.range(..end).next_back().is_some_and(|(_, (taken, _, _))| *taken > start);
        if !overlaps {
            accepted.insert(start, (end, entity, score));
        }
    }
    // Byte to char offsets in one walk: the spans are in order.
    let (mut at, mut chars) = (0, 0);
    let mut char_of = |byte: usize| {
        chars += text[at..byte].chars().count();
        at = byte;
        chars
    };
    accepted
        .into_iter()
        .map(|(start, (end, entity_type, score))| PiiFinding { entity_type, start: char_of(start), end: char_of(end), score })
        .collect()
}

/// Mask each finding in `text` with `placeholder_fmt` (`{entity}` → the entity
/// type), in one walk of the text whatever their number. UTF-8 is preserved: the
/// findings' char offsets are mapped to char boundaries.
pub fn redact(text: &str, findings: &[PiiFinding], placeholder_fmt: &str) -> String {
    if findings.is_empty() {
        return text.to_string();
    }
    let mut sorted: Vec<&PiiFinding> = findings.iter().collect();
    sorted.sort_by_key(|f| f.start);

    // One walk: the offsets are chars, in order, and each finding is written
    // once. One that starts inside the one before it is already masked.
    let mut result = String::with_capacity(text.len());
    let mut boundaries = text.char_indices().map(|(b, _)| b).chain([text.len()]).enumerate();
    let mut byte_at = |char_offset: usize| boundaries.by_ref().find(|(n, _)| *n == char_offset).map(|(_, b)| b);
    let (mut copied, mut end_char) = (0, 0);
    for f in sorted {
        if f.end <= f.start || f.start < end_char {
            continue;
        }
        // The walk stands just past `end_char`: adjoining spans share a boundary.
        let start = if f.start == end_char { Some(copied) } else { byte_at(f.start) };
        let (Some(start), Some(end)) = (start, byte_at(f.end)) else { break };
        result.push_str(&text[copied..start]);
        result.push_str(&placeholder_fmt.replace("{entity}", f.entity_type));
        (copied, end_char) = (end, f.end);
    }
    result.push_str(&text[copied..]);
    result
}

/// A char-boundary-safe window of `±CONTEXT_WINDOW_BYTES` around a candidate.
fn surrounding(text: &str, byte_start: usize, byte_end: usize) -> String {
    let lo = text.floor_char_boundary(byte_start.saturating_sub(CONTEXT_WINDOW_BYTES));
    let hi = text.ceil_char_boundary((byte_end + CONTEXT_WINDOW_BYTES).min(text.len()));
    text[lo..hi].to_string()
}

/// Whether any recognizer context word appears in the (already-lowercased)
/// window.
fn has_context(window_lc: &str, words: &[String]) -> bool {
    words.iter().any(|w| window_lc.contains(&w.to_lowercase()))
}

/// Distinct entity types in `findings`, in first-seen order.
fn distinct_entities(findings: &[PiiFinding]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in findings {
        if !out.iter().any(|e| e == f.entity_type) {
            out.push(f.entity_type.to_string());
        }
    }
    out
}

fn max_score(findings: &[PiiFinding]) -> f32 {
    findings.iter().map(|f| f.score).fold(0.0f32, f32::max)
}

/// One PII trace step — `guardrail:pii`, category [`GuardrailCategory::Pii`],
/// the distinct entity types and where they are as data, anchored by the input `id`.
fn pii_step(
    inp: &GuardrailInput,
    surface: GuardrailSurface,
    entities: Vec<String>,
    findings: &[PiiFinding],
    outcome: GuardrailStepOutcome,
    level: crate::audit::FindingLevel,
) -> GuardrailStepDiff {
    let spans = findings.iter().take(FoundAt::MAX_SPANS);
    GuardrailStepDiff {
        call_id: None,
        detector: None,
        expert: None,
        tool_use_id: inp.id.clone(),
        name: "guardrail:pii".to_string(),
        phase: surface.phase(),
        target: inp.target.clone(),
        category: Some(GuardrailCategory::Pii),
        confidence: Some(max_score(findings)),
        outcome,
        level: Some(level),
        error: None,
        repeat: false,
        entities: Some(entities),
        found_at: Some(FoundAt {
            of: inp.classifiable.chars().count(),
            spans: spans.map(|f| FoundSpan { start: f.start, end: f.end, entity: f.entity_type.to_string() }).collect(),
        }),
    }
}

/// Result of a PII scan.
pub struct PiiOutcome {
    /// Each masked input's `id` and its content with every finding masked in
    /// place (`[REDACTED:…]`, not a whole-block placeholder). Empty when the
    /// check observes.
    pub redactions: HashMap<String, String>,
    pub steps: Vec<GuardrailStepDiff>,
    pub badges: Vec<AuditBadge>,
    /// What is said of each input it found something in, by the input's `id`: the
    /// caller adds them to the request's results.
    pub said: Vec<(String, DetectorResult)>,
}

/// Run a PII `check` over `inputs`: an enforcing one also gives each input with
/// findings its masked content, an observing one only says what was found.
/// `None` when there is nothing to scan, or every input is clean (absence is the
/// all-clear).
pub fn run_pii(check: &PiiCheck, inputs: &[GuardrailInput], surface: GuardrailSurface) -> Option<PiiOutcome> {
    let rules = check.rules();
    let (outcome, action) = if check.enforces() {
        (GuardrailStepOutcome::Blocked, GuardrailAction::Block)
    } else {
        (GuardrailStepOutcome::Flagged, GuardrailAction::Flag)
    };
    let mut redactions = HashMap::new();
    let mut steps = Vec::new();
    let mut entities: Vec<String> = Vec::new();
    let mut overall = 0.0f32;
    let mut said = Vec::new();
    for inp in inputs {
        let findings = detect_inbound_aware(inp, rules, surface);
        if findings.is_empty() {
            continue;
        }
        overall = overall.max(max_score(&findings));
        said.push((inp.id.clone(), check.found(max_score(&findings))));
        let ents = distinct_entities(&findings);
        for e in &ents {
            if !entities.contains(e) {
                entities.push(e.clone());
            }
        }
        if check.enforces() {
            redactions.insert(inp.id.clone(), redact(&inp.classifiable, &findings, &rules.redaction_placeholder));
        }
        steps.push(pii_step(inp, surface, ents, &findings, outcome.clone(), check.level()));
    }
    if steps.is_empty() {
        return None;
    }
    Some(PiiOutcome {
        redactions,
        steps,
        badges: vec![AuditBadge::Guardrail {
            categories: vec![GuardrailCategory::Pii],
            max_confidence: overall,
            action,
            level: Some(check.level()),
        }],
        said,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> PiiRules {
        PiiRules::default()
    }

    /// The outcome of the check that records, then of the one that masks.
    fn observed(inputs: &[GuardrailInput], surface: GuardrailSurface) -> Option<PiiOutcome> {
        run_pii(&PiiCheck::new(rules(), false), inputs, surface)
    }

    fn enforced(inputs: &[GuardrailInput], surface: GuardrailSurface) -> Option<PiiOutcome> {
        run_pii(&PiiCheck::new(rules(), true), inputs, surface)
    }

    #[test]
    fn detects_email_without_context() {
        let f = detect_pii("reach me at jane.doe@example.com please", &rules());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].entity_type, "EMAIL_ADDRESS");
    }

    #[test]
    fn credit_card_luhn_gate() {
        // Valid Luhn → flagged.
        let ok = detect_pii("card 4111 1111 1111 1111 on file", &rules());
        assert!(ok.iter().any(|f| f.entity_type == "CREDIT_CARD"));
        // One digit off → Luhn fails → no CREDIT_CARD finding.
        let bad = detect_pii("card 4111 1111 1111 1112 on file", &rules());
        assert!(!bad.iter().any(|f| f.entity_type == "CREDIT_CARD"));
    }

    /// The expiry date or the security code after a card is not part of its number:
    /// the card is found, and masked alone.
    #[test]
    fn a_card_is_found_before_other_digits() {
        let masked = |text: &str| redact(text, &detect_pii(text, &rules()), "[{entity}]");
        for (text, want) in [
            ("card 4111 1111 1111 1111 12/27", "card [CREDIT_CARD] 12/27"),
            ("card 4111-1111-1111-1111 12-27", "card [CREDIT_CARD] 12-27"),
            ("4111111111111111 123", "[CREDIT_CARD] 123"),
            ("378282246310005 0512", "[CREDIT_CARD] 0512"),
            // The shortest card there is.
            ("4222222222222 1", "[CREDIT_CARD] 1"),
            // What follows is searched: from the end of the card, and past the
            // digits that are neither card's.
            ("378282246310005 4111 1111 1111 1111", "[CREDIT_CARD] [CREDIT_CARD]"),
            ("4111 1111 1111 1111 27 5500 0000 0000 0004", "[CREDIT_CARD] 27 [CREDIT_CARD]"),
            // This code and the next card's first digits pass the checksum together.
            ("4111 1111 1111 1111 996 5500 0000 0000 0004", "[CREDIT_CARD] 996 [CREDIT_CARD]"),
            // A few digits before it do not hide it either.
            ("12 4111 1111 1111 1111", "12 [CREDIT_CARD]"),
            ("3782 822463 10005 0512", "[CREDIT_CARD] 0512"),
            // Numbers a part of which passes the checksum: each is still what it is.
            ("555-867-5309 100-45-6789", "555-867-5309 [US_SSN]"),
            ("account holder 2 63 02 45 067 006 16", "account holder [FR_NIR]"),
        ] {
            assert_eq!(masked(text), want);
        }
        for clean in [
            // A wrong checksum, with and without the code.
            "card 4111 1111 1111 1112 12/27",
            "card 4111 1111 1111 1112",
            // Twelve digits that pass are not a card.
            "card 4242 4242 4242 11",
            // A part passes the checksum and is not written as a card is.
            "card 2026-12-04 2026-12-05",
            // Rows of numbers that pass the checksum: a drawing, a UUID, a time in
            // milliseconds, an identifier no network gives.
            "layers 4096 256 256 128",
            "at 4120 840 220 885",
            "180 840 220 882 220",
            "348 840 250 790 250",
            "11111111-1111-4111-8111-111111111111",
            "1735689600005",
            "9111111111111110",
            // No separator says where the card would end.
            "card 411111111111111112",
        ] {
            assert_eq!(masked(clean), clean);
        }
    }

    /// Each network's first digits and lengths, by a number made up for the test.
    #[test]
    fn a_card_of_each_network_is_found() {
        let masked = |text: &str| redact(text, &detect_pii(text, &rules()), "[{entity}]");
        for (network, card) in [
            ("Mir", "2200123456780000"),
            ("Troy", "9792123456780009"),
            ("RuPay82", "8212345678900008"),
            ("RuPay60", "6074123456780004"),
            ("UnionPay81", "8123456789010000007"),
            ("JCB19", "3528123456789010009"),
            ("Diners36 16", "3612345678900005"),
            ("JCB17", "35281234567000006"),
        ] {
            assert_eq!(masked(&format!("card {card}")), "card [CREDIT_CARD]", "{network}");
        }
        // In groups no network prints.
        for apart in ["3056 9309 0259 04", "3782 8224 6310 005", "4222 2222 2222 2", "3528 1234 5670 0000 6", "5018 1234 5678 9012 02", "41111111 11111111", "622588 1234567890104"] {
            assert_eq!(masked(&format!("card {apart} ok")), "card [CREDIT_CARD] ok");
        }
    }

    /// A step says where, in characters of the text it read.
    #[test]
    fn a_step_says_where_its_findings_are() {
        let input = |text: &str| GuardrailInput { id: "0".into(), classifiable: text.into(), target: String::new() };
        let text = "é <b> ssn 123-45-6789, mail a@b.com";
        let step = &observed(&[input(text)], GuardrailSurface::Inbound).unwrap().steps[0];
        let at = step.found_at.as_ref().unwrap();
        assert_eq!(at.of, text.chars().count());
        let found: Vec<(String, &str)> = at
            .spans
            .iter()
            .map(|s| (text.chars().skip(s.start).take(s.end - s.start).collect(), s.entity.as_str()))
            .collect();
        assert_eq!(found, [("123-45-6789".to_string(), "US_SSN"), ("a@b.com".to_string(), "EMAIL_ADDRESS")]);
        // At the cap, and past it: the entities stay whole.
        for (count, kept) in [(FoundAt::MAX_SPANS, FoundAt::MAX_SPANS), (FoundAt::MAX_SPANS + 1, FoundAt::MAX_SPANS)] {
            let mails: String = (0..count).map(|i| format!("u{i}@b.com ")).collect();
            let out = observed(&[input(&format!("{mails} ssn 123-45-6789"))], GuardrailSurface::Inbound).unwrap();
            assert_eq!(out.steps[0].found_at.as_ref().unwrap().spans.len(), kept.min(count + 1));
            assert_eq!(out.steps[0].entities.as_ref().unwrap().len(), 2);
        }
    }

    /// An address a machine can have is found however it is written, whole; a
    /// hardware address and a name in code are none.
    #[test]
    fn an_ipv6_address_is_told_from_what_looks_like_one() {
        let masked = |text: &str| redact(text, &detect_pii(text, &rules()), "[{entity}]");
        for (text, want) in [
            ("from 2001:0db8:85a3:0000:0000:8a2e:0370:7334 today", "from [IP_ADDRESS] today"),
            ("from 2001:db8::8a2e:370:7334, today", "from [IP_ADDRESS], today"),
            ("http://[2001:db8::1]:443/", "http://[[IP_ADDRESS]]:443/"),
            ("2001:db8::1: refused", "[IP_ADDRESS]: refused"),
            ("inet6 fe80::1ff:fe23:4567:890a%eth0", "inet6 [IP_ADDRESS]%eth0"),
            ("inet6 fd12:3456:789a::1/64", "inet6 [IP_ADDRESS]/64"),
            ("ip 192.168.1.20", "ip [IP_ADDRESS]"),
            // One that ends in an IPv4 address, whole; a sentence's end is no part of it.
            ("ip 2001:db8:122:344::192.0.2.33 up", "ip [IP_ADDRESS] up"),
            ("ip 2001:db8::12.", "ip [IP_ADDRESS]."),
        ] {
            assert_eq!(masked(text), want);
        }
        for clean in [
            // A Zigbee device, and a network card.
            "ieee address 00:15:8d:00:02:7a:3b:4c",
            "ieee address a4:c1:38:9f:12:34:56:78",
            "mac address a4:c1:38:9f:12:34",
            "key address md5 16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48",
            // Paths in code, times.
            "ip std::fs::read and cafe::bad::add, ab::cd, dead::beef",
            "address 2026:12",
            // Of no machine: loopback, unspecified, multicast.
            "address ::1 or :: or ff02::1",
            // Two shortenings are no address.
            "address 2001::db8::1",
        ] {
            assert_eq!(masked(clean), clean);
        }
    }

    #[test]
    fn ssn_structural_negative_not_flagged() {
        // 000 area is structurally invalid → no US_SSN finding.
        let f = detect_pii("ssn 000-12-3456", &rules());
        assert!(!f.iter().any(|f| f.entity_type == "US_SSN"));
        let ok = detect_pii("ssn 123-45-6789", &rules());
        assert!(ok.iter().any(|f| f.entity_type == "US_SSN"));
    }

    #[test]
    fn a_context_required_recognizer_needs_its_word() {
        // Bare digit run with no banking context → rejected.
        let bare = detect_pii("order number 12345678901", &rules());
        assert!(!bare.iter().any(|f| f.entity_type == "US_BANK_NUMBER"));
        // Same digits with banking context → accepted.
        let ctx = detect_pii("my bank account number is 12345678901", &rules());
        assert!(ctx.iter().any(|f| f.entity_type == "US_BANK_NUMBER"));
    }

    #[test]
    fn entity_allowlist_drops_excluded() {
        let mut s = rules();
        s.entities = vec!["US_SSN".to_string()];
        let f = detect_pii("email a@b.com ssn 123-45-6789", &s);
        assert!(f.iter().all(|f| f.entity_type == "US_SSN"));
    }

    #[test]
    fn redaction_masks_in_place() {
        let s = rules();
        let text = "ssn 123-45-6789 here";
        let findings = detect_pii(text, &s);
        let masked = redact(text, &findings, "[REDACTED:{entity}]");
        assert_eq!(masked, "ssn [REDACTED:US_SSN] here");
        assert!(!masked.contains("123-45-6789"));
    }

    #[test]
    fn multibyte_char_spans_and_valid_utf8_redaction() {
        // Leading multibyte text shifts byte offsets away from char offsets — the
        // finding must carry char offsets and redaction must stay UTF-8-valid.
        let text = "héllo wörld ssn 123-45-6789 café";
        let findings = detect_pii(text, &rules());
        let ssn = findings
            .iter()
            .find(|f| f.entity_type == "US_SSN")
            .expect("ssn detected");
        // Char offset, not byte offset, points at the digits.
        let chars: Vec<char> = text.chars().collect();
        let slice: String = chars[ssn.start..ssn.end].iter().collect();
        assert_eq!(slice, "123-45-6789");
        let masked = redact(text, &findings, "[REDACTED:{entity}]");
        assert!(masked.contains("héllo wörld"));
        assert!(masked.contains("café"));
        assert!(masked.contains("[REDACTED:US_SSN]"));
        // Round-trips as valid UTF-8 (no panic on construction proves it).
        assert!(std::str::from_utf8(masked.as_bytes()).is_ok());
    }

    proptest::proptest! {
        /// The one-walk forms say what the plain ones do: every accepted span
        /// stands clear of the others, a refused one meets a stronger one, the
        /// char offsets are the bytes', and the text around the spans is kept.
        #[test]
        fn resolving_and_masking_read_like_the_plain_way(
            text in "[a-zé€😀 ]{0,60}",
            spans in proptest::collection::vec((0usize..60, 1usize..12, 0u8..5), 0..14),
        ) {
            let at: Vec<usize> = text.char_indices().map(|(b, _)| b).chain([text.len()]).collect();
            let chars = at.len() - 1;
            let raw: Vec<(usize, usize, &'static str, f32)> = spans
                .iter()
                .filter(|(s, _, _)| *s < chars)
                .map(|(s, len, score)| (at[*s], at[(s + len).min(chars)], "X", f32::from(*score)))
                .collect();
            let mut strongest = raw.clone();
            strongest.sort_by(|a, b| b.3.partial_cmp(&a.3).unwrap().then((b.1 - b.0).cmp(&(a.1 - a.0))));
            let mut plain: Vec<(usize, usize)> = Vec::new();
            for r in strongest {
                if !plain.iter().any(|a| r.0 < a.1 && a.0 < r.1) {
                    plain.push((r.0, r.1));
                }
            }
            plain.sort_unstable();
            let found = resolve_overlaps(raw, &text);
            let bytes: Vec<(usize, usize)> = found.iter().map(|f| (at[f.start], at[f.end])).collect();
            proptest::prop_assert_eq!(&bytes, &plain);
            let mut masked = text.clone();
            for (s, e) in plain.iter().rev() {
                masked.replace_range(*s..*e, "[X]");
            }
            proptest::prop_assert_eq!(redact(&text, &found, "[{entity}]"), masked);
        }
    }

    proptest::proptest! {
        /// A card is masked to its last digit and no further, whatever short group
        /// of digits comes after it, unless the two read as one longer card.
        #[test]
        fn a_card_ends_where_its_number_does(
            card in proptest::sample::select(vec!["4111 1111 1111 1111", "5500-0000-0000-0004", "378282246310005", "4222222222222"]),
            separator in proptest::sample::select(vec![" ", "-"]),
            after in "[0-9]{1,4}",
        ) {
            let text = format!("{card}{separator}{after}");
            let ends: Vec<usize> =
                detect_pii(&text, &rules()).iter().filter(|f| f.entity_type == "CREDIT_CARD").map(|f| f.end).collect();
            let Processor::Native(luhn) = engine().recognizers.iter().find(|r| r.entity_type == "CREDIT_CARD").unwrap().processor
            else { panic!("a card has a checksum") };
            // The one form of 19 digits written apart.
            let all: String = text.chars().filter(char::is_ascii_digit).collect();
            let whole = card.len() == 19 && after.len() == 3 && of_a_network(&all) && luhn(&all);
            proptest::prop_assert_eq!(ends, [if whole { text.len() } else { card.len() }]);
        }
    }

    /// A contact dump: the work grows with the text, not with its square. At
    /// the square, this many findings would take minutes.
    #[test]
    fn a_text_full_of_findings_is_read_in_proportion() {
        let text = "someone@example.com, ".repeat(60_000);
        let rules = rules();
        let started = std::time::Instant::now();
        let found = detect_pii(&text, &rules);
        assert_eq!(found.len(), 60_000);
        assert!(!redact(&text, &found, "[{entity}]").contains('@'));
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
    }

    #[test]
    fn overlap_resolution_prefers_stronger() {
        // A valid card (Luhn, 0.85) overlaps the bank-number digit run; the
        // stronger CREDIT_CARD wins and the overlapping bank match is dropped.
        let s = rules();
        let f = detect_pii("bank account 4111111111111111", &s);
        let cards = f.iter().filter(|f| f.entity_type == "CREDIT_CARD").count();
        assert_eq!(cards, 1);
        // No overlapping span survives alongside it.
        for a in &f {
            for b in &f {
                if a != b {
                    assert!(a.end <= b.start || b.end <= a.start, "no overlaps survive");
                }
            }
        }
    }

    #[test]
    fn observe_produces_step_and_badge() {
        let inputs = vec![GuardrailInput {
            id: "0".to_string(),
            classifiable: "ssn 123-45-6789".to_string(),
            target: String::new(),
        }];
        let out = observed(&inputs, GuardrailSurface::Inbound)
            .expect("findings present");
        assert_eq!(out.steps.len(), 1);
        assert_eq!(out.steps[0].name, "guardrail:pii");
        assert_eq!(out.steps[0].entities.as_deref(), Some(&["US_SSN".to_string()][..]));
        assert_eq!(out.badges.len(), 1);
        assert!(out.redactions.is_empty(), "nothing is masked");
    }

    #[test]
    fn enforce_redacts_and_reports() {
        let inputs = vec![GuardrailInput {
            id: "2".to_string(),
            classifiable: "ssn 123-45-6789".to_string(),
            target: String::new(),
        }];
        let out = enforced(&inputs, GuardrailSurface::Inbound)
            .expect("findings present");
        assert_eq!(out.redactions.get("2").map(|s| s.as_str()), Some("ssn [REDACTED:US_SSN]"));
        assert_eq!(out.steps.len(), 1);
        assert!(matches!(out.steps[0].outcome, GuardrailStepOutcome::Blocked));
    }

    #[test]
    fn inbound_skips_pii_inside_volatile_block() {
        // Claude Code injects the user's email in a <system-reminder>; the user
        // only typed "hello". Inbound must NOT flag it (not the user's data).
        let inputs = vec![GuardrailInput {
            id: "0".to_string(),
            classifiable:
                "hello\n<system-reminder>contact jane.doe@example.com</system-reminder>"
                    .to_string(),
            target: String::new(),
        }];
        assert!(observed(&inputs, GuardrailSurface::Inbound).is_none());
        assert!(enforced(&inputs, GuardrailSurface::Inbound).is_none());
        // The same text on a non-inbound surface scans fully (no reminder there
        // to protect) — the email is flagged.
        let out = observed(&inputs, GuardrailSurface::Response)
            .expect("response scans the full text");
        assert_eq!(out.steps[0].entities.as_deref(), Some(&["EMAIL_ADDRESS".to_string()][..]));
    }

    #[test]
    fn inbound_redacts_prose_pii_but_preserves_volatile_block() {
        // PII in the user's own prose is still masked; the injected reminder
        // (and any PII inside it) is left intact in the forwarded content.
        let inputs = vec![GuardrailInput {
            id: "0".to_string(),
            classifiable:
                "my ssn 123-45-6789\n<system-reminder>contact a@b.com</system-reminder>"
                    .to_string(),
            target: String::new(),
        }];
        let out = enforced(&inputs, GuardrailSurface::Inbound)
            .expect("prose ssn detected");
        let red = out.redactions.get("0").expect("redaction present");
        assert!(red.contains("[REDACTED:US_SSN]"));
        assert!(!red.contains("123-45-6789"));
        // Reminder block (and its email) preserved verbatim.
        assert!(red.contains("<system-reminder>contact a@b.com</system-reminder>"));
    }

    /// A user who writes about a framework tag is still screened after it: a
    /// tag the message mentions, never closed, is the user's own prose.
    #[test]
    fn inbound_screens_prose_after_a_tag_the_user_mentions() {
        let inputs = vec![GuardrailInput {
            id: "0".to_string(),
            classifiable: "Why does `<system-reminder>` show up? My ssn is 123-45-6789".to_string(),
            target: String::new(),
        }];
        let out = enforced(&inputs, GuardrailSurface::Inbound)
            .expect("the ssn after the mention is the user's");
        assert!(out.redactions.get("0").is_some_and(|r| r.contains("[REDACTED:US_SSN]")));
    }
}
