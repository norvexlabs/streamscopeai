//! The part of the inbound guardrail nobody waits for.
//!
//! In observe the injection check changes nothing in a request, so the request
//! leaves while its texts are read: [`scan_inbound_request`] returns an
//! [`InboundScan`], as the reading of its tools' descriptions does
//! ([`super::tool_descriptions`]); the request's meta carries the two as one
//! ([`InboundScan::with`]), and whoever writes the
//! request's row takes it and has the finished row wait for it
//! ([`Scan::write_on`], on a task of its own: `proxy::late_row`).
//!
//! Invariants to preserve:
//! - a scan is on one row: [`InboundScan::take`] gives it once;
//! - an item is recorded as screened only when a row carries its verdict: a
//!   scan dropped before that gives up its [`Claim`]s, and what it was the
//!   first to say of a tool ([`Told`]);
//! - the texts are read as the client sent them, copied before any edit;
//! - what is read beside has the time of a reading nobody waits for
//!   ([`Reader::unhurried`]), so a place that has to wait for it after all stops
//!   at the detectors' own time.
//!
//! [`scan_inbound_request`]: super::request::scan_inbound_request

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::audit::badge::{AuditBadge, BadgeBuilder, GuardrailAction};
use crate::audit::AuditRecord;
use crate::guardrail::call_check::{self, CallCheck, ProposedCall};
use crate::guardrail::{
    run_checks, DetectorAction, DetectorCheck, DetectorKind, DetectorResult, DetectorResults, GuardrailInput, GuardrailSurface, Reader, Unchecked,
};
use crate::guardrail::reported::Told;
use crate::guardrail::screened::{Claim, Screened};
use crate::guardrail::{Withheld, INCOMPLETE_SCAN_REASON};
use crate::memory_budget::{Hold, MemoryBudget};
use crate::proxy::request_memory::RequestMemory;
use crate::proxy::ProxyStatsTrait;
use crate::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};

/// Whether the request waits for what an observing check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observing {
    /// It waits: its answer is the verdict (`/v1/analyze`).
    Waits,
    /// It leaves, and its row waits. Its texts are held in the request memory,
    /// in the share of requests over their rate limit when it is one.
    Beside { over_limit: bool },
}

/// What checks said of one conversation item, and did to it.
#[derive(Debug, Default)]
pub struct Findings {
    pub steps: Vec<GuardrailStepDiff>,
    /// A detector failed on it, alone or with its batch.
    pub failed: bool,
    /// Its texts as an enforce check wrote them, by their place in the item.
    pub texts: Vec<(usize, String)>,
    /// Why one of its texts was withheld, and whether it is the user's own.
    pub withheld: Option<(Withheld, bool)>,
    /// What the detectors it was withheld or masked for said.
    pub results: Vec<DetectorResult>,
}

impl Findings {
    /// The item's record: clean, or what every later request carrying it does
    /// again. `None` when it was not read, and is to be read next time.
    ///
    /// A step with no verdict — an error, or a closed-mode withhold of what
    /// the detector could not read — is a failure, not an edit to keep; but an
    /// incomplete scan (a text past the window cap, empty, a window no cut can
    /// fit, a count refused for its text) is the same every time, and is
    /// recorded as it came out. What a transient cause left unread (the
    /// classifier failing or timing out, a refusal, the round's time or token
    /// budget) carries that cause's reason, never `incomplete_scan`, so it is
    /// screened again next time.
    pub fn verdict(&self) -> Option<Screened> {
        let incomplete = |s: &&GuardrailStepDiff| s.error.as_deref() == Some(INCOMPLETE_SCAN_REASON);
        let unread = |s: &GuardrailStepDiff| {
            !incomplete(&s) && (matches!(s.outcome, GuardrailStepOutcome::Error) || s.category.is_none())
        };
        if self.failed || self.steps.iter().any(unread) {
            return None;
        }
        // The badges every later request carrying the item carries again: the
        // edits' finding, and an incomplete scan's — what was not read stays
        // visible. An observe finding was recorded once, on the request it was
        // first seen in. A badge is a classifier's, or personal information's: what a
        // question withheld it for
        // is said by its own result.
        let badged = || self.steps.iter().filter(|s| s.expert.is_none());
        let edits: Vec<_> = badged().filter(|s| matches!(s.outcome, GuardrailStepOutcome::Blocked)).collect();
        let mut categories: Vec<crate::guardrail::GuardrailCategory> = Vec::new();
        for c in edits.iter().filter_map(|s| s.category) {
            if !categories.contains(&c) {
                categories.push(c);
            }
        }
        let max_confidence = edits.iter().filter_map(|s| s.confidence).fold(0.0f32, f32::max);
        // The worst its detectors give what they edited it for.
        let level = self.results.iter().filter(|r| r.flagged && r.detector_kind != DetectorKind::Question).map(|r| r.level).max();
        let mut badges = Vec::new();
        if !self.texts.is_empty() && !categories.is_empty() {
            badges.push(AuditBadge::Guardrail { categories, max_confidence, action: GuardrailAction::Block, level });
        }
        if badged().any(|s| incomplete(&s)) {
            badges.push(AuditBadge::GuardrailError {
                reason: INCOMPLETE_SCAN_REASON.to_string(),
                withheld: edits.iter().any(incomplete),
            });
        }
        Some(Screened {
            texts: self.texts.clone(),
            badges,
            results: self.results.iter().map(|r| DetectorResult { action: DetectorAction::ReplacedAgain, ..r.clone() }).collect(),
            found: !self.steps.is_empty(),
            withheld: self.withheld.map(|(why, _)| why),
            own: self.withheld.is_some_and(|(_, own)| own),
        })
    }
}

/// What a scan found, for the row.
#[derive(Default)]
pub struct Outcome {
    pub badges: Vec<AuditBadge>,
    pub steps: Vec<GuardrailStepDiff>,
    /// How long the texts were read for, and whether all of them were; `None`
    /// when the reading did not finish.
    pub scan: Option<(Duration, bool)>,
    /// The items read, each with its verdict, and the settings they were read
    /// under (`Deciding::fingerprint`).
    pub items: Vec<(Arc<Claim>, Option<Screened>)>,
    pub fingerprint: String,
    /// The findings on tools this row is the first to show.
    pub told: Told,
}

/// A scan under way beside its request.
pub struct InboundScan(Mutex<Option<Scan>>);

/// A scan taken by the row it goes on.
pub struct Scan {
    began: std::time::Instant,
    /// What reads for it, each on its own.
    works: Vec<Work>,
    /// The items it reads, given up with it.
    claims: Claims,
    /// What the request already knew, and its row is the first to show.
    told: Told,
    /// Whether the row is a turn of its conversation ([`Self::of_a_failed_request`]).
    of_a_turn: bool,
    /// What the detectors say of the texts when the row leaves before they are read.
    unread: Vec<DetectorResult>,
    /// The answer's tool calls, being judged.
    judging: Option<Judging>,
    /// The pages fetched for the answer, being read.
    pages: Vec<Pages>,
}

/// The tool calls of an answer that has left, judged beside its row.
pub struct Judging {
    /// What the row says of them when it leaves first, or there was no memory.
    otherwise: Vec<DetectorResult>,
    task: Option<AbortOnDropHandle<Vec<DetectorResult>>>,
}

impl Judging {
    /// Judge `calls` against the user's `words`, both held in each of `budgets`
    /// until it ends. INVARIANT: it never waits. The caller holds a row, and may
    /// hold an answer: without room, nothing is judged and each call says so.
    pub fn start(budgets: &[&MemoryBudget], check: CallCheck, reader: Reader, words: Option<Arc<str>>, calls: Vec<ProposedCall>) -> Self {
        let otherwise = check.not_judged(&calls, Unchecked::Busy);
        let of_calls: usize = calls.iter().map(|call| call.tool.len() + call.arguments.len()).sum();
        // The calls, and the texts made of them and of the words.
        let bytes = 2 * of_calls as u64 + (calls.len() * words.as_ref().map_or(0, |w| w.len())) as u64;
        let mut holds: Vec<Hold> = budgets.iter().map(|budget| budget.hold()).collect();
        let task = holds.iter_mut().all(|hold| hold.grow_if_free(bytes)).then(|| {
            AbortOnDropHandle::new(tokio::spawn(async move {
                let _until_judged = holds;
                call_check::judge(&check, &reader, words.as_deref(), &calls).await
            }))
        });
        Self { otherwise, task }
    }

    /// The results, waited for until `due`.
    async fn end(self, due: &CancellationToken) -> Vec<DetectorResult> {
        let Some(task) = self.task else { return self.otherwise };
        tokio::select! {
            biased;
            judged = task => judged.unwrap_or_else(|e| {
                tracing::error!("the check of tool calls ended without a result: {e}");
                self.otherwise
            }),
            () = due.cancelled() => self.otherwise,
        }
    }
}

/// Claims released when dropped, whatever the task reading for them still holds.
struct Claims(Vec<Arc<Claim>>);

impl Drop for Claims {
    fn drop(&mut self) {
        self.0.iter().for_each(|claim| claim.release());
    }
}

enum Work {
    Underway(AbortOnDropHandle<Outcome>),
    Done(Box<Outcome>),
}

/// Room in the request memory for `bytes` read beside an answer that does not wait
/// for them, and who reads: unhurried where there is plenty, kept as long as it reads;
/// else within the detectors' own time, each one's answer kept.
pub fn beside(reader: &Reader, bytes: u64) -> (Reader, Room) {
    let room = Room::of(&RequestMemory::beside(false), bytes);
    (room.reader(&reader.beside(), RequestMemory::has_plenty_beside()), room)
}

/// The same, for a request that may be admitted over its limit.
pub(crate) fn beside_request(reader: &Reader, bytes: u64, over_limit: bool) -> (Reader, Room) {
    let room = Room::of(&RequestMemory::beside(over_limit), bytes);
    (room.reader(reader, RequestMemory::has_plenty_beside()), room)
}

/// The memory a reading holds as long as it runs; empty where there was none.
#[derive(Debug)]
pub struct Room(Vec<Hold>);

impl Room {
    /// `bytes` in each of `budgets`, or nothing in any.
    pub(crate) fn of(budgets: &[&MemoryBudget], bytes: u64) -> Self {
        let mut holds: Vec<Hold> = budgets.iter().map(|budget| budget.hold()).collect();
        if holds.iter_mut().all(|hold| hold.grow_if_free(bytes)) { Self(holds) } else { Self(Vec::new()) }
    }

    pub fn is_held(&self) -> bool {
        !self.0.is_empty()
    }

    /// Who reads in it: `reader` where there is no room, one that only a row waits
    /// for otherwise, and with more time while there is `plenty`.
    fn reader(&self, reader: &Reader, plenty: bool) -> Reader {
        match (self.is_held(), plenty) {
            (false, _) => reader.clone(),
            (true, false) => reader.beside(),
            (true, true) => reader.unhurried(),
        }
    }
}

/// The pages the gateway fetched for an answer, read by the checks that only
/// record. The answer does not wait for them: its row does.
#[derive(Debug, Default)]
pub struct PagesRead(Mutex<Vec<Pages>>);

/// The pages of one round of fetches.
#[derive(Debug)]
struct Pages {
    task: AbortOnDropHandle<(Vec<AuditBadge>, Vec<GuardrailStepDiff>)>,
    /// What the detectors have said so far, and what they were to say.
    said: DetectorResults,
    unread: Vec<DetectorResult>,
    /// Whether a classifier takes part: a badge says what one did not read.
    classifier: bool,
}

impl PagesRead {
    /// Read `pages` for `checks`.
    pub fn start(&self, checks: &[DetectorCheck], pages: &[GuardrailInput], reader: &Reader) {
        if checks.is_empty() || pages.is_empty() {
            return;
        }
        // The texts, and the call that carries them.
        let bytes = 2 * pages.iter().map(|page| page.classifiable.len() as u64).sum::<u64>();
        let (reader, holds) = beside(&reader.apart(), bytes);
        let said = reader.results().clone();
        let unread = checks.iter().flat_map(|check| check.unread_texts(pages.len())).collect();
        let classifier = checks.iter().any(|check| check.question().is_none());
        let (checks, pages) = (checks.to_vec(), pages.to_vec());
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let _until_read = holds;
            let found = run_checks(&checks, &pages, GuardrailSurface::WebFetch, &reader).await.unwrap_or_default();
            (found.badges, found.steps)
        }));
        let round = Pages { task, said, unread, classifier };
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(round);
    }

    fn take(&self) -> Vec<Pages> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Pages {
    /// Put what was found on the row, waited for until `due`.
    async fn write_on(self, record: &mut AuditRecord, due: &CancellationToken) {
        let Self { task, said, unread, classifier } = self;
        let cut = |reason: &str| {
            let badge = AuditBadge::GuardrailError { reason: reason.to_string(), withheld: false };
            (classifier.then_some(badge).into_iter().collect(), Vec::new())
        };
        let (badges, steps) = tokio::select! {
            biased;
            read = task => read.unwrap_or_else(|e| {
                tracing::error!(error = %e, "the guardrail's reading of a web page did not finish");
                cut("transport")
            }),
            () = due.cancelled() => cut("timeout"),
        };
        // Nothing is left to say of a reading that ended.
        said.complete(unread);
        record.detector_results.join(&said);
        add_badges(record, badges);
        if !steps.is_empty()
            && let Ok(serde_json::Value::Array(steps)) = serde_json::to_value(steps)
            && let Some(diff) = record.transform_diff.get_or_insert_with(|| serde_json::json!({})).as_object_mut()
            && let Some(all) = diff.entry("guardrail_steps").or_insert_with(|| serde_json::json!([])).as_array_mut()
        {
            all.extend(steps);
        }
    }
}

impl std::fmt::Debug for InboundScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundScan").finish_non_exhaustive()
    }
}

impl InboundScan {
    /// Run `work` beside the request, its texts held in `room` until it ends.
    /// Without room the request waits for it here: `work` then reads within its
    /// detectors' own time ([`beside_request`]).
    pub async fn start(room: Room, claims: Vec<Arc<Claim>>, work: impl Future<Output = Outcome> + Send + 'static) -> Self {
        let claims = Claims(claims);
        let began = std::time::Instant::now();
        let work = if room.is_held() {
            Work::Underway(AbortOnDropHandle::new(tokio::spawn(async move {
                let _until_read = room;
                work.await
            })))
        } else {
            Work::Done(Box::new(work.await))
        };
        Self(Mutex::new(Some(Scan { began, works: vec![work], claims, told: Told::default(), of_a_turn: true, unread: Vec::new(), judging: None, pages: Vec::new() })))
    }

    /// Nothing left to read: `told` alone waits for the row.
    pub fn of_told(told: Told) -> Self {
        let (began, claims) = (std::time::Instant::now(), Claims(Vec::new()));
        Self(Mutex::new(Some(Scan { began, works: Vec::new(), claims, told, of_a_turn: true, unread: Vec::new(), judging: None, pages: Vec::new() })))
    }

    /// The same, with what the row says of the texts when it leaves
    /// before they are read.
    #[must_use]
    pub fn or_unread(self, unread: Vec<DetectorResult>) -> Self {
        if let Some(scan) = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            scan.unread = unread;
        }
        self
    }

    /// This scan and `other`, on one row.
    pub fn with(self, other: Self) -> Self {
        let scan = match (self.take(), other.take()) {
            (Some(mut scan), Some(mut other)) => {
                scan.began = scan.began.min(other.began);
                scan.works.append(&mut other.works);
                scan.claims.0.append(&mut other.claims.0);
                scan.told = std::mem::take(&mut scan.told).and(other.told);
                scan.unread.append(&mut other.unread);
                scan.judging = scan.judging.or(other.judging);
                Some(scan)
            }
            (one, other) => one.or(other),
        };
        Self(Mutex::new(scan))
    }

    /// The scan, to whoever asks first.
    pub fn take(&self) -> Option<Scan> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Whether its reading ended, its row still to come.
    #[cfg(test)]
    pub(crate) fn has_read(&self) -> bool {
        self.0.lock().unwrap().as_ref().unwrap().works.iter().all(|w| matches!(w, Work::Underway(task) if task.is_finished()))
    }
}

/// The task's outcome; one that did not finish is said to be one.
async fn finished(task: AbortOnDropHandle<Outcome>) -> Outcome {
    task.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "the guardrail's reading of a request did not finish");
        Outcome::unread("transport")
    })
}

impl Outcome {
    fn unread(reason: &str) -> Self {
        Self { badges: vec![AuditBadge::GuardrailError { reason: reason.to_string(), withheld: false }], ..Default::default() }
    }
}

impl Scan {
    /// Nothing to wait for yet.
    fn empty() -> Self {
        Self {
            began: std::time::Instant::now(),
            works: Vec::new(),
            claims: Claims(Vec::new()),
            told: Told::default(),
            of_a_turn: true,
            unread: Vec::new(),
            judging: None,
            pages: Vec::new(),
        }
    }

    /// `scan`, if the request has one, and the tool calls of its answer.
    pub fn judging(scan: Option<Self>, judging: Judging) -> Self {
        Self { judging: Some(judging), ..scan.unwrap_or_else(Self::empty) }
    }

    /// `scan`, if the request has one, and the pages fetched for its answer.
    pub fn reading(scan: Option<Self>, pages: &PagesRead) -> Option<Self> {
        let pages = pages.take();
        if pages.is_empty() { scan } else { Some(Self { pages, ..scan.unwrap_or_else(Self::empty) }) }
    }

    /// For the row of a request that failed: it says what was found but is no
    /// turn, so the client's next try, which may be one, reports it again. Its
    /// items are given up now, for a try that comes before the verdict: the two
    /// share the reading.
    pub fn of_a_failed_request(mut self) -> Self {
        self.of_a_turn = false;
        self.claims.0.iter().for_each(|claim| claim.release());
        self
    }

    /// Whether [`Self::write_on`] ends without waiting, not even for a task
    /// that has finished: a caller dropped at that wait would lose its row.
    pub fn is_done(&self) -> bool {
        self.pages.is_empty()
            && self.works.iter().all(|work| !matches!(work, Work::Underway(_)))
            && self.judging.as_ref().is_none_or(|j| j.task.is_none())
    }

    /// Put what the scan found on its request's finished row, waiting for it
    /// until `due`, and record its items. The caller sends the row.
    pub async fn write_on(self, record: &mut AuditRecord, stats: &dyn ProxyStatsTrait, due: &CancellationToken) {
        // All are waited for before any is written: a caller dropped at a wait
        // leaves no item recorded that no row carries.
        let mut found = Vec::with_capacity(self.works.len());
        let mut cut_off = false;
        for work in self.works {
            found.push(match work {
                Work::Done(found) => *found,
                Work::Underway(task) => tokio::select! {
                    biased;
                    found = finished(task) => found,
                    () = due.cancelled() => {
                        cut_off = true;
                        Outcome::unread("timeout")
                    }
                },
            });
        }
        if cut_off {
            record.detector_results.complete(self.unread);
        }
        if let Some(judging) = self.judging {
            record.detector_results.add_calls(judging.end(due).await);
        }
        for pages in self.pages {
            pages.write_on(record, due).await;
        }
        // The steps quote the request, so they are on a row that logs it.
        if record.conversation_session_id.is_some()
            && let Ok(serde_json::Value::Array(mut steps)) =
                serde_json::to_value(found.iter().flat_map(|f| &f.steps).collect::<Vec<_>>())
            && !steps.is_empty()
            && let Some(diff) = record.transform_diff.get_or_insert_with(|| serde_json::json!({})).as_object_mut()
        {
            if let Some(serde_json::Value::Array(inline)) = diff.remove("inbound_guardrail_steps") {
                steps.extend(inline);
            }
            diff.insert("inbound_guardrail_steps".to_string(), serde_json::Value::Array(steps));
        }
        // They read side by side. One that did not finish is a check that read
        // nothing.
        let unfinished = (self.began.elapsed(), false);
        let scans = found.iter().map(|f| f.scan.unwrap_or(unfinished));
        if let Some((took, read)) = scans.reduce(|a, b| (a.0.max(b.0), a.1 && b.1)) {
            stats.record_guardrail_scan(took, read);
        }
        let mut shown = self.told;
        for Outcome { badges, items, fingerprint, told, .. } in found {
            shown = shown.and(told);
            add_badges(record, badges);
            for (claim, verdict) in items {
                let verdict = verdict.filter(|v| self.of_a_turn || !v.found);
                claim.settle(&fingerprint, verdict);
            }
        }
        // A failed request's row is no turn: the next try says it.
        if self.of_a_turn {
            shown.written();
        }
    }

    /// The row of this scan, which had nothing left to read, is written.
    pub fn written(self) {
        self.told.written();
    }
}

/// Add the guardrail's `badges` to a finished row, one of each kind in all.
pub fn add_badges(record: &mut AuditRecord, badges: Vec<AuditBadge>) {
    if badges.is_empty() {
        return;
    }
    let guardrails = |b: &mut AuditBadge| {
        matches!(b, AuditBadge::Guardrail { .. } | AuditBadge::GuardrailError { .. } | AuditBadge::GuardrailRepeat { .. })
    };
    let mut merged = BadgeBuilder::new();
    record.badges.extract_if(.., guardrails).chain(badges).for_each(|b| merged.add(b));
    record.badges.extend(merged.finish());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(outcome: GuardrailStepOutcome, category: bool, error: Option<&str>) -> GuardrailStepDiff {
        serde_json::from_value(serde_json::json!({
            "tool_use_id": "0", "name": "guardrail:classifier", "phase": "request", "target": "", "outcome": outcome,
            "category": category.then_some(crate::guardrail::GuardrailCategory::PromptInjection),
            "confidence": 0.9, "error": error,
        }))
        .unwrap()
    }

    #[test]
    fn an_item_is_recorded_only_when_all_that_read_it_did() {
        use GuardrailStepOutcome::{Blocked, Error, Flagged};
        let of = |steps: Vec<GuardrailStepDiff>| Findings { steps, ..Default::default() };
        assert_eq!(of(vec![]).verdict(), Some(Screened::default()), "clean");
        assert!(of(vec![step(Flagged, true, None)]).verdict().is_some_and(|v| v.found && v.badges.is_empty()));
        assert!(Findings { failed: true, ..Default::default() }.verdict().is_none());
        assert!(of(vec![step(Flagged, true, None), step(Error, false, Some("timeout"))]).verdict().is_none());
        let incomplete = of(vec![step(Error, false, Some(INCOMPLETE_SCAN_REASON))]).verdict().expect("the same every time");
        assert!(matches!(&incomplete.badges[..], [AuditBadge::GuardrailError { withheld: false, .. }]));
        let edited = Findings { texts: vec![(0, "[x]".into())], ..of(vec![step(Blocked, true, None)]) }.verdict().unwrap();
        assert!(matches!(&edited.badges[..], [AuditBadge::Guardrail { action: GuardrailAction::Block, .. }]));
        assert_eq!(edited.texts, [(0, "[x]".to_string())]);
    }

    /// What a page's check says is on the row that waited for it, beside what an
    /// enforcing one wrote there; a row that must leave says it was not read.
    #[tokio::test]
    async fn a_row_carries_what_was_found_in_the_pages_of_its_answer() {
        let round = |read: tokio::sync::oneshot::Receiver<()>| Pages {
            task: AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = read.await;
                let badge = AuditBadge::GuardrailError { reason: "read".into(), withheld: false };
                (vec![badge], vec![step(GuardrailStepOutcome::Flagged, true, None)])
            })),
            said: DetectorResults::default(),
            unread: Vec::new(),
            classifier: true,
        };
        let reasons = |record: &AuditRecord| -> Vec<String> {
            let badges = serde_json::to_value(&record.badges).unwrap();
            badges.as_array().into_iter().flatten().map(|b| b["reason"].as_str().unwrap().to_string()).collect()
        };
        let due = CancellationToken::new();
        let (tell, read) = tokio::sync::oneshot::channel();
        let pages = PagesRead::default();
        pages.0.lock().unwrap().push(round(read));
        let scan = Scan::reading(None, &pages).expect("the row waits for it");
        assert!(!scan.is_done() && Scan::reading(None, &pages).is_none(), "on one row");
        let [pages] = <[Pages; 1]>::try_from(scan.pages).unwrap();
        tell.send(()).unwrap();
        let mut record = AuditRecord { transform_diff: Some(serde_json::json!({ "guardrail_steps": [{}] })), ..Default::default() };
        pages.write_on(&mut record, &due).await;
        assert_eq!(reasons(&record), ["read"]);
        assert_eq!(record.transform_diff.unwrap()["guardrail_steps"].as_array().unwrap().len(), 2, "beside the step there");

        let (_never, read) = tokio::sync::oneshot::channel();
        let mut record = AuditRecord::default();
        due.cancel();
        round(read).write_on(&mut record, &due).await;
        assert_eq!(reasons(&record), ["timeout"]);
    }

    #[tokio::test]
    async fn a_scan_holds_its_own_memory_until_it_has_read_or_is_waited_for() {
        let (all, over_limit) = (MemoryBudget::exactly(20 << 10), MemoryBudget::exactly(10 << 10));
        let who = Reader::new(crate::config::TenantId::SYSTEM, crate::ids::UserId::new(uuid::Uuid::now_v7()));
        let pace = |bytes, plenty| {
            let who = Room::of(&[&all, &over_limit], bytes).reader(&who, plenty);
            (who.is_waited_for(), who.is_unhurried())
        };
        assert_eq!([pace(5 << 10, true), pace(5 << 10, false)], [(false, true), (false, false)]);
        assert_eq!(pace(11 << 10, true), (true, false), "without room the request waits for it");
        let (tell, told) = tokio::sync::oneshot::channel::<()>();
        let slow = async move {
            let _ = told.await;
            Outcome::default()
        };
        let slow = InboundScan::start(Room::of(&[&all, &over_limit], 8 << 10), Vec::new(), slow).await;
        tokio::task::yield_now().await;
        assert!(!over_limit.hold().grow_if_free(4 << 10) && !all.hold().grow_if_free(16 << 10), "its share is taken of both");
        let scan = slow.take().unwrap();
        assert!(!scan.is_done() && slow.take().is_none(), "it is on one row");
        // No room in one of them: the second is waited for, and holds nothing.
        let second = InboundScan::start(Room::of(&[&all, &over_limit], 8 << 10), Vec::new(), async { Outcome::default() }).await;
        assert!(second.take().unwrap().is_done());
        assert!(all.hold().grow_if_free(12 << 10));
        assert_eq!((all.refusals(), over_limit.refusals()), ((0, 0), (0, 0)));
        // Given back once it has read, its row still to come.
        tell.send(()).unwrap();
        while !over_limit.hold().grow_if_free(10 << 10) {
            tokio::task::yield_now().await;
        }
        assert!(!scan.is_done());
    }
}
