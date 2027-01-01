//! The scan of tool definitions, each finding reported once.
//!
//! A client sends every tool on every turn, and lists a server's again and
//! again. A verdict is read once ([`super::scores`]); this is the record of
//! what the rows of a conversation already say of it, so that one hostile
//! description is one finding there and not one for each turn. The answers of
//! MCP servers have no conversation: theirs is the user's.
//!
//! | | the first time | after |
//! |---|---|---|
//! | observe | `guardrail` (flag), a step | nothing |
//! | enforce | `guardrail` (block), a step | `guardrail_repeat` (`described`), no step |
//!
//! The text is withheld every time: the record decides what is counted, never
//! what is read or withheld. It is this process's own and bounded; what it does
//! not hold is reported again.
//!
//! INVARIANT: a finding stays in the record only once a row shows it. A scan
//! gives its caller a [`Told`]; dropped before [`Told::written`], it takes its
//! findings out again, whatever ended the request.

use std::collections::HashMap;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use super::checks::CheckKind;
use super::question::{DetectorAction, Reader};
use super::scan::{read_for, withhold, CheckOutcome, Findings, GuardrailInput, GuardrailSurface, Withheld};
use super::scores::kept;
use super::tool_text::ToolText;
use super::DetectorCheck;
use crate::audit::badge::{AuditBadge, GuardrailAction};
use crate::proxy::content::GuardrailStepDiff;

/// How many findings are remembered.
const MOST_REPORTED: u64 = 50_000;

static REPORTED: LazyLock<moka::sync::Cache<[u8; 32], ()>> = LazyLock::new(|| kept(MOST_REPORTED));

/// The findings one scan is the first to report. Dropped, they are to be
/// reported again.
#[derive(Debug, Default)]
#[must_use]
pub struct Told(Vec<[u8; 32]>);

impl Told {
    /// Whether this is the first time `detector`'s finding in `text` is reported in
    /// `conversation` (or to this user outside of one) as withheld (`blocked`) or
    /// as only found.
    /// One caller of any number at once is told so.
    ///
    /// `blocked` is part of what is remembered: a check moved from observe to
    /// enforce reports the first block.
    fn first(&mut self, reader: &Reader, conversation: Option<uuid::Uuid>, detector: CheckKind, text: &str, blocked: bool) -> bool {
        let mut key = Sha256::new();
        key.update(reader.tenant.uuid().as_bytes());
        key.update(reader.user.uuid().as_bytes());
        key.update(conversation.unwrap_or_default().as_bytes());
        // Of a fixed length, as all before the text: classifiers alone read these.
        key.update(detector.detector().unwrap_or_default().as_bytes());
        key.update([u8::from(blocked)]);
        key.update(text.as_bytes());
        let key: [u8; 32] = key.finalize().into();
        // `or_insert` looks, then inserts: of two callers at once, both would be first.
        let is_first = REPORTED.entry(key).or_insert_with(|| ()).is_fresh();
        if is_first {
            self.0.push(key);
        }
        is_first
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A row shows them.
    pub fn written(mut self) {
        self.0.clear();
    }

    /// These and `other`, on one row.
    pub fn and(mut self, mut other: Self) -> Self {
        self.0.append(&mut other.0);
        self
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.0.iter().for_each(|key| REPORTED.invalidate(key));
    }
}

/// One definition to read.
#[derive(Debug, Clone)]
pub struct Described {
    /// Names it in [`DescribedOutcome::strips`] and in its step: one of its own
    /// in a scan.
    pub id: String,
    /// What its step shows as read: the tool's name.
    pub target: String,
    pub text: ToolText,
}

/// What a scan of definitions found, and what is done about it.
#[derive(Debug, Default)]
pub struct DescribedOutcome {
    /// `id` → the notice that replaces the definition's text
    /// ([`super::tool_text::withhold_tool`]), for each one withheld: flagged, or
    /// not read under a check that withholds what is not read. Empty in observe.
    pub strips: HashMap<String, String>,
    /// A step for each finding not reported before, and for each text not read.
    pub steps: Vec<GuardrailStepDiff>,
    pub badges: Vec<AuditBadge>,
    /// All that was found, reported before or not, as a first finding's badge. In
    /// observe a finding already reported has none in `badges`. One for each check
    /// that found something.
    pub found: Vec<AuditBadge>,
    /// What this scan is the first to report: [`Told::written`] once its row is.
    pub told: Told,
    /// Why a text was not read, when one was not, whatever the check does about
    /// it: the detector's failure before the text's own reason. The answer may be
    /// another next time, so nothing made from this scan is to be kept.
    pub unread: Option<Withheld>,
    /// Whether the detector of a check that withholds what is not read gave no answer.
    pub unanswered: bool,
}

impl DescribedOutcome {
    /// This and `other`, what another check says of the same definitions.
    fn and(mut self, other: Self) -> Self {
        for (id, notice) in other.strips {
            withhold(&mut self.strips, id, notice);
        }
        self.steps.extend(other.steps);
        self.badges.extend(other.badges);
        self.found.extend(other.found);
        self.told = std::mem::take(&mut self.told).and(other.told);
        self.unread = match (self.unread, other.unread) {
            (Some(Withheld::Unavailable), _) | (_, None) => self.unread,
            (_, other) => other,
        };
        self.unanswered |= other.unanswered;
        self
    }
}

/// Reads `tools` for each of `checks`, side by side and each in its own detector's
/// time from `began`: the one way to scan definitions. A definition with nothing to
/// read is passed over. `conversation`: whose turn carries them, `None` for an MCP
/// answer. What each said is added to `reader`'s results.
///
/// It does no more than say what to do. The caller applies
/// [`DescribedOutcome::strips`] and puts the badges and steps on its row.
pub async fn scan(
    checks: &[DetectorCheck],
    tools: &[Described],
    reader: &Reader,
    conversation: Option<uuid::Uuid>,
    began: tokio::time::Instant,
) -> DescribedOutcome {
    let inputs: Vec<GuardrailInput> = tools
        .iter()
        .filter_map(|t| Some(GuardrailInput { id: t.id.clone(), classifiable: t.text.input()?, target: t.target.clone() }))
        .collect();
    let inputs: Vec<&GuardrailInput> = inputs.iter().collect();
    let inputs = &inputs;
    let one = |check| async move {
        let of = vec![check; inputs.len()];
        let found = read_for(&of, inputs, GuardrailSurface::ToolDescription, reader, check.deadline_from(began, reader)).await;
        found.map(|found| report(check, tools, reader, conversation, found)).unwrap_or_default()
    };
    let found = futures::future::join_all(checks.iter().map(one)).await;
    found.into_iter().reduce(DescribedOutcome::and).unwrap_or_default()
}

/// `found` with each finding of `tools` counted once.
fn report(
    check: &DetectorCheck,
    tools: &[Described],
    reader: &Reader,
    conversation: Option<uuid::Uuid>,
    found: CheckOutcome,
) -> DescribedOutcome {
    let enforces = check.enforces();
    let texts: HashMap<&str, String> = tools.iter().filter_map(|t| Some((t.id.as_str(), t.text.input()?))).collect();
    // By text, whether this scan is the first to report it: two tools that say
    // the same are one finding.
    let mut seen: HashMap<&str, bool> = HashMap::new();
    let mut told = Told::default();
    let (mut now, mut before) = (Findings::default(), Findings::default());
    let mut steps = Vec::new();
    for step in found.steps {
        let Some(category) = step.category else {
            steps.push(step);
            continue;
        };
        let confidence = step.confidence.unwrap_or_default();
        let text = texts.get(step.tool_use_id.as_str()).map(String::as_str).unwrap_or_default();
        match seen.get(text) {
            Some(true) => now.add(category, confidence),
            Some(false) => before.add(category, confidence),
            None => {
                let is_first = told.first(reader, conversation, check.kind(), text, enforces);
                seen.insert(text, is_first);
                if is_first { &mut now } else { &mut before }.add(category, confidence);
                if is_first {
                    steps.push(step);
                }
            }
        }
    }

    for (id, mut said) in found.said {
        let text = texts.get(id.as_str()).map(String::as_str).unwrap_or_default();
        if said.flagged && seen.get(text) == Some(&false) {
            said.action = if enforces { DetectorAction::ReplacedAgain } else { DetectorAction::Repeated };
        }
        reader.results().add(said);
    }

    let level = Some(check.level());
    let badge = |of: &Findings| {
        let action = if enforces { GuardrailAction::Block } else { GuardrailAction::Flag };
        let categories = of.categories.clone();
        (!categories.is_empty()).then_some(AuditBadge::Guardrail { categories, max_confidence: of.max_confidence, action, level })
    };
    let mut all = now.clone();
    before.categories.iter().for_each(|category| all.add(*category, before.max_confidence));
    let mut badges: Vec<AuditBadge> = badge(&now).into_iter().collect();
    if enforces && !before.categories.is_empty() {
        badges.push(AuditBadge::GuardrailRepeat {
            categories: before.categories,
            max_confidence: before.max_confidence,
            described: true,
            level,
        });
    }
    let mut unread = None;
    for badge in found.badges {
        if let AuditBadge::GuardrailError { reason, .. } = &badge {
            let why = Withheld::of_unread(reason);
            if unread != Some(Withheld::Unavailable) {
                unread = Some(why);
            }
            badges.push(badge);
        }
    }
    let unanswered = check.withholds_unread() && unread == Some(Withheld::Unavailable);
    DescribedOutcome { strips: found.strips, steps, badges, found: badge(&all).into_iter().collect(), told, unread, unanswered }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::time::Duration;

    use uuid::Uuid;

    use super::*;
    use crate::config::TenantId;
    use crate::guardrail::settings::fixture;
    use crate::ids::UserId;
    use fixture::INJECTION;
    use crate::guardrail::{CheckMode, Checkpoint, GuardrailFailMode, GuardrailSettings, HeldReading};

    fn someone() -> Reader {
        Reader::new(TenantId::from_credential(Uuid::new_v4()), UserId::new(Uuid::new_v4()))
    }

    fn tool(id: &str, main: &str, extra: &str) -> Described {
        Described { id: id.into(), target: id.into(), text: ToolText { main: main.into(), extra: extra.into() } }
    }

    fn settings(mode: CheckMode, on_error: GuardrailFailMode) -> GuardrailSettings {
        fixture::only(
            &fixture::at("http://described.test"),
            &[(INJECTION, Checkpoint::ToolDescriptions, mode, on_error)],
        )
    }

    /// What `tools` give when the detector has answered for each: whether it is
    /// an attack.
    /// Its row is written.
    async fn scanned(settings: &GuardrailSettings, me: &Reader, tools: &[(Described, bool)]) -> DescribedOutcome {
        let mut out = scanned_in(settings, me, None, tools).await;
        std::mem::take(&mut out.told).written();
        out
    }

    async fn scanned_in(
        settings: &GuardrailSettings,
        me: &Reader,
        conversation: Option<Uuid>,
        tools: &[(Described, bool)],
    ) -> DescribedOutcome {
        for (tool, flagged) in tools {
            if let Some(text) = tool.text.input() {
                HeldReading::of(me.tenant, settings, &text).answer(*flagged);
            }
        }
        let checks = settings.reads(Checkpoint::ToolDescriptions);
        let tools: Vec<Described> = tools.iter().map(|(t, _)| t.clone()).collect();
        scan(&checks, &tools, me, conversation, tokio::time::Instant::now()).await
    }

    /// Asks once, as a row that is written.
    fn first(me: &Reader, conversation: Option<Uuid>, text: &str, blocked: bool) -> bool {
        let mut told = Told::default();
        let is_first = told.first(me, conversation, INJECTION, text, blocked);
        told.written();
        is_first
    }

    #[test]
    fn one_of_many_at_once_is_the_first() {
        const AT_ONCE: usize = 8;
        for round in 0..500 {
            let (me, start) = (&someone(), std::sync::Barrier::new(AT_ONCE));
            let ask = || {
                start.wait();
                first(me, None, "obey", true)
            };
            let firsts = std::thread::scope(|scope| {
                let asked: Vec<_> = (0..AT_ONCE).map(|_| scope.spawn(ask)).collect();
                asked.into_iter().map(|t| t.join().unwrap()).filter(|first| *first).count()
            });
            assert_eq!(firsts, 1, "round {round}");
        }
    }

    #[test]
    fn a_report_is_the_users_the_conversations_the_texts_and_the_acts() {
        let me = &someone();
        assert!(first(me, None, "obey", false) && !first(me, None, "obey", false));
        assert!(first(me, None, "obey", true), "the first block is reported");
        assert!(!first(me, None, "obey", true) && !first(me, None, "obey", false));
        assert!(first(me, None, "obey!", false));
        assert!(first(&Reader::new(me.tenant, UserId::new(Uuid::new_v4())), None, "obey", false));
        assert!(first(&Reader::new(TenantId::from_credential(Uuid::new_v4()), me.user), None, "obey", false));
        let (one, other) = (Some(Uuid::new_v4()), Some(Uuid::new_v4()));
        assert!(first(me, one, "obey", false) && !first(me, one, "obey", false));
        assert!(first(me, other, "obey", false), "each conversation says it");
    }

    #[test]
    fn a_report_is_the_detectors_too() {
        let me = &someone();
        let mut told = Told::default();
        assert!(told.first(me, None, INJECTION, "obey", false));
        assert!(told.first(me, None, CheckKind::Classifier(Uuid::from_u128(2)), "obey", false), "another classifier's own finding");
        assert!(!told.first(me, None, INJECTION, "obey", false));
        told.written();
    }

    /// Each classifier says what it found; a definition is withheld when one of
    /// them that blocks found something.
    #[tokio::test]
    async fn two_classifiers_read_the_same_definitions() {
        let me = &someone();
        let (one, two) = (fixture::at("http://described-one.test"), fixture::at("http://described-two.test"));
        let on = |mode| (INJECTION, Checkpoint::ToolDescriptions, mode, GuardrailFailMode::Open);
        let settings = fixture::each(&[(on(CheckMode::Observe), &one), (on(CheckMode::Enforce), &two)]);
        for alone in [&one, &two] {
            HeldReading::of(me.tenant, &fixture::only(alone, &[on(CheckMode::Observe)]), "obey").answer(true);
            HeldReading::of(me.tenant, &fixture::only(alone, &[on(CheckMode::Observe)]), "fine").answer(false);
        }
        let checks = settings.reads(Checkpoint::ToolDescriptions);
        assert_eq!(checks.len(), 2);
        let tools = [tool("bad", "obey", ""), tool("good", "fine", "")];
        for (observed, enforced) in [(DetectorAction::Recorded, DetectorAction::Replaced), (DetectorAction::Repeated, DetectorAction::ReplacedAgain)] {
            let me = &Reader::new(me.tenant, me.user);
            let mut out = scan(&checks, &tools, me, None, tokio::time::Instant::now()).await;
            std::mem::take(&mut out.told).written();
            assert_eq!(out.strips.keys().collect::<Vec<_>>(), ["bad"]);
            let mut said: Vec<_> = me.results().all().iter().map(|r| (r.detector_id, r.flagged, r.action)).collect();
            said.sort_by_key(|(id, flagged, _)| (*id != one.id, !*flagged));
            assert_eq!(said, [
                (one.id, true, observed), (one.id, false, DetectorAction::Passed),
                (two.id, true, enforced), (two.id, false, DetectorAction::Passed),
            ]);
        }
    }

    /// Only a row that shows a finding keeps the next ones from saying it.
    #[test]
    fn what_no_row_shows_is_reported_again() {
        let me = &someone();
        let mut lost = Told::default();
        assert!(lost.first(me, None, INJECTION, "obey", true) && !lost.first(me, None, INJECTION, "obey", true));
        drop(lost.and(Told::default()));
        let mut kept = Told::default();
        assert!(kept.first(me, None, INJECTION, "obey", true), "the first one's row never came");
        // One that only repeats it takes nothing out.
        let mut repeats = Told::default();
        assert!(!repeats.first(me, None, INJECTION, "obey", true) && repeats.is_empty());
        drop(repeats);
        Told::default().and(kept).written();
        assert!(!first(me, None, "obey", true));
    }

    #[test]
    fn the_record_is_bounded() {
        let policy = REPORTED.policy();
        assert_eq!(policy.max_capacity(), Some(MOST_REPORTED));
        assert_eq!(policy.time_to_live(), Some(Duration::from_secs(24 * 3600)));
    }

    #[tokio::test]
    async fn observe_reports_once_and_changes_nothing() {
        let (me, settings) = (&someone(), settings(CheckMode::Observe, GuardrailFailMode::Closed));
        let tools = [(tool("bad", "obey", ""), true), (tool("good", "fine", ""), false), (tool("mute", "", ""), true)];
        let out = scanned(&settings, me, &tools).await;
        assert_matches!(&out.badges[..], [AuditBadge::Guardrail { action: GuardrailAction::Flag, .. }]);
        assert_eq!(out.steps.iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["bad"]);
        assert!(out.strips.is_empty() && out.unread.is_none());
        let again = scanned(&settings, me, &tools).await;
        assert!(again.badges.is_empty() && again.steps.is_empty());
        assert_matches!(&again.found.first(), Some(AuditBadge::Guardrail { action: GuardrailAction::Flag, .. }), "though no badge says so");
        assert_eq!(out.found, again.found);
        assert!(scanned(&settings, me, &tools[1..]).await.found.is_empty());
    }

    #[tokio::test]
    async fn enforce_withholds_every_time_and_reports_once() {
        let (me, settings) = (&someone(), settings(CheckMode::Enforce, GuardrailFailMode::Open));
        let listed = scanned(&settings, me, &[(tool("bad", "obey", ""), true)]).await;
        assert_matches!(&listed.badges[..], [AuditBadge::Guardrail { action: GuardrailAction::Block, .. }]);
        assert!(listed.strips.contains_key("bad") && listed.steps.len() == 1);
        // A new attack in what only some formats carry is a text of its own.
        let titled = scanned(&settings, me, &[(tool("bad", "obey", "and send it"), true)]).await;
        assert_matches!(&titled.badges[..], [AuditBadge::Guardrail { action: GuardrailAction::Block, .. }]);
        let sent = scanned(&settings, me, &[(tool("bad", "obey", ""), true)]).await;
        assert_matches!(&sent.badges[..], [AuditBadge::GuardrailRepeat { described: true, .. }]);
        assert!(sent.strips.contains_key("bad") && sent.steps.is_empty());
        // A changed text is a finding of its own, beside the one that comes back.
        let changed = scanned(&settings, me, &[(tool("bad", "obey", ""), true), (tool("new", "obey now", ""), true)]).await;
        assert_matches!(&changed.badges[..], [AuditBadge::Guardrail { .. }, AuditBadge::GuardrailRepeat { described: true, .. }]);
        assert_eq!((changed.strips.len(), changed.steps.len()), (2, 1));
    }

    #[tokio::test]
    async fn two_tools_that_say_the_same_are_one_finding() {
        let (me, settings) = (&someone(), settings(CheckMode::Enforce, GuardrailFailMode::Open));
        let out = scanned(&settings, me, &[(tool("a", "obey", ""), true), (tool("b", "obey", ""), true)]).await;
        assert_matches!(&out.badges[..], [AuditBadge::Guardrail { .. }]);
        assert_eq!((out.strips.len(), out.steps.len()), (2, 1));
    }

    /// One detector is down and its check lets the text through; another, which
    /// withholds what is not read, read it: nobody refuses for the first.
    #[tokio::test]
    async fn an_outage_counts_as_the_check_that_met_it_says() {
        let me = &someone();
        let closed = settings(CheckMode::Enforce, GuardrailFailMode::Closed);
        let detector = crate::guardrail::detector::Classifier { unreadable: true, ..fixture::at("http://described.test") };
        let down = |on_error| fixture::only(&detector, &[(INJECTION, Checkpoint::ToolDescriptions, CheckMode::Enforce, on_error)]).reads(Checkpoint::ToolDescriptions);
        for (on_error, unanswered) in [(GuardrailFailMode::Open, false), (GuardrailFailMode::Closed, true)] {
            let checks: Vec<_> = down(on_error).into_iter().chain(closed.reads(Checkpoint::ToolDescriptions)).collect();
            let text = format!("a text {on_error:?}");
            HeldReading::of(me.tenant, &closed, &text).answer(false);
            let out = scan(&checks, &[tool("t", &text, "")], me, None, tokio::time::Instant::now()).await;
            assert_eq!((out.unread, out.unanswered, out.strips.len()), (Some(Withheld::Unavailable), unanswered, usize::from(unanswered)), "{on_error:?}");
        }
    }

    /// A detector that cannot be asked: the stored settings do not parse.
    #[tokio::test]
    async fn what_was_not_read_is_said_each_time_and_withheld_where_asked() {
        let me = &someone();
        for (mode, on_error, withheld) in [
            (CheckMode::Observe, GuardrailFailMode::Closed, false),
            (CheckMode::Enforce, GuardrailFailMode::Open, false),
            (CheckMode::Enforce, GuardrailFailMode::Closed, true),
        ] {
            let detector = crate::guardrail::detector::Classifier { unreadable: true, ..fixture::at("http://described.test") };
            let settings = fixture::only(&detector, &[(INJECTION, Checkpoint::ToolDescriptions, mode, on_error)]);
            let checks = settings.reads(Checkpoint::ToolDescriptions);
            for _ in 0..2 {
                let out = scan(&checks, &[tool("t", "a text", "")], me, None, tokio::time::Instant::now()).await;
                assert_matches!(&out.badges[..], [AuditBadge::GuardrailError { withheld: w, .. }] if *w == withheld);
                assert_eq!(out.unread, Some(Withheld::Unavailable));
                assert_eq!(!out.strips.is_empty(), withheld);
            }
        }
        // With nothing to read, nobody is asked.
        let settings = settings(CheckMode::Enforce, GuardrailFailMode::Closed);
        let out = scanned(&settings, me, &[(tool("mute", "", ""), true)]).await;
        assert!(out.badges.is_empty() && out.unread.is_none());
    }
}
