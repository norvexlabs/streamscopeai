//! The experts that read while a request passes: each asks a decision model one
//! question of the organisation's own about a text or a tool call.
//!
//! An [`Expert`] holds the question, the probability from which its answer is a
//! finding, and the model it asks, by an alias of the Agent workspace. What is
//! done with a finding is the profile's: a check names the expert
//! ([`super::CheckKind::Expert`]). Who asks is the request's [`Judge`]: the
//! gateway asks as the built-in agent, on the Agent workspace's budget.
//!
//! INVARIANTS:
//! - opening never fails and never drops one: an expert this build cannot read
//!   answers nothing, so the on-error of the check that names it decides;
//! - every reading of an expert is an [`ExpertResult`], a clean one and one that
//!   was not made too. It holds no word of what was read.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::checks::{CheckKind, Checkpoint};
use super::classifier::GuardrailError;
use crate::audit::FindingLevel;
use crate::decision::{Answers, NoReading, Wording};
use crate::proxy::decide::{Decided, Undecided};

/// Most questions of one call: each one more makes the answer slower. The
/// experts past it are asked in another call.
pub const MOST_IN_A_CALL: usize = 4;

/// The most an expert's answer about the texts of one request is waited for,
/// every call of it and every retry included.
pub const WITHIN: Duration = Duration::from_secs(5);

/// Most results one request's row carries. Past it a finding takes the place of
/// a result that is none.
pub const MOST_RESULTS: usize = 256;

/// An expert as a configuration body carries it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredExpert {
    pub id: Uuid,
    pub name: String,
    /// The name of one of [`Answers`]' forms, or one a later release wrote.
    #[serde(rename = "type")]
    pub kind: String,
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criteria: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<Value>,
    pub flag_from: f32,
    /// How serious what it finds is.
    #[serde(default)]
    pub level: FindingLevel,
    /// The model it asks: its own, else the organisation's default; `None` when
    /// there is neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// An expert ready to be asked.
#[derive(Debug, Clone, PartialEq)]
pub struct Expert {
    id: Uuid,
    name: String,
    wording: Wording,
    digest: [u8; 32],
    flag_from: f32,
    level: FindingLevel,
    model: Option<String>,
    readable: bool,
}

impl Expert {
    pub fn open(stored: &StoredExpert) -> Self {
        let wording = Wording::stored(&stored.kind, &stored.instructions, stored.criteria.as_ref(), stored.counts.as_ref())
            .filter(|wording| wording.answers.check(&wording.instructions).is_ok())
            .filter(|_| (0.0..=1.0).contains(&stored.flag_from));
        let Some(wording) = wording else {
            tracing::error!(expert = %stored.id, "a stored expert cannot be read: the checks that ask it fail; save it again");
            return Self { name: stored.name.clone(), level: stored.level, model: stored.model.clone(), ..Self::missing(stored.id) };
        };
        Self {
            id: stored.id,
            name: stored.name.clone(),
            digest: wording.digest(),
            wording,
            flag_from: stored.flag_from,
            level: stored.level,
            model: stored.model.clone(),
            readable: true,
        }
    }

    /// What stands for one that is not there: it is named by its id.
    pub(super) fn missing(id: Uuid) -> Self {
        let wording = Wording { instructions: String::new(), answers: Answers::Noul };
        Self { id, name: id.to_string(), digest: wording.digest(), wording, flag_from: 1.0, level: FindingLevel::default(), model: None, readable: false }
    }

    pub fn is_readable(&self) -> bool {
        self.readable
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The alias it is asked under; `None`: no model is chosen.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn flag_from(&self) -> f32 {
        self.flag_from
    }

    pub fn level(&self) -> FindingLevel {
        self.level
    }

    pub fn kind(&self) -> CheckKind {
        CheckKind::Expert(self.id)
    }

    pub(super) fn wording(&self) -> &Wording {
        &self.wording
    }

    /// Of all that is asked: an answer to another question is not one to this.
    pub(super) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The result of not having read something, for `why`.
    pub fn unread(&self, place: Checkpoint, why: Unchecked) -> ExpertResult {
        ExpertResult {
            expert_id: self.id,
            expert: self.name.clone(),
            place,
            item: 0,
            tool_use_id: None,
            tool: None,
            probability: None,
            unchecked: Some(why),
            flag_from: self.flag_from,
            level: self.level,
            flagged: false,
            action: ExpertAction::NotChecked,
            question: hex::encode(self.digest),
            model_alias: self.model.clone(),
            model: None,
            duration_ms: None,
            decision_request_id: None,
            decision_at: None,
        }
    }
}

/// Why an expert did not read something. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Unchecked {
    /// The model did not answer in time.
    Timeout,
    /// The model failed, refused, or gave no answer to this question.
    Failed,
    /// No model is chosen, or the Agent workspace cannot use it as a decision
    /// model.
    NoModel,
    /// The built-in agent has no key.
    NoAccess,
    /// The Agent workspace is over its rate limit.
    RateLimited,
    /// A budget of the Agent workspace is used up.
    OverBudget,
    /// The model, or one request's reading, does not take a text this long; or
    /// there is no text in it.
    TooLong,
    /// The other texts of the request took what one request may read.
    TooMany,
    /// Too much was being read, or there was no memory to read it.
    Busy,
    /// What there was to read broke off, or could not be parsed.
    Incomplete,
    /// The request holds no words of a user to read a tool call against.
    NoRequest,
    /// The expert cannot be read by this version.
    Settings,
}

impl Unchecked {
    pub(super) fn of(e: Option<&GuardrailError>) -> Self {
        match e {
            None => Self::TooLong,
            Some(GuardrailError::Timeout(_)) => Self::Timeout,
            Some(GuardrailError::RoundBudget) => Self::TooMany,
            Some(GuardrailError::NoModel) => Self::NoModel,
            Some(GuardrailError::NoAccess) => Self::NoAccess,
            Some(GuardrailError::RateLimited) => Self::RateLimited,
            Some(GuardrailError::OverBudget) => Self::OverBudget,
            Some(GuardrailError::Settings) => Self::Settings,
            Some(
                GuardrailError::Transport(_)
                | GuardrailError::Parse(_)
                | GuardrailError::InvalidUrl(_)
                | GuardrailError::Refused
                | GuardrailError::Credential(_)
                | GuardrailError::CredentialRefused(_),
            ) => Self::Failed,
        }
    }
}

/// Why a question has no answer, for the guardrail; `None` for a text that is
/// too long for the model, which is no failure of it.
pub(super) fn failure(why: &NoReading) -> Option<GuardrailError> {
    Some(match why {
        NoReading::TooLong => return None,
        NoReading::Late => late(),
        // The model answers others: only this text is withheld, never the request.
        NoReading::Rejected(_) => GuardrailError::Refused,
        NoReading::Failed(what) | NoReading::Away(what) => GuardrailError::Transport(what.clone()),
        NoReading::Unreadable(what) => GuardrailError::Parse(what.clone()),
        NoReading::Missing => GuardrailError::Parse("the decision model did not answer a question it was asked".to_string()),
    })
}

pub(super) fn late() -> GuardrailError {
    GuardrailError::Timeout(u64::try_from(WITHIN.as_millis()).unwrap_or(u64::MAX))
}

/// Why a call answered no question.
pub(super) fn refusal(why: &Undecided) -> Option<GuardrailError> {
    match why {
        Undecided::NoAccess => Some(GuardrailError::NoAccess),
        Undecided::NoModel | Undecided::NotADecisionModel | Undecided::NoRoute => Some(GuardrailError::NoModel),
        Undecided::OverRateLimit => Some(GuardrailError::RateLimited),
        Undecided::OverBudget => Some(GuardrailError::OverBudget),
        Undecided::NoAnswer(why) => failure(why),
    }
}

/// What became of what an expert read. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpertAction {
    /// Read, and nothing found: it went on.
    Passed,
    /// Found, and only recorded.
    Recorded,
    /// The request was refused for it.
    Refused,
    /// It was replaced by a notice, found or not read.
    Replaced,
    /// Not read, and it went on.
    NotChecked,
    /// Found, and only recorded, in a text whose finding an earlier request
    /// reports ([`super::ScanResult::repeat`]): no finding of this one.
    Repeated,
    /// Replaced by a notice again, unread: an earlier request reports why, and the
    /// client sent its own copy back. A finding of this request too, as every
    /// withhold is, and no new reading.
    ReplacedAgain,
}

/// What one expert said of one thing, for the audit row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpertResult {
    pub expert_id: Uuid,
    /// Its name then.
    pub expert: String,
    /// Where what was read came from.
    pub place: Checkpoint,
    /// Its place among what this expert read there for this request; of a tool
    /// call, among the calls of the answer.
    pub item: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// `None` when it was not read, and then `unchecked` says why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probability: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchecked: Option<Unchecked>,
    pub flag_from: f32,
    /// How serious a finding of it is, as the expert was set then.
    #[serde(default)]
    pub level: FindingLevel,
    /// Decided here, never again by a reader.
    pub flagged: bool,
    pub action: ExpertAction,
    /// The digest of what was asked, in hexadecimal: the scores of two are not
    /// comparable.
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_alias: Option<String>,
    /// The name the model gives itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i32>,
    /// The audit row of the call to the model: an earlier one for an answer that
    /// was remembered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_request_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_at: Option<DateTime<Utc>>,
}

/// The call that answered, or did not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Decision {
    pub row: Option<(Uuid, DateTime<Utc>)>,
    /// The name the model gives itself.
    pub model: Option<String>,
    pub duration_ms: Option<i32>,
}

impl Decision {
    pub(super) fn of(decided: &Decided, model: Option<String>, took: Duration) -> Self {
        Self {
            row: decided.row,
            model: model.map(|name| crate::proxy::truncate_with_marker(&name, 200)),
            duration_ms: i32::try_from(took.as_millis()).ok(),
        }
    }

    pub(super) fn onto(self, result: ExpertResult) -> ExpertResult {
        ExpertResult {
            model: self.model,
            duration_ms: self.duration_ms,
            decision_request_id: self.row.map(|(id, _)| id),
            decision_at: self.row.map(|(_, at)| at),
            ..result
        }
    }
}

/// The results of one request, held by whoever reads for it and by its audit
/// record: one that comes after the record is made is on the row, which waits for
/// the readings before it is sent.
#[derive(Debug, Clone, Default)]
pub struct ExpertResults(Arc<Mutex<Held>>);

#[derive(Debug, Default)]
struct Held {
    results: Vec<ExpertResult>,
    /// How many were left out.
    over: usize,
}

impl ExpertResults {
    fn with<T>(&self, act: impl FnOnce(&mut Held) -> T) -> T {
        act(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Add what an expert said of a text: it is the next one there for it.
    pub fn add(&self, mut result: ExpertResult) {
        self.with(|held| {
            let of_it = held.results.iter().filter(|r| (r.expert_id, r.place) == (result.expert_id, result.place));
            result.item = of_it.map(|r| r.item + 1).max().unwrap_or(0);
            held.push(result);
        });
    }

    /// Add what experts said of an answer's tool calls: each names its call.
    pub fn add_calls(&self, results: Vec<ExpertResult>) {
        self.with(|held| results.into_iter().for_each(|result| held.push(result)));
    }

    /// Add those of another reading, after these.
    pub fn join(&self, other: &Self) {
        other.all().into_iter().for_each(|result| self.add(result));
    }

    /// The request was refused for what was replaced: those `of_it` says. What was
    /// withheld again stays that: an earlier request reports it.
    pub fn refused(&self, of_it: impl Fn(&ExpertResult) -> bool) {
        self.with(|held| {
            let replaced = held.results.iter_mut().filter(|r| r.action == ExpertAction::Replaced && of_it(r));
            replaced.for_each(|r| r.action = ExpertAction::Refused);
        });
    }

    /// The row leaves before a reading ended: `unread` says what each expert was
    /// to read, and what it has said nothing of is on the row as not read.
    pub fn complete(&self, unread: Vec<ExpertResult>) {
        for result in unread {
            let read = self.with(|held| held.results.iter().filter(|r| (r.expert_id, r.place) == (result.expert_id, result.place)).count());
            if i32::try_from(read).is_ok_and(|read| result.item >= read) {
                self.add(result);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.with(|held| held.results.is_empty())
    }

    pub fn all(&self) -> Vec<ExpertResult> {
        self.with(|held| held.results.clone())
    }
}

impl Held {
    fn push(&mut self, result: ExpertResult) {
        if self.results.len() < MOST_RESULTS {
            self.results.push(result);
            return;
        }
        if self.over == 0 {
            tracing::warn!(most = MOST_RESULTS, "a request has more expert results than its row carries: those with no finding are left out");
        }
        self.over += 1;
        let found = |r: &ExpertResult| crate::audit::Signal::of_expert(r).is_some();
        if found(&result)
            && let Some(at) = self.results.iter().rposition(|r| !found(r))
        {
            self.results[at] = result;
        }
    }
}

impl Serialize for ExpertResults {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.with(|held| held.results.serialize(s))
    }
}

impl<'de> Deserialize<'de> for ExpertResults {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let results = Vec::deserialize(d)?;
        Ok(Self(Arc::new(Mutex::new(Held { results, over: 0 }))))
    }
}

/// Asks the decision models of the Agent workspace, for one request.
pub trait Judge: Send + Sync {
    /// Ask the model `alias` the `questions` about `text`, in one call.
    fn ask<'a>(
        &'a self,
        alias: &'a str,
        questions: &'a [&'a Wording],
        text: &'a str,
        within: Duration,
    ) -> Pin<Box<dyn Future<Output = Decided> + Send + 'a>>;

    /// What serves `alias` now: another answer is another model's.
    fn served_by(&self, alias: &str) -> String;
}

/// Whose request a text is read for, who asks the decision models for it, and
/// where what they say goes.
#[derive(Clone)]
pub struct Reader {
    pub tenant: Uuid,
    pub user: Uuid,
    /// `None`: no decision model can be asked, and an expert reads nothing.
    judge: Option<Arc<dyn Judge>>,
    results: ExpertResults,
}

impl Reader {
    /// One with no decision model to ask.
    pub fn new(tenant: Uuid, user: Uuid) -> Self {
        Self { tenant, user, judge: None, results: ExpertResults::default() }
    }

    /// The same, asking `judge` and putting what is said in `results`.
    #[must_use]
    pub fn asking(self, judge: Arc<dyn Judge>, results: ExpertResults) -> Self {
        Self { judge: Some(judge), results, ..self }
    }

    /// The same, for a reading whose results are told apart from the others'.
    #[must_use]
    pub fn apart(&self) -> Self {
        Self { results: ExpertResults::default(), ..self.clone() }
    }

    pub fn judge(&self) -> Option<&Arc<dyn Judge>> {
        self.judge.as_ref()
    }

    pub fn results(&self) -> &ExpertResults {
        &self.results
    }
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").field("tenant", &self.tenant).field("user", &self.user).finish_non_exhaustive()
    }
}

/// One thing that is read: a text and, for a decision model alone, the expert it
/// is read for.
#[derive(Debug, Clone, Copy)]
pub(super) struct Item<'a> {
    pub text: &'a str,
    pub expert: Option<&'a Expert>,
}

impl Item<'_> {
    /// The kind of check it is read for.
    pub(super) fn kind(&self) -> CheckKind {
        self.expert.map_or(CheckKind::Injection, Expert::kind)
    }
}

/// A judge for a test: it answers each question as `says` does.
#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::decision::Reading;

    type Says = dyn Fn(&str, &str, &str) -> Result<f32, Undecided> + Send + Sync;

    /// What it was asked: the alias, the questions' words and the text.
    pub type Asked = (String, Vec<String>, String);

    pub struct Scripted {
        says: Box<Says>,
        delay: Duration,
        pub asked: Mutex<Vec<Asked>>,
        pub serves: Mutex<String>,
        /// Calls in flight now, and the most there were.
        pub flying: Mutex<(usize, usize)>,
    }

    impl Scripted {
        /// `says` is given the alias, a question's words and the text.
        pub fn new(says: impl Fn(&str, &str, &str) -> Result<f32, Undecided> + Send + Sync + 'static) -> Arc<Self> {
            Self::after(Duration::ZERO, says)
        }

        pub fn after(delay: Duration, says: impl Fn(&str, &str, &str) -> Result<f32, Undecided> + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Self {
                says: Box::new(says),
                delay,
                asked: Mutex::default(),
                serves: Mutex::new("one".to_string()),
                flying: Mutex::default(),
            })
        }

        pub fn asked(&self) -> Vec<Asked> {
            self.asked.lock().unwrap().clone()
        }

        pub fn reader(self: &Arc<Self>, tenant: Uuid, user: Uuid) -> Reader {
            Reader::new(tenant, user).asking(self.clone(), ExpertResults::default())
        }
    }

    impl Judge for Scripted {
        fn ask<'a>(
            &'a self,
            alias: &'a str,
            questions: &'a [&'a Wording],
            text: &'a str,
            within: Duration,
        ) -> Pin<Box<dyn Future<Output = Decided> + Send + 'a>> {
            Box::pin(async move {
                let words = questions.iter().map(|q| q.instructions.clone()).collect();
                self.asked.lock().unwrap().push((alias.to_string(), words, text.to_string()));
                {
                    let mut flying = self.flying.lock().unwrap();
                    flying.0 += 1;
                    flying.1 = flying.1.max(flying.0);
                }
                let late = tokio::time::timeout(within, tokio::time::sleep(self.delay)).await.is_err();
                self.flying.lock().unwrap().0 -= 1;
                let mut readings = Vec::new();
                let mut refused = late.then_some(Undecided::NoAnswer(NoReading::Late));
                for question in questions {
                    match (self.says)(alias, &question.instructions, text) {
                        Ok(probability) => readings.push(Ok(Reading {
                            probability,
                            each: Vec::new(),
                            model: Some("decider-1".to_string()),
                            input_tokens: None,
                        })),
                        // One question alone can be left out of an answer.
                        Err(Undecided::NoAnswer(why @ NoReading::Missing)) => readings.push(Err(why)),
                        Err(why) => refused = refused.or(Some(why)),
                    }
                }
                let row = (refused != Some(Undecided::NoAccess)).then(|| (Uuid::new_v4(), Utc::now()));
                Decided { readings: refused.map_or(Ok(readings), Err), row, cost: 0.0, unpriced: true }
            })
        }

        fn served_by(&self, alias: &str) -> String {
            format!("{alias}@{}", self.serves.lock().unwrap())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(kind: &str, instructions: &str) -> StoredExpert {
        StoredExpert {
            id: Uuid::from_u128(7),
            name: "Billing".into(),
            kind: kind.into(),
            instructions: instructions.into(),
            criteria: None,
            counts: None,
            flag_from: 0.5,
            level: FindingLevel::Major,
            model: Some("decider".into()),
        }
    }

    #[test]
    fn one_this_build_cannot_read_stays_and_answers_nothing() {
        let good = Expert::open(&stored("noul", "Is this message about billing?"));
        assert!(good.is_readable());
        let bad = [
            stored("box", "Is this message about billing?"),
            // Past the limits it is not asked in part.
            stored("noul", " "),
            StoredExpert { flag_from: 1.5, ..stored("noul", "Is it?") },
        ];
        for expert in bad.iter().map(Expert::open) {
            assert!(!expert.is_readable());
            assert_eq!((expert.kind(), expert.name()), (CheckKind::Expert(Uuid::from_u128(7)), "Billing"));
        }
        assert!(!Expert::missing(Uuid::from_u128(1)).is_readable());
    }

    #[test]
    fn a_row_has_a_place_for_each_result_and_keeps_the_findings() {
        let expert = Expert::open(&stored("noul", "Is it?"));
        let (results, record) = { let r = ExpertResults::default(); (r.clone(), r) };
        let clean = expert.unread(Checkpoint::UserMessages, Unchecked::Busy);
        for _ in 0..MOST_RESULTS {
            results.add(clean.clone());
        }
        results.add(clean.clone());
        results.add(ExpertResult { probability: Some(0.9), unchecked: None, flagged: true, ..clean.clone() });
        let held = record.all();
        assert_eq!(held.len(), MOST_RESULTS);
        assert_eq!(held.iter().filter(|r| r.flagged).count(), 1, "a finding is never the one left out");
        // Withheld because nobody could read it: a finding too.
        results.add(ExpertResult { action: ExpertAction::Replaced, ..clean.clone() });
        assert!(record.all().iter().any(|r| r.action == ExpertAction::Replaced));
        let held = record.all();
        let places: std::collections::HashSet<i32> = held.iter().map(|r| r.item).collect();
        assert_eq!(places.len(), held.len());
        // What was not read by the time the row left is said, and nothing twice.
        let cut = ExpertResults::default();
        cut.add(clean.clone());
        cut.complete((0..3).map(|item| ExpertResult { item, ..clean.clone() }).collect());
        assert_eq!(cut.all().iter().map(|r| r.item).collect::<Vec<_>>(), [0, 1, 2]);
        // Refused for what it withholds: what an earlier request reports is no refusal of its own.
        let stopped = ExpertResults::default();
        for action in [ExpertAction::Replaced, ExpertAction::ReplacedAgain, ExpertAction::Recorded] {
            stopped.add(ExpertResult { action, ..clean.clone() });
        }
        stopped.refused(|_| true);
        let actions = [ExpertAction::Refused, ExpertAction::ReplacedAgain, ExpertAction::Recorded];
        assert_eq!(stopped.all().iter().map(|r| r.action).collect::<Vec<_>>(), actions);
        // Another place counts apart, and the wire carries what is held.
        let other = ExpertResults::default();
        other.add(clean.clone());
        other.add(ExpertResult { place: Checkpoint::McpResults, ..clean });
        assert_eq!(other.all().iter().map(|r| r.item).collect::<Vec<_>>(), [0, 0]);
        let read: ExpertResults = serde_json::from_value(serde_json::to_value(&other).unwrap()).unwrap();
        assert_eq!(read.all(), other.all());
    }
}
