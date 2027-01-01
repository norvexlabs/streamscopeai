//! The questions that are asked while a request passes: each is one of the
//! organisation's own, put to a decision model about a text or a tool call. And
//! what every detector said of a request ([`DetectorResult`]).
//!
//! A [`Question`] holds the question, the probability from which its answer is a
//! finding, and the model it asks, by an alias of the Agent workspace. What is
//! done with a finding is the profile's: a check names the question
//! ([`super::CheckKind::Question`]). Who asks is the request's [`Judge`]: the
//! gateway asks as the built-in agent, on the Agent workspace's budget.
//!
//! INVARIANTS:
//! - opening never fails and never drops one: a question this build cannot read
//!   answers nothing, so the on-error of the check that names it decides;
//! - every reading of a question or a classifier is told by a [`DetectorResult`], a
//!   clean one and one that was not made too; personal information has one for each
//!   finding. It holds no word of what was read.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::checks::{Check, CheckKind, Checkpoint};
use super::classifier::{GuardrailCategory, GuardrailError};
use crate::audit::FindingLevel;
use crate::config::TenantId;
use crate::decision::{Answers, Decisive, NoReading, Wording};
use crate::ids::UserId;
use crate::proxy::decide::{Decided, Undecided};

/// Most questions of one call: each one more makes the answer slower. The
/// ones past it are asked in another call.
pub const MOST_IN_A_CALL: usize = 4;

/// The most a question's answer about the texts of one request is waited for,
/// every call of it and every retry included.
pub const WITHIN: Duration = Duration::from_secs(5);

/// The time of a reading nobody waits for, when its detector's own is shorter: a
/// detector's time says how long a person may wait, and a slow one reads a long text
/// in many seconds ([`Reader::unhurried`]).
pub const UNHURRIED: Duration = Duration::from_secs(30);

/// Most results one request's row carries. Past it a finding takes the place of
/// a result that is none.
pub const MOST_RESULTS: usize = 256;

/// A question as a configuration body carries it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredQuestion {
    pub id: Uuid,
    pub name: String,
    /// The name of one of [`Answers`]' forms, or one a later release wrote.
    #[serde(rename = "type")]
    pub kind: String,
    pub instructions: String,
    /// Its answers, as [`Answers::criteria`] writes them.
    pub criteria: Value,
    /// The model it asks: its own, else the guardrail's default one; `None` when
    /// there is neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// A question ready to be asked.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    id: Uuid,
    name: String,
    wording: Wording,
    digest: [u8; 32],
    model: Option<String>,
    readable: bool,
}

impl Question {
    pub fn open(stored: &StoredQuestion) -> Self {
        let wording = Wording::stored(&stored.kind, &stored.instructions, &stored.criteria)
            .filter(|wording| wording.answers.check(&wording.instructions).is_ok());
        let Some(wording) = wording else {
            tracing::error!(question = %stored.id, "a stored question cannot be read: the checks that ask it fail; save it again under Guardrail, Definitions");
            return Self { name: stored.name.clone(), model: stored.model.clone(), ..Self::missing(stored.id) };
        };
        Self {
            id: stored.id,
            name: stored.name.clone(),
            digest: wording.digest(),
            wording,
            model: stored.model.clone(),
            readable: true,
        }
    }

    /// What stands for one that is not there: it is named by its id.
    pub(super) fn missing(id: Uuid) -> Self {
        let wording = Wording { instructions: String::new(), answers: Answers::Noul { problem_from: 1.0 } };
        Self { id, name: id.to_string(), digest: wording.digest(), wording, model: None, readable: false }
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

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn kind(&self) -> CheckKind {
        CheckKind::Question(self.id)
    }

    pub fn wording(&self) -> &Wording {
        &self.wording
    }

    /// Of all that is asked: an answer to another question is not one to this.
    pub(super) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Why a detector did not read something. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Unchecked {
    /// The detector did not answer in time.
    Timeout,
    /// The detector failed, refused, or gave no answer to this question.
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
    /// The detector, or one request's reading, does not take a text this long; or
    /// there is no text in it.
    TooLong,
    /// There was more to read than one request, or one answer, has read.
    TooMany,
    /// Too much was being read, or there was no memory to read it.
    Busy,
    /// What there was to read broke off, or could not be parsed.
    Incomplete,
    /// The request holds no words of a user to read a tool call against.
    NoRequest,
    /// The detector is not there, or cannot be read by this version.
    Settings,
}

impl Unchecked {
    pub(super) fn of(e: Option<&GuardrailError>) -> Self {
        match e {
            None => Self::TooLong,
            Some(GuardrailError::Timeout(_) | GuardrailError::OutOfTime) => Self::Timeout,
            Some(GuardrailError::TooMuchText) => Self::TooMany,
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
/// `within`: the time it had.
pub(super) fn failure(why: &NoReading, within: Duration) -> Option<GuardrailError> {
    Some(match why {
        NoReading::TooLong => return None,
        NoReading::Late => late(within),
        // The model answers others: only this text is withheld, never the request.
        NoReading::Rejected(_) => GuardrailError::Refused,
        NoReading::Failed(what) | NoReading::Away(what) => GuardrailError::Transport(what.clone()),
        NoReading::Unreadable(what) => GuardrailError::Parse(what.clone()),
        NoReading::Missing => GuardrailError::Parse("the decision model did not answer a question it was asked".to_string()),
    })
}

pub(super) fn late(within: Duration) -> GuardrailError {
    GuardrailError::Timeout(u64::try_from(within.as_millis()).unwrap_or(u64::MAX))
}

/// Why a call that had `within` answered no question.
pub(super) fn refusal(why: &Undecided, within: Duration) -> Option<GuardrailError> {
    match why {
        Undecided::NoAccess => Some(GuardrailError::NoAccess),
        Undecided::NoModel | Undecided::NotADecisionModel | Undecided::NoRoute => Some(GuardrailError::NoModel),
        Undecided::OverRateLimit => Some(GuardrailError::RateLimited),
        Undecided::OverBudget => Some(GuardrailError::OverBudget),
        Undecided::NoAnswer(why) => failure(why, within),
    }
}

/// What became of what a detector read. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorAction {
    /// Read, and nothing found: it went on.
    Passed,
    /// Found, and only recorded.
    Recorded,
    /// The request was refused for it.
    Refused,
    /// It was replaced by a notice, or masked, found or not read.
    Replaced,
    /// Not read, and it went on.
    NotChecked,
    /// Found, and only recorded, in a text whose finding an earlier request
    /// reports ([`super::ScanResult::repeat`]): no finding of this one.
    Repeated,
    /// Replaced or masked again, unread: an earlier request reports why, and the
    /// client sent its own copy back. A finding of this request too, as every
    /// withhold is, and no new reading.
    ReplacedAgain,
}

/// What a [`DetectorResult`] is of. The names are stored: append only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorKind {
    Classifier,
    Question,
    Pii,
}

impl DetectorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classifier => "classifier",
            Self::Question => "question",
            Self::Pii => "pii",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        [Self::Classifier, Self::Question, Self::Pii].into_iter().find(|kind| kind.as_str() == name)
    }
}

/// The built-in search for personal information, among the detectors of a result:
/// one id in every organisation.
pub const PII_DETECTOR: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0911);

/// Its name there. No detector of an organisation may take it.
pub const PII_NAME: &str = "Personal information";

/// What one detector said of one thing, or of several it says the same of
/// ([`Self::times`]), for the audit row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectorResult {
    pub detector_id: Uuid,
    pub detector_kind: DetectorKind,
    /// Its name then.
    pub detector: String,
    /// Where what was read came from.
    pub place: Checkpoint,
    /// Its place among what this detector read there for this request; of a tool
    /// call, among the calls of the answer.
    pub item: i32,
    /// How many texts it is about.
    pub times: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_use_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// `None` when it was not read, and then `unchecked` says why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probability: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchecked: Option<Unchecked>,
    /// The answer that decided, in the question's own words; `None` for a
    /// detector that is not a question, and for a text that was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// The limit `probability` was held against; `None` when nothing was read,
    /// and for a hosted classifier, which decides by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_from: Option<f32>,
    /// What was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<GuardrailCategory>,
    /// How serious a finding is, as the profile said then.
    pub level: FindingLevel,
    /// Whether the administrators are told of a finding, as the profile said then.
    #[serde(default)]
    pub notify: bool,
    /// Decided here, never again by a reader.
    pub flagged: bool,
    pub action: DetectorAction,
    /// Of a question, the digest of what was asked, in hexadecimal: the scores of
    /// two are not comparable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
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

/// One result among those of a request.
pub type ResultKey = (Uuid, Checkpoint, i32);

impl DetectorResult {
    pub fn key(&self) -> ResultKey {
        (self.detector_id, self.place, self.item)
    }

    /// What `kind` says of something it has not read, for `why`.
    pub(crate) fn unread(kind: CheckKind, detector: String, place: Checkpoint, value: &Check, why: Unchecked) -> Self {
        let (detector_kind, detector_id) = match kind {
            CheckKind::Pii => (DetectorKind::Pii, PII_DETECTOR),
            CheckKind::Classifier(id) => (DetectorKind::Classifier, id),
            CheckKind::Question(id) => (DetectorKind::Question, id),
        };
        Self {
            detector_id,
            detector_kind,
            detector,
            place,
            item: 0,
            times: 1,
            tool_use_id: None,
            tool: None,
            probability: None,
            unchecked: Some(why),
            answer: None,
            flag_from: None,
            category: None,
            level: value.level,
            notify: value.notify,
            flagged: false,
            action: DetectorAction::NotChecked,
            question: None,
            model_alias: None,
            model: None,
            duration_ms: None,
            decision_request_id: None,
            decision_at: None,
        }
    }

    /// Whether this and `other` are told as one, the texts counted: what was
    /// withheld or masked again, and what a classifier read and has nothing new to
    /// say of. A question keeps each of its scores.
    fn is_told_with(&self, other: &Self) -> bool {
        let same = (self.detector_id, self.place, self.action) == (other.detector_id, other.place, other.action);
        same && match self.action {
            DetectorAction::ReplacedAgain => self.flagged == other.flagged,
            DetectorAction::Passed | DetectorAction::Repeated => self.detector_kind == DetectorKind::Classifier,
            DetectorAction::Recorded | DetectorAction::Refused | DetectorAction::Replaced | DetectorAction::NotChecked => false,
        }
    }
}

/// The call that answered, or did not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Decision {
    pub row: Option<(Uuid, DateTime<Utc>)>,
    /// The name the model gives itself.
    pub model: Option<String>,
    pub duration_ms: Option<i32>,
    /// What decided among the answers it gave.
    pub decisive: Option<Decisive>,
}

impl Decision {
    pub(super) fn of(decided: &Decided, model: Option<String>, took: Duration) -> Self {
        Self {
            row: decided.row,
            model: model.map(|name| crate::proxy::truncate_with_marker(&name, 200)),
            duration_ms: i32::try_from(took.as_millis()).ok(),
            decisive: None,
        }
    }

    pub(super) fn onto(self, result: DetectorResult) -> DetectorResult {
        let decisive = self.decisive.filter(|_| result.probability.is_some());
        DetectorResult {
            flag_from: decisive.as_ref().map(|d| d.problem_from),
            answer: decisive.map(|d| d.answer),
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
pub struct DetectorResults(Arc<Mutex<Held>>);

#[derive(Debug, Default)]
struct Held {
    results: Vec<DetectorResult>,
    /// How many texts each detector has said something of, by place.
    read: Vec<((Uuid, Checkpoint), i32)>,
    /// How many were left out.
    over: usize,
}

impl DetectorResults {
    fn with<T>(&self, act: impl FnOnce(&mut Held) -> T) -> T {
        act(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Add what a detector said of a text: it is the next one there for it.
    pub fn add(&self, result: DetectorResult) {
        self.add_placed(result);
    }

    /// The same; its place there, for who names it later ([`DetectorResult::key`]).
    pub fn add_placed(&self, mut result: DetectorResult) -> i32 {
        self.with(|held| {
            result.item = held.read_by(result.detector_id, result.place);
            let item = result.item;
            held.push(result);
            item
        })
    }

    /// Add what questions said of an answer's tool calls: each names its call.
    pub fn add_calls(&self, results: Vec<DetectorResult>) {
        self.with(|held| results.into_iter().for_each(|result| held.push(result)));
    }

    /// Add those of another reading, after these.
    pub fn join(&self, other: &Self) {
        other.all().into_iter().for_each(|result| self.add(result));
    }

    /// The request was refused for what was replaced: those `of_it` says. What was
    /// withheld again stays that: an earlier request reports it.
    pub fn refused(&self, of_it: impl Fn(&DetectorResult) -> bool) {
        self.with(|held| {
            let replaced = held.results.iter_mut().filter(|r| r.action == DetectorAction::Replaced && of_it(r));
            replaced.for_each(|r| r.action = DetectorAction::Refused);
        });
    }

    /// The row leaves before a reading ended: `unread` says what each detector was
    /// to read, and what it has said nothing of is on the row as not read.
    pub fn complete(&self, unread: Vec<DetectorResult>) {
        for result in unread {
            if result.item >= self.with(|held| held.read_by(result.detector_id, result.place)) {
                self.add(result);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.with(|held| held.results.is_empty())
    }

    pub fn all(&self) -> Vec<DetectorResult> {
        self.with(|held| held.results.clone())
    }
}

impl Held {
    fn read_by(&self, detector: Uuid, place: Checkpoint) -> i32 {
        self.read.iter().find(|(of, _)| *of == (detector, place)).map_or(0, |(_, texts)| *texts)
    }

    fn push(&mut self, result: DetectorResult) {
        let of = (result.detector_id, result.place);
        match self.read.iter_mut().find(|(known, _)| *known == of) {
            Some((_, texts)) => *texts += result.times,
            None => self.read.push((of, result.times)),
        }
        if let Some(told) = self.results.iter_mut().find(|r| r.is_told_with(&result)) {
            told.times += result.times;
            if told.probability < result.probability {
                told.probability = result.probability;
            }
            return;
        }
        if self.results.len() < MOST_RESULTS {
            self.results.push(result);
            return;
        }
        if self.over == 0 {
            tracing::warn!(most = MOST_RESULTS, "a request has more detector results than its row carries: those with no finding are left out");
        }
        self.over += 1;
        let found = |r: &DetectorResult| crate::audit::Signal::of_result(r).is_some();
        if found(&result)
            && let Some(at) = self.results.iter().rposition(|r| !found(r))
        {
            self.results[at] = result;
        }
    }
}

impl Serialize for DetectorResults {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.with(|held| held.results.serialize(s))
    }
}

impl<'de> Deserialize<'de> for DetectorResults {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let results = Vec::deserialize(d)?;
        Ok(Self(Arc::new(Mutex::new(Held { results, ..Held::default() }))))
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
    pub tenant: TenantId,
    pub user: UserId,
    /// `None`: no decision model can be asked, and a question reads nothing.
    judge: Option<Arc<dyn Judge>>,
    results: DetectorResults,
    pace: Pace,
}

/// Who waits for a reading, and so how long it may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pace {
    /// A person, in the detectors' own time.
    WaitedFor,
    /// Only a row, in the detectors' own time.
    Beside,
    /// Only a row, for [`UNHURRIED`] at least.
    Unhurried,
}

impl Reader {
    /// One with no decision model to ask.
    pub fn new(tenant: TenantId, user: UserId) -> Self {
        Self { tenant, user, judge: None, results: DetectorResults::default(), pace: Pace::WaitedFor }
    }

    /// The same, asking `judge` and putting what is said in `results`.
    #[must_use]
    pub fn asking(self, judge: Arc<dyn Judge>, results: DetectorResults) -> Self {
        Self { judge: Some(judge), results, ..self }
    }

    /// The same, for a reading whose results are told apart from the others'.
    #[must_use]
    pub fn apart(&self) -> Self {
        Self { results: DetectorResults::default(), ..self.clone() }
    }

    /// The same, for a reading that only a row waits for: each detector has at least
    /// [`UNHURRIED`]. INVARIANT: no answer, and no request on its way, waits for what
    /// this one reads, and the texts it reads are counted in a memory budget.
    #[must_use]
    pub fn unhurried(&self) -> Self {
        Self { pace: Pace::Unhurried, ..self.clone() }
    }

    /// The same, for a reading that only a row waits for, in each detector's own time.
    #[must_use]
    pub fn beside(&self) -> Self {
        Self { pace: Pace::Beside, ..self.clone() }
    }

    pub(crate) fn is_waited_for(&self) -> bool {
        self.pace == Pace::WaitedFor
    }

    pub(crate) fn is_unhurried(&self) -> bool {
        self.pace == Pace::Unhurried
    }

    /// The time of a detector whose own is `own`.
    pub(super) fn time(&self, own: Duration) -> Duration {
        if self.is_unhurried() { own.max(UNHURRIED) } else { own }
    }

    /// Whose request it is, as a key of what is held for them.
    pub(super) fn person(&self) -> (TenantId, UserId) {
        (self.tenant, self.user)
    }

    pub fn judge(&self) -> Option<&Arc<dyn Judge>> {
        self.judge.as_ref()
    }

    pub fn results(&self) -> &DetectorResults {
        &self.results
    }
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").field("tenant", &self.tenant.uuid()).field("user", &self.user).finish_non_exhaustive()
    }
}

/// One thing that is read: a text, the check it is read for and, for a decision
/// model alone, what is asked about it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Item<'a> {
    pub text: &'a str,
    pub kind: CheckKind,
    pub question: Option<&'a Question>,
}

/// A judge for a test: it answers each question as `says` does.
#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::decision::Reading;

    /// The limit of a yes/no question.
    fn limit_of(question: &Wording) -> f32 {
        match question.answers {
            Answers::Noul { problem_from } => problem_from,
            _ => 0.5,
        }
    }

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

        pub fn reader(self: &Arc<Self>, tenant: TenantId, user: UserId) -> Reader {
            Reader::new(tenant, user).asking(self.clone(), DetectorResults::default())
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
                            decisive: Decisive { answer: "yes".into(), probability, problem_from: limit_of(question) },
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

    fn stored(kind: &str, instructions: &str) -> StoredQuestion {
        StoredQuestion {
            id: Uuid::from_u128(7),
            name: "Billing".into(),
            kind: kind.into(),
            instructions: instructions.into(),
            criteria: serde_json::json!({ "problem_from": 0.5 }),
            model: Some("decider".into()),
        }
    }

    #[test]
    fn one_this_build_cannot_read_stays_and_answers_nothing() {
        let good = Question::open(&stored("noul", "Is this message about billing?"));
        assert!(good.is_readable());
        let bad = [
            stored("box", "Is this message about billing?"),
            // Past the limits it is not asked in part.
            stored("noul", " "),
            StoredQuestion { criteria: serde_json::json!({ "problem_from": 1.5 }), ..stored("noul", "Is it?") },
        ];
        for question in bad.iter().map(Question::open) {
            assert!(!question.is_readable());
            assert_eq!((question.kind(), question.name()), (CheckKind::Question(Uuid::from_u128(7)), "Billing"));
        }
        assert!(!Question::missing(Uuid::from_u128(1)).is_readable());
    }

    #[test]
    fn a_row_has_a_place_for_each_result_and_keeps_the_findings() {
        let kind = CheckKind::Question(Uuid::from_u128(7));
        let value = Check::built_in(kind, Checkpoint::UserMessages);
        let (results, record) = { let r = DetectorResults::default(); (r.clone(), r) };
        let clean = DetectorResult::unread(kind, "Billing".into(), Checkpoint::UserMessages, &value, Unchecked::Busy);
        for _ in 0..MOST_RESULTS {
            results.add(clean.clone());
        }
        results.add(clean.clone());
        results.add(DetectorResult { probability: Some(0.9), unchecked: None, flagged: true, ..clean.clone() });
        let held = record.all();
        assert_eq!(held.len(), MOST_RESULTS);
        assert_eq!(held.iter().filter(|r| r.flagged).count(), 1, "a finding is never the one left out");
        // Withheld because nobody could read it: a finding too.
        results.add(DetectorResult { action: DetectorAction::Replaced, ..clean.clone() });
        assert!(record.all().iter().any(|r| r.action == DetectorAction::Replaced));
        let held = record.all();
        let places: std::collections::HashSet<i32> = held.iter().map(|r| r.item).collect();
        assert_eq!(places.len(), held.len());
        // What was not read by the time the row left is said, and nothing twice.
        let cut = DetectorResults::default();
        cut.add(clean.clone());
        cut.complete((0..3).map(|item| DetectorResult { item, ..clean.clone() }).collect());
        assert_eq!(cut.all().iter().map(|r| r.item).collect::<Vec<_>>(), [0, 1, 2]);
        // Refused for what it withholds: what an earlier request reports is no refusal of its own.
        let stopped = DetectorResults::default();
        for action in [DetectorAction::Replaced, DetectorAction::ReplacedAgain, DetectorAction::Recorded] {
            stopped.add(DetectorResult { action, ..clean.clone() });
        }
        stopped.refused(|_| true);
        let actions = [DetectorAction::Refused, DetectorAction::ReplacedAgain, DetectorAction::Recorded];
        assert_eq!(stopped.all().iter().map(|r| r.action).collect::<Vec<_>>(), actions);
        // Many clean texts of one classifier, and a finding said again, are one row;
        // a finding is a row of its own, and so is each reading of a question.
        let many = DetectorResults::default();
        let classifier = CheckKind::Classifier(Uuid::from_u128(8));
        let read = DetectorResult { probability: Some(0.1), unchecked: None, action: DetectorAction::Passed, ..DetectorResult::unread(classifier, "One".into(), Checkpoint::UserMessages, &value, Unchecked::Busy) };
        for probability in [0.1, 0.4, 0.2] {
            many.add(DetectorResult { probability: Some(probability), ..read.clone() });
        }
        many.add(DetectorResult { flagged: true, action: DetectorAction::Recorded, probability: Some(0.95), ..read.clone() });
        for _ in 0..2 {
            many.add(DetectorResult { flagged: true, action: DetectorAction::Repeated, probability: Some(0.95), ..read.clone() });
        }
        let rows: Vec<_> = many.all().iter().map(|r| (r.action, r.times, r.probability)).collect();
        assert_eq!(rows, [(DetectorAction::Passed, 3, Some(0.4)), (DetectorAction::Recorded, 1, Some(0.95)), (DetectorAction::Repeated, 2, Some(0.95))]);
        assert_eq!(PII_DETECTOR.to_string(), "00000000-0000-4000-8000-000000000911", "the console's filter names it too");
        // Another place counts apart, and the wire carries what is held.
        let other = DetectorResults::default();
        other.add(clean.clone());
        other.add(DetectorResult { place: Checkpoint::McpResults, ..clean });
        assert_eq!(other.all().iter().map(|r| r.item).collect::<Vec<_>>(), [0, 0]);
        let read: DetectorResults = serde_json::from_value(serde_json::to_value(&other).unwrap()).unwrap();
        assert_eq!(read.all(), other.all());
    }
}
