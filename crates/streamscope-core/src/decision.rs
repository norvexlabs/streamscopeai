//! A decision model: one that answers questions about a text with
//! probabilities. What a question is ([`Wording`]), and what a call to
//! `/v1/systemone` says and answers. [`crate::proxy::decide`] makes the call.
//!
//! Several servers speak it and their answers differ, so only what they share
//! is read: a yes/no question's `noul`, and the `probabilities` of a choice or
//! of a score. `confidence` has a definition for each server, and a score's
//! mean hides a split between its ends.
//!
//! A question belongs to the organisation, whoever asks it. What an answer is
//! used for, when it counts and how many calls that may take are the caller's:
//! nothing here knows any of them.
//!
//! INVARIANT: an answer that is missing, or is no probability, is none
//! (`None`, or [`NoAnswer`]) — never 0.

use std::collections::HashSet;

use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

/// How many options a choice may have.
pub const OPTIONS: std::ops::RangeInclusive<usize> = 2..=26;

/// How many levels a score may have.
pub const LEVELS: std::ops::RangeInclusive<usize> = 2..=10;

/// Most characters of a question: its instructions, options and levels.
pub const MAX_WORDING_CHARS: usize = 2000;

/// One answer a model can choose.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChoiceOption {
    pub name: String,
    /// What the option means, for the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// This answer is a problem, from this probability: over 0, up to 1. Absent:
    /// it is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_from: Option<f32>,
}

/// One step of a scale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScoreLevel {
    pub text: String,
    /// This answer is a problem, from this probability: over 0, up to 1. Absent:
    /// it is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_from: Option<f32>,
}

/// How a question is answered, and from which probability each answer is a
/// problem. Each has its own limit: nothing is added up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answers {
    /// Yes or no; yes is the problem.
    Noul {
        /// The probability of yes from which it is one: over 0, up to 1.
        problem_from: f32,
    },
    /// One of several options.
    Choice {
        /// 2 to 26, in the order the model reads them. At least one is a problem,
        /// and at least one is not.
        options: Vec<ChoiceOption>,
    },
    /// One of several ordered levels.
    Score {
        /// 2 to 10, in order. At least one is a problem, and at least one is not.
        /// They need not be the highest.
        levels: Vec<ScoreLevel>,
    },
}

/// What `criteria` holds for a yes/no question.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct YesNo {
    problem_from: f32,
}

/// Whether a probability can be one from which an answer is a problem. No 0:
/// every text would be one.
fn is_limit(from: f32) -> bool {
    from > 0.0 && from <= 1.0
}

impl Answers {
    /// The name it is stored and sent under.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Noul { .. } => "noul",
            Self::Choice { .. } => "choice",
            Self::Score { .. } => "score",
        }
    }

    /// What is stored of it beside its kind. An array where the order is part of
    /// the question.
    pub fn criteria(&self) -> Value {
        let written = match self {
            Self::Noul { problem_from } => serde_json::to_string(&YesNo { problem_from: *problem_from }),
            Self::Choice { options } => serde_json::to_string(options),
            Self::Score { levels } => serde_json::to_string(levels),
        };
        // Through its text, so that a limit is stored as it was typed: an f32
        // widened as it is reads 0.30000001192092896 for 0.3. Texts and finite
        // numbers under string keys: nothing here can fail.
        written.ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    /// The answers stored under these two columns; `None` when they are not ones
    /// this build knows.
    pub fn stored(kind: &str, criteria: &Value) -> Option<Self> {
        match kind {
            "noul" => YesNo::deserialize(criteria).ok().map(|YesNo { problem_from }| Self::Noul { problem_from }),
            "choice" => Vec::deserialize(criteria).ok().map(|options| Self::Choice { options }),
            "score" => Vec::deserialize(criteria).ok().map(|levels| Self::Score { levels }),
            _ => None,
        }
    }

    /// Each answer as a server names it, its words, and from where it is a problem.
    fn each(&self) -> Vec<(String, &str, Option<f32>)> {
        match self {
            Self::Noul { problem_from } => vec![("yes".to_string(), "yes", Some(*problem_from))],
            Self::Choice { options } => options.iter().map(|o| (o.name.clone(), o.name.as_str(), o.problem_from)).collect(),
            Self::Score { levels } => levels.iter().enumerate().map(|(at, l)| (at.to_string(), l.text.as_str(), l.problem_from)).collect(),
        }
    }

    /// The words of the answer a server calls `name`, and from where it is a problem.
    pub fn named(&self, name: &str) -> Option<(String, Option<f32>)> {
        self.each().into_iter().find(|(wire, ..)| wire == name).map(|(_, words, from)| (words.to_string(), from))
    }

    /// Whether a model can be asked for them, as `instructions` words it.
    pub fn check(&self, instructions: &str) -> Result<(), &'static str> {
        if instructions.trim().is_empty() {
            return Err("the question has no instructions");
        }
        let each = self.each();
        if !each.iter().filter_map(|(.., from)| *from).all(is_limit) {
            return Err("problem_from must be over 0 and at most 1");
        }
        let mut chars = instructions.chars().count();
        match self {
            Self::Noul { .. } => {}
            Self::Choice { options } => {
                if !OPTIONS.contains(&options.len()) {
                    return Err("a choice has 2 to 26 options");
                }
                chars += options.iter().map(|o| o.name.chars().count() + o.description.as_ref().map_or(0, |d| d.chars().count())).sum::<usize>();
            }
            Self::Score { levels } => {
                if !LEVELS.contains(&levels.len()) {
                    return Err("a score has 2 to 10 levels");
                }
                chars += levels.iter().map(|l| l.text.chars().count()).sum::<usize>();
            }
        }
        if !matches!(self, Self::Noul { .. }) {
            let words: HashSet<&str> = each.iter().map(|(_, words, _)| words.trim()).collect();
            if words.len() != each.len() || words.contains("") {
                return Err("each answer needs a text of its own");
            }
            let problems = each.iter().filter(|(.., from)| from.is_some()).count();
            if problems == 0 || problems == each.len() {
                return Err("at least one answer must be a problem, and at least one must not");
            }
        }
        if chars > MAX_WORDING_CHARS {
            return Err("the question is longer than 2,000 characters, its answers included");
        }
        Ok(())
    }
}

/// What a model is asked, and which answers are a problem.
#[derive(Debug, Clone, PartialEq)]
pub struct Wording {
    pub instructions: String,
    pub answers: Answers,
}

impl Wording {
    /// The question of these stored parts; `None` when its form is not one this
    /// build knows.
    pub fn stored(kind: &str, instructions: &str, criteria: &Value) -> Option<Self> {
        Some(Self { instructions: instructions.to_string(), answers: Answers::stored(kind, criteria)? })
    }

    /// Of what is asked and of which answers are a problem: another wording is
    /// another question. The limits are not in it: with others, the probabilities
    /// of a text are the same.
    pub fn digest(&self) -> [u8; 32] {
        let texts = |v: Value| if v.is_null() { String::new() } else { v.to_string() };
        let (criteria, problems) = match &self.answers {
            Answers::Noul { .. } => (Value::Null, Value::Null),
            Answers::Choice { options } => (
                options.iter().map(|o| ChoiceOption { problem_from: None, ..o.clone() }).map(|o| serde_json::json!(o)).collect(),
                options.iter().filter(|o| o.problem_from.is_some()).map(|o| Value::from(o.name.as_str())).collect(),
            ),
            Answers::Score { levels } => (
                levels.iter().map(|l| Value::from(l.text.as_str())).collect(),
                levels.iter().enumerate().filter(|(_, l)| l.problem_from.is_some()).map(|(at, _)| Value::from(at)).collect(),
            ),
        };
        let mut h = Sha256::new();
        for part in [self.answers.kind().to_string(), self.instructions.clone(), texts(criteria), texts(problems)] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        h.finalize().into()
    }

    /// Of everything that decides what is said of a text: the limits too.
    pub(crate) fn decides(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.digest());
        for (.., from) in self.answers.each() {
            h.update(from.unwrap_or_default().to_le_bytes());
        }
        h.finalize().into()
    }
}

/// How far from 1 the probabilities of one answer may add up to.
const SUM_TOLERANCE: f64 = 0.02;

/// Less than this share of the model's probability on the answers it was given
/// is no answer: the rest went to other words.
const LEAST_LABEL_MASS: f64 = 0.5;

#[derive(Serialize)]
struct Body<'a> {
    /// A server that needs one refuses the call without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    state: &'a str,
    questions: Questions<'a>,
}

/// The questions of a call, each under its place in it.
struct Questions<'a>(&'a [&'a Wording]);

fn wire_id(at: usize) -> String {
    format!("q{at}")
}

impl Serialize for Questions<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (at, question) in self.0.iter().enumerate() {
            map.serialize_entry(&wire_id(at), &Worded(question))?;
        }
        map.end()
    }
}

struct Worded<'a>(&'a Wording);

impl Serialize for Worded<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", self.0.answers.kind())?;
        map.serialize_entry("instructions", &self.0.instructions)?;
        match &self.0.answers {
            Answers::Noul { .. } => {}
            Answers::Choice { options } => map.serialize_entry("criteria", &Options(options))?,
            Answers::Score { levels } => map.serialize_entry("criteria", &levels.iter().map(|l| l.text.as_str()).collect::<Vec<_>>())?,
        }
        map.end()
    }
}

/// A choice's options, an object on the wire, written in their own order: a
/// model leans toward the option that comes first.
struct Options<'a>(&'a [ChoiceOption]);

impl Serialize for Options<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for option in self.0 {
            map.serialize_entry(&option.name, &option.description)?;
        }
        map.end()
    }
}

/// The probability of each answer `question` has, by name (a yes/no question's
/// "yes" alone): from the `answer` a server gave and what it says beside it
/// (`diagnostics`); `None` when that is no answer.
fn shares(question: &Wording, answer: &Value, diagnostics: Option<&Value>) -> Option<Vec<(String, f32)>> {
    let share = |v: &Value| v.as_f64().filter(|p| (0.0..=1.0).contains(p));
    if diagnostics.and_then(|d| d.get("label_mass")).is_some_and(|mass| !mass.as_f64().is_some_and(|m| m >= LEAST_LABEL_MASS)) {
        return None;
    }
    #[expect(clippy::cast_possible_truncation)]
    let single = |p: f64| p as f32;
    if matches!(question.answers, Answers::Noul { .. }) {
        return Some(vec![("yes".to_string(), single(share(answer.get("noul")?)?))]);
    }
    // Every one the question has: one left out could be the problem.
    let given = answer.get("probabilities")?.as_object()?;
    let all: Vec<_> =
        question.answers.each().into_iter().map(|(name, ..)| share(given.get(&name)?).map(|p| (name, p))).collect::<Option<_>>()?;
    let sum: f64 = all.iter().map(|(_, p)| p).sum();
    ((sum - 1.0).abs() <= SUM_TOLERANCE).then(|| all.into_iter().map(|(name, p)| (name, single(p))).collect())
}

/// The answer that decides what is said of a text: of those that are a problem,
/// the one that comes nearest to its own limit, or goes furthest past it.
#[derive(Debug, Clone, PartialEq)]
pub struct Decisive {
    /// Its words: an option's name, a level's text, "yes".
    pub answer: String,
    pub probability: f32,
    /// The limit it is held against.
    pub problem_from: f32,
}

impl Decisive {
    /// INVARIANT: a problem is found when one answer reaches its own limit, and
    /// only then. No sum of several is ever compared.
    pub fn is_problem(&self) -> bool {
        self.probability >= self.problem_from
    }

    /// Whether this says more of a problem than `other`.
    pub fn outweighs(&self, other: &Self) -> bool {
        let weight = |d: &Self| (d.is_problem(), d.probability / d.problem_from);
        weight(self) > weight(other)
    }
}

/// What decides among the probabilities of a question's answers.
fn decisive(question: &Wording, shares: &[(String, f32)]) -> Option<Decisive> {
    let each = question.answers.each();
    let problems = each.iter().zip(shares).filter_map(|((_, words, from), (_, p))| {
        from.map(|problem_from| Decisive { answer: words.to_string(), probability: *p, problem_from })
    });
    problems.reduce(|most, next| if next.outweighs(&most) { next } else { most })
}

/// Why one question of an answered call has no probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// The server says so: with this question, the text is too long for the model.
    TooLong,
    /// Left out, or no probability.
    Missing,
}

/// What each question is answered in a whole answer: the probabilities.
type Shares = Vec<(String, f32)>;

fn answers<'a>(answer: &Value, asked: impl Iterator<Item = &'a Wording>) -> Vec<Result<Shares, Unanswered>> {
    let of = |member: &str, id: &str| answer.get(member).and_then(|m| m.get(id)).cloned();
    asked
        .enumerate()
        .map(|(at, question)| {
            let id = wire_id(at);
            let given = of("answers", &id).ok_or(Unanswered::Missing)?;
            if given.get("error").and_then(Value::as_str) == Some("max_length_exceeded") {
                return Err(Unanswered::TooLong);
            }
            shares(question, &given, of("diagnostics", &id).as_ref()).ok_or(Unanswered::Missing)
        })
        .collect()
}

/// What is sent to ask `questions` about `state`.
pub(crate) fn request_body(model: Option<&str>, state: &str, questions: &[&Wording]) -> Vec<u8> {
    // Strings under string keys: nothing here can fail to serialise.
    serde_json::to_vec(&Body { model, state, questions: Questions(questions) }).unwrap_or_default()
}

/// The answer to each of `questions` in the body a model answered with.
pub(crate) fn read_answer(body: &[u8], questions: &[&Wording]) -> Result<Vec<Result<Reading, NoReading>>, NoAnswer> {
    let answered = Answered::read(body, questions)?;
    Ok(questions.iter().enumerate().map(|(at, question)| answered.reading(at, question)).collect())
}

/// What a model answered.
pub(crate) struct Answered {
    /// The name it gives itself. It proves nothing of its weights.
    pub model: Option<String>,
    /// For each question, in order, the probability of each of its answers, or why
    /// there is none.
    shares: Vec<Result<Shares, Unanswered>>,
    /// The answer as it came.
    whole: Value,
}

/// Why a call gave no answer at all.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum NoAnswer {
    /// The text is too long for the model, and will be the next time.
    TooLong,
    /// The credential, by the status of its refusal.
    Refused(u16),
    /// This request, by the status: the server is there, and may answer another.
    Rejected(u16),
    /// The server took this request and failed on it: whether it answers another
    /// is not known. In words that quote no body.
    Failed(String),
    /// It could not be asked at all. In words that quote no body.
    Transport(String),
    /// The answer is not one of this protocol; where, never what it says.
    Unreadable(String),
}

impl Answered {
    fn read(body: &[u8], questions: &[&Wording]) -> Result<Self, NoAnswer> {
        // The place of the error only: its text may quote the answer.
        let whole: Value = serde_json::from_slice(body)
            .map_err(|e| NoAnswer::Unreadable(format!("not a decision model's answer (line {}, column {})", e.line(), e.column())))?;
        Ok(Self {
            model: whole.get("model").and_then(Value::as_str).map(str::to_string),
            shares: answers(&whole, questions.iter().copied()),
            whole,
        })
    }

    /// The answer to the question asked in place `at`.
    fn reading(&self, at: usize, question: &Wording) -> Result<Reading, NoReading> {
        let each = match self.shares.get(at) {
            Some(Ok(shares)) => shares.clone(),
            Some(Err(Unanswered::TooLong)) => return Err(NoReading::TooLong),
            Some(Err(Unanswered::Missing)) | None => return Err(NoReading::Missing),
        };
        let decisive = decisive(question, &each).ok_or(NoReading::Missing)?;
        let input_tokens = self.whole.get("usage").and_then(|u| u.get("input_tokens")).and_then(Value::as_i64).filter(|n| *n >= 0);
        Ok(Reading { decisive, each, model: self.model.clone(), input_tokens })
    }
}

/// A non-2xx answer. The body is read only to tell a text that is too long from
/// any other bad request; it is never logged or returned.
pub(crate) fn refusal(status: u16, body: &[u8]) -> NoAnswer {
    let says = |what: &str| String::from_utf8_lossy(body).contains(what);
    match status {
        401 | 403 => NoAnswer::Refused(status),
        413 => NoAnswer::TooLong,
        400 if says("max_tokens_exceeded") => NoAnswer::TooLong,
        // llama.cpp's server, for an input over its batch.
        500 if says("is too large to process") => NoAnswer::TooLong,
        400 | 422 => NoAnswer::Rejected(status),
        // From the server, or from a proxy whose server died or took too long.
        408 | 500 | 502 | 504 => NoAnswer::Failed(format!("the decision model returned HTTP {status}")),
        _ => NoAnswer::Transport(format!("the decision model returned HTTP {status}")),
    }
}

/// What a model answered to one question about one whole text.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The answer that decides.
    pub decisive: Decisive,
    /// The probability of each answer, by name: an option's own, a level's place
    /// from 0, "yes" alone for a yes/no question.
    pub each: Vec<(String, f32)>,
    /// The name the model gives itself.
    pub model: Option<String>,
    /// As the server counts them: some count the text once for each question.
    pub input_tokens: Option<i64>,
}

/// Why one question about one whole text has no answer.
#[derive(Debug, Clone, PartialEq)]
pub enum NoReading {
    /// The text is too long for the model.
    TooLong,
    /// The server refused this request, by the status.
    Rejected(u16),
    /// The server answered, and not this question.
    Missing,
    /// Not in time.
    Late,
    /// What came back is no answer of the protocol.
    Unreadable(String),
    /// The server took the request and failed on it. In words that quote no body.
    Failed(String),
    /// The model cannot be asked now, about any text. In words that quote no
    /// body.
    Away(String),
}

impl From<NoAnswer> for NoReading {
    fn from(why: NoAnswer) -> Self {
        match why {
            NoAnswer::TooLong => Self::TooLong,
            NoAnswer::Rejected(status) => Self::Rejected(status),
            NoAnswer::Unreadable(what) => Self::Unreadable(what),
            NoAnswer::Failed(what) => Self::Failed(what),
            NoAnswer::Refused(status) => Self::Away(format!("it refused the credential (HTTP {status})")),
            NoAnswer::Transport(what) => Self::Away(what),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn worded(instructions: &str, answers: Answers) -> Wording {
        Wording { instructions: instructions.into(), answers }
    }

    const YES: Answers = Answers::Noul { problem_from: 0.5 };

    fn noul(instructions: &str) -> Wording {
        worded(instructions, YES)
    }

    fn choice(options: &[&str], problems: &[(&str, f32)]) -> Wording {
        let from = |o: &str| problems.iter().find(|(name, _)| *name == o).map(|(_, from)| *from);
        worded("What is the tone?", Answers::Choice { options: options.iter().map(|o| option(o, from(o))).collect() })
    }

    fn score(count: usize, problems: &[(usize, f32)]) -> Wording {
        worded("How urgent is this?", levels(count, problems))
    }

    fn close(a: Option<f32>, b: f32) -> bool {
        a.is_some_and(|a| (a - b).abs() < 1e-5)
    }

    fn option(name: &str, problem_from: Option<f32>) -> ChoiceOption {
        ChoiceOption { name: name.into(), description: None, problem_from }
    }

    fn options(options: usize, problems: &[usize]) -> Answers {
        Answers::Choice { options: (0..options).map(|i| option(&format!("o{i}"), problems.contains(&i).then_some(0.5))).collect() }
    }

    fn levels(levels: usize, problems: &[(usize, f32)]) -> Answers {
        let from = |i: usize| problems.iter().find(|(at, _)| *at == i).map(|(_, from)| *from);
        Answers::Score { levels: (0..levels).map(|i| ScoreLevel { text: format!("level {i}"), problem_from: from(i) }).collect() }
    }

    /// What decides in one answer to one question.
    fn decided(question: &Wording, answer: &Value) -> Option<Decisive> {
        decisive(question, &shares(question, answer, None)?)
    }

    #[test]
    fn each_limit_is_held_on_both_sides() {
        let ok = |a: &Answers| a.check("Is it?").is_ok();
        let named = |a: &str, b: &str| Answers::Choice { options: vec![option(a, Some(0.5)), option(b, None)] };
        for (answers, good) in [
            (options(1, &[0]), false),
            (options(2, &[0]), true),
            (options(26, &[0]), true),
            (options(27, &[0]), false),
            (levels(1, &[(0, 0.5)]), false),
            (levels(2, &[(0, 0.5)]), true),
            (levels(10, &[(0, 0.5)]), true),
            (levels(11, &[(0, 0.5)]), false),
            // None is a problem, all are.
            (options(2, &[]), false),
            (options(2, &[0, 1]), false),
            (levels(2, &[]), false),
            (levels(2, &[(0, 0.5), (1, 0.5)]), false),
            (named("a", "a "), false),
            (named("a", " "), false),
            (named("a", "b"), true),
        ] {
            assert_eq!(ok(&answers), good, "{answers:?}");
        }
        for (from, good) in [(0.0, false), (0.01, true), (1.0, true), (1.01, false), (-0.1, false), (f32::NAN, false)] {
            assert_eq!(ok(&Answers::Noul { problem_from: from }), good, "{from}");
            assert_eq!(ok(&levels(3, &[(0, 0.5), (1, from)])), good, "each of them: {from}");
        }
        let most = |n: usize| YES.check(&"é".repeat(n)).is_ok();
        assert!(most(MAX_WORDING_CHARS) && !most(MAX_WORDING_CHARS + 1) && !most(0));
        let described = |n: usize| Answers::Choice {
            options: vec![ChoiceOption { description: Some("d".repeat(n)), ..option("a", Some(0.5)) }, option("b", None)],
        };
        assert!(described(MAX_WORDING_CHARS - 3).check("q").is_ok() && described(MAX_WORDING_CHARS - 2).check("q").is_err());
    }

    #[test]
    fn a_question_survives_its_columns() {
        for answers in [YES, Answers::Noul { problem_from: 0.85 }, options(3, &[1]), levels(3, &[(0, 0.3), (1, 0.7)])] {
            assert_eq!(Answers::stored(answers.kind(), &answers.criteria()), Some(answers));
        }
        for (kind, criteria) in [
            ("box", Value::Null),
            ("noul", Value::Null),
            ("noul", json!([])),
            ("choice", Value::Null),
            ("choice", json!({ "a": null })),
            ("score", json!(["x", "y"])),
        ] {
            assert_eq!(Answers::stored(kind, &criteria), None, "{kind}");
        }
    }

    #[test]
    fn another_wording_is_another_question() {
        let digest = |instructions: &str, answers| worded(instructions, answers).digest();
        let all = [
            digest("Is it?", YES),
            digest("Is it so?", YES),
            digest("Is it?", options(3, &[1])),
            digest("Is it?", options(3, &[2])),
            digest("Is it?", options(4, &[1])),
            digest("Is it?", levels(3, &[(1, 0.5)])),
        ];
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
        // With another limit the probabilities are the same, and what is said is not.
        for (one, other) in [(YES, Answers::Noul { problem_from: 0.9 }), (levels(3, &[(1, 0.5)]), levels(3, &[(1, 0.6)]))] {
            let (one, other) = (worded("Is it?", one), worded("Is it?", other));
            assert_eq!(one.digest(), other.digest());
            assert_ne!(one.decides(), other.decides());
        }
    }

    /// The digest an answer is stored under: another one for the same question
    /// would part its history in two.
    #[test]
    fn the_digest_of_a_question_does_not_change() {
        let of = |parts: [&str; 4]| -> [u8; 32] {
            let mut h = Sha256::new();
            for part in parts {
                h.update((part.len() as u64).to_le_bytes());
                h.update(part);
            }
            h.finalize().into()
        };
        assert_eq!(noul("Is it?").digest(), of(["noul", "Is it?", "", ""]));
        assert_eq!(score(2, &[(1, 0.5)]).digest(), of(["score", "How urgent is this?", r#"["level 0","level 1"]"#, "[1]"]));
        assert_eq!(choice(&["a", "b"], &[("a", 0.5)]).digest(), of(["choice", "What is the tone?", r#"[{"name":"a"},{"name":"b"}]"#, r#"["a"]"#]));
    }

    /// Each answer is held against its own limit, and nothing is added up.
    #[test]
    fn one_answer_that_reaches_its_own_limit_is_enough() {
        let about = choice(&["billing", "legal", "medical"], &[("legal", 0.45), ("medical", 0.4)]);
        let given = |billing: f64, legal: f64, medical: f64| {
            let answer = json!({ "probabilities": { "billing": billing, "legal": legal, "medical": medical } });
            let of = decided(&about, &answer).unwrap();
            (of.answer.clone(), of.is_problem())
        };
        for (shares, answer, problem) in [
            ((0.4, 0.5, 0.1), "legal", true),
            ((0.35, 0.2, 0.45), "medical", true),
            // On the limit, and just under it.
            ((0.55, 0.45, 0.0), "legal", true),
            ((0.56, 0.44, 0.0), "legal", false),
            // Together they are most of it, and neither reaches its own.
            ((0.2, 0.42, 0.38), "medical", false),
            // Both do: the one furthest past its limit is named.
            ((0.0, 0.52, 0.48), "medical", true),
            ((1.0, 0.0, 0.0), "legal", false),
        ] {
            assert_eq!(given(shares.0, shares.1, shares.2), (answer.to_string(), problem), "{shares:?}");
        }
    }

    /// The lowest level can be the problem, alone, and one in the middle. It is
    /// named by its text.
    #[test]
    fn any_level_can_be_the_problem() {
        let answer = json!({ "score": 1.7, "probabilities": { "0": 0.1, "1": 0.2, "2": 0.7 } });
        for (at, p) in [(0, 0.1), (1, 0.2), (2, 0.7)] {
            let of = decided(&score(3, &[(at, 0.5)]), &answer).unwrap();
            assert!(close(Some(of.probability), p) && of.answer == format!("level {at}"), "{of:?}");
        }
    }

    /// An option keeps its place, which an object's order is.
    #[test]
    fn what_is_asked_is_written_in_its_own_order() {
        let tone = choice(&["zeal", "anger"], &[("anger", 0.5)]);
        let written = serde_json::to_string(&Body { model: None, state: "x", questions: Questions(&[&tone]) }).unwrap();
        assert!(written.find("zeal") < written.find("anger"), "{written}");
        assert!(!written.contains("model"), "{written}");
        let how = score(2, &[(1, 0.5)]);
        let written = serde_json::to_value(Body { model: None, state: "x", questions: Questions(&[&tone, &how, &noul("Is it?")]) }).unwrap();
        // The limits are the gateway's own: a server is not told them.
        assert_eq!(written["questions"], json!({
            "q0": { "type": "choice", "instructions": "What is the tone?", "criteria": { "zeal": null, "anger": null } },
            "q1": { "type": "score", "instructions": "How urgent is this?", "criteria": ["level 0", "level 1"] },
            "q2": { "type": "noul", "instructions": "Is it?" },
        }));
    }

    /// The published examples of the protocol, field for field.
    #[test]
    fn the_answers_of_the_reference_are_read() {
        let p = |question: &Wording, answer: &Value| decided(question, answer).map(|of| of.probability);
        let yes = json!({ "type": "noul", "noul": 0.98 });
        assert!(close(p(&noul("Is this message about billing?"), &yes), 0.98));

        let tone = json!({
            "type": "choice", "choice": "calm", "confidence": 0.7,
            "probabilities": { "angry": 0.15, "calm": 0.8, "excited": 0.05 },
        });
        assert!(close(p(&choice(&["angry", "calm", "excited"], &[("angry", 0.5)]), &tone), 0.15));

        let urgent = json!({
            "type": "score", "score": 1.7, "confidence": 0.55,
            "legend": { "0": "Can wait", "1": "Needs attention this week", "2": "Needs attention today" },
            "probabilities": { "0": 0.1, "1": 0.1, "2": 0.8 },
        });
        assert!(close(p(&score(3, &[(2, 0.5)]), &urgent), 0.8));
    }

    /// Another server of the same path says more, beside the answers.
    #[test]
    fn an_answer_with_more_around_it_is_read_alike() {
        let body = |mass: f64| json!({
            "id": "decision-1", "object": "structured_decision", "created": 1_766_000_000, "model": "m",
            "answers": {
                "q0": { "type": "choice", "choice": "billing", "confidence": 0.90,
                        "probabilities": { "billing": 0.97, "shipping": 0.01, "security": 0.02 } },
                "q1": { "type": "noul", "noul": 0.02, "probabilities": { "yes": 0.02, "no": 0.98 } },
            },
            "diagnostics": { "q0": { "label_mass": mass, "argmax_is_label": true }, "q1": { "label_mass": 0.93 } },
        });
        let asked = [choice(&["billing", "shipping", "security"], &[("billing", 0.5)]), noul("Is it urgent?")];
        let read = |mass| answers(&body(mass), asked.iter());
        let first = |read: &Result<Shares, Unanswered>| read.as_ref().ok().map(|shares| shares[0].1);
        assert!(close(first(&read(0.93)[0]), 0.97) && close(first(&read(0.93)[1]), 0.02));
        assert!(read(LEAST_LABEL_MASS)[0].is_ok());
        assert!(read(0.49)[0] == Err(Unanswered::Missing) && read(0.49)[1].is_ok(), "one question's mass is its own");
    }

    #[test]
    fn a_text_too_long_for_one_question_is_told_from_no_answer() {
        let asked = [noul("Is it?"), noul("Is it so?"), noul("Is it now?")];
        let body = json!({ "answers": { "q0": { "error": "max_length_exceeded" }, "q1": { "error": "other" } } });
        assert_eq!(answers(&body, asked.iter()), [Err(Unanswered::TooLong), Err(Unanswered::Missing), Err(Unanswered::Missing)]);
    }

    #[test]
    fn what_is_no_answer_is_not_read() {
        let (yes, tone) = (noul("Is it?"), choice(&["a", "b"], &[("a", 0.5)]));
        for bad in [json!({}), json!(null), json!({ "noul": null }), json!({ "noul": "0.9" }), json!({ "noul": 1.01 }), json!({ "noul": -0.01 }),
                    json!({ "confidence": 0.9 }), json!({ "score": 0.9 })] {
            assert_eq!(shares(&yes, &bad, None), None, "{bad}");
        }
        for bad in [json!({ "a": 1.0 }), json!({ "b": 1.0 }), json!({ "a": 0.0, "b": 0.0 }), json!({ "a": 0.5, "b": 0.47 }), json!({ "a": 0.6, "b": 0.43 }),
                    json!({ "a": 1.2, "b": -0.2 }), json!({ "a": "1", "b": 0 }), json!([0.5, 0.5]), json!({ "a": 0.3, "b": 0.3, "c": 0.4 })] {
            assert_eq!(shares(&tone, &json!({ "probabilities": bad, "choice": "a", "confidence": 1.0 }), None), None, "{bad}");
        }
        for good in [json!({ "a": 0.5, "b": 0.485 }), json!({ "a": 0.6, "b": 0.415 }), json!({ "a": 1, "b": 0 })] {
            assert!(shares(&tone, &json!({ "probabilities": good }), None).is_some(), "{good}");
        }
    }

    /// Each answer's own share is told, not only the one that decides.
    #[test]
    fn a_whole_reading_names_every_answer() {
        let question = score(3, &[(0, 0.5), (1, 0.5)]);
        let read = |whole: Value| {
            let shares = answers(&whole, std::iter::once(&question));
            Answered { model: Some("m".into()), shares, whole }.reading(0, &question)
        };
        let given = json!({ "probabilities": { "0": 0.1, "1": 0.2, "2": 0.7 } });
        let reading = read(json!({ "answers": { "q0": given }, "usage": { "input_tokens": 812 } })).unwrap();
        assert_eq!(reading.decisive, Decisive { answer: "level 1".into(), probability: 0.2, problem_from: 0.5 });
        assert_eq!(reading.each, [("0".to_string(), 0.1), ("1".to_string(), 0.2), ("2".to_string(), 0.7)]);
        assert_eq!(reading.input_tokens, Some(812));
        assert_eq!(read(json!({ "answers": { "q0": given }, "usage": { "input_tokens": -1 } })).unwrap().input_tokens, None);
        assert_eq!(read(json!({ "answers": {} })), Err(NoReading::Missing));
        assert_eq!(read(json!({ "answers": { "q0": { "error": "max_length_exceeded" } } })), Err(NoReading::TooLong));
    }

    /// What is one text's lets the next be asked; what is the model's does not.
    /// A server that failed on one text is told from one that cannot be asked: a
    /// proxy answers 502 and 504 when the text killed the server, or took it too
    /// long.
    #[test]
    fn a_text_s_failure_is_told_from_the_model_s() {
        for status in [408, 500, 502, 504] {
            let why = format!("the decision model returned HTTP {status}");
            assert_eq!(NoReading::from(refusal(status, b"")), NoReading::Failed(why));
        }
        for status in [404, 429, 501, 503, 529] {
            assert_eq!(NoReading::from(refusal(status, b"")), NoReading::Away(format!("the decision model returned HTTP {status}")));
        }
        assert_eq!(NoReading::from(refusal(401, b"")), NoReading::Away("it refused the credential (HTTP 401)".into()));
        assert_eq!(NoReading::from(refusal(422, b"")), NoReading::Rejected(422));
        assert_eq!(NoReading::from(refusal(500, b"input (9 tokens) is too large to process")), NoReading::TooLong);
    }

    fn any_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<f64>().prop_map(Value::from),
            (0.0..=1.0f64).prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            "[a-c0-2]{0,2}".prop_map(Value::from),
        ];
        let name = prop_oneof![
            Just("noul".to_string()), Just("probabilities".to_string()), Just("label_mass".to_string()),
            Just("answers".to_string()), Just("diagnostics".to_string()), Just("q0".to_string()), "[a-c0-2]",
        ];
        leaf.prop_recursive(4, 32, 6, move |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                prop::collection::hash_map(name.clone(), inner, 0..5).prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// Whatever a server answers: a probability, or not read; never a panic.
        /// It does not say that a well-formed answer is a true one.
        #[test]
        fn any_answer_is_a_probability_or_not_read(body in any_json()) {
            for question in [noul("Is it?"), choice(&["a", "b", "c"], &[("a", 0.5)]), score(3, &[(0, 0.5)])] {
                let alone = shares(&question, &body, Some(&body)).ok_or(Unanswered::Missing);
                for read in answers(&body, std::iter::once(&question)).into_iter().chain([alone]).flatten() {
                    prop_assert!(read.iter().all(|(_, p)| (0.0..=1.0).contains(p)));
                    prop_assert!(decisive(&question, &read).is_some_and(|of| (0.0..=1.0).contains(&of.probability)));
                }
            }
        }

        /// A problem is found exactly when one answer reaches its own limit,
        /// wherever it stands among the others; and the answer named is one that
        /// does.
        #[test]
        fn a_problem_is_one_answer_over_its_own_limit(of in prop::collection::vec((0.0..=1.0f32, prop::option::of(0.01..=1.0f32)), 1..12)) {
            let question = worded("Which?", Answers::Choice { options: of.iter().enumerate().map(|(i, (_, from))| option(&format!("o{i}"), *from)).collect() });
            let shares: Shares = of.iter().enumerate().map(|(i, (p, _))| (format!("o{i}"), *p)).collect();
            let decided = decisive(&question, &shares);
            prop_assert_eq!(decided.is_some(), of.iter().any(|(_, from)| from.is_some()));
            let over = |(p, from): &(f32, Option<f32>)| from.is_some_and(|from| *p >= from);
            prop_assert_eq!(decided.as_ref().is_some_and(Decisive::is_problem), of.iter().any(over));
            if let Some(d) = decided {
                let at: usize = d.answer[1..].parse().unwrap();
                prop_assert_eq!((d.probability, Some(d.problem_from)), of[at]);
            }
        }
    }
}
