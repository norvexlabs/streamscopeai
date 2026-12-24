//! A decision model: one that answers questions about a text with
//! probabilities. What a question is ([`Wording`]), and how a model is asked it
//! ([`ask`]): `POST {url}/v1/systemone`.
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
use uuid::Uuid;

use crate::credential_header::CredentialHeader;
use crate::guardrail::{ClassifierProtocol, CredentialMiss, Detector, VendorSecret};
use crate::http_body::{read_body_capped, sanitize_reqwest, CappedReadError};

/// How many options a choice may have.
pub const OPTIONS: std::ops::RangeInclusive<usize> = 2..=26;

/// How many levels a score may have.
pub const LEVELS: std::ops::RangeInclusive<usize> = 2..=10;

/// Most characters of a question: its instructions, options and levels.
pub const MAX_WORDING_CHARS: usize = 2000;

/// A question as it is stored and as a configuration body carries it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredQuestion {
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
}

/// One answer a model can choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChoiceOption {
    pub name: String,
    /// What the option means, for the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// How a question is answered, and which answers count as a finding. The
/// probability used is the sum over those that count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answers {
    /// Yes or no; yes counts.
    Noul,
    /// One of several options.
    Choice {
        /// 2 to 26, in the order the model reads them.
        options: Vec<ChoiceOption>,
        /// The names of the options that count: at least one, and not all.
        counts: Vec<String>,
    },
    /// One of several ordered levels.
    Score {
        /// 2 to 10; the first is level 0.
        levels: Vec<String>,
        /// The levels that count, by their place from 0: at least one, and not
        /// all. They need not be the highest.
        counts: Vec<u32>,
    },
}

impl Answers {
    /// The name it is stored and sent under.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Noul => "noul",
            Self::Choice { .. } => "choice",
            Self::Score { .. } => "score",
        }
    }

    /// What `criteria` holds, an array: the order is part of the question.
    pub fn criteria(&self) -> Option<Value> {
        match self {
            Self::Noul => None,
            Self::Choice { options, .. } => serde_json::to_value(options).ok(),
            Self::Score { levels, .. } => serde_json::to_value(levels).ok(),
        }
    }

    pub fn counts(&self) -> Option<Value> {
        match self {
            Self::Noul => None,
            Self::Choice { counts, .. } => serde_json::to_value(counts).ok(),
            Self::Score { counts, .. } => serde_json::to_value(counts).ok(),
        }
    }

    /// The answers stored under these three columns; `None` when they are not
    /// ones this build knows.
    pub fn stored(kind: &str, criteria: Option<&Value>, counts: Option<&Value>) -> Option<Self> {
        match kind {
            "noul" => (criteria.is_none() && counts.is_none()).then_some(Self::Noul),
            "choice" => Some(Self::Choice {
                options: Vec::deserialize(criteria?).ok()?,
                counts: Vec::deserialize(counts?).ok()?,
            }),
            "score" => Some(Self::Score {
                levels: Vec::deserialize(criteria?).ok()?,
                counts: Vec::deserialize(counts?).ok()?,
            }),
            _ => None,
        }
    }

    /// Whether a model can be asked for them, as `instructions` words it.
    pub fn check(&self, instructions: &str) -> Result<(), &'static str> {
        if instructions.trim().is_empty() {
            return Err("the question has no instructions");
        }
        let mut chars = instructions.chars().count();
        match self {
            Self::Noul => {}
            Self::Choice { options, counts } => {
                if !OPTIONS.contains(&options.len()) {
                    return Err("a choice has 2 to 26 options");
                }
                let names: HashSet<&str> = options.iter().map(|o| o.name.trim()).collect();
                if names.len() != options.len() || names.contains("") {
                    return Err("each option needs a name of its own");
                }
                let counted: HashSet<&String> = counts.iter().collect();
                if counted.len() != counts.len() || !counts.iter().all(|c| options.iter().any(|o| o.name == *c)) {
                    return Err("the options that count must be options of the question, each once");
                }
                if counts.is_empty() || counts.len() == options.len() {
                    return Err("at least one option must count, and at least one must not");
                }
                chars += options.iter().map(|o| o.name.chars().count() + o.description.as_ref().map_or(0, |d| d.chars().count())).sum::<usize>();
            }
            Self::Score { levels, counts } => {
                if !LEVELS.contains(&levels.len()) {
                    return Err("a score has 2 to 10 levels");
                }
                let texts: HashSet<&str> = levels.iter().map(|l| l.trim()).collect();
                if texts.len() != levels.len() || texts.contains("") {
                    return Err("each level needs a text of its own");
                }
                let counted: HashSet<&u32> = counts.iter().collect();
                if counted.len() != counts.len() || !counts.iter().all(|c| usize::try_from(*c).is_ok_and(|c| c < levels.len())) {
                    return Err("the levels that count must be levels of the question, each once");
                }
                if counts.is_empty() || counts.len() == levels.len() {
                    return Err("at least one level must count, and at least one must not");
                }
                chars += levels.iter().map(|l| l.chars().count()).sum::<usize>();
            }
        }
        if chars > MAX_WORDING_CHARS {
            return Err("the question is longer than 2,000 characters, its options or levels included");
        }
        Ok(())
    }
}

/// What a model is asked, and which answers count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wording {
    pub instructions: String,
    pub answers: Answers,
}

impl Wording {
    /// The question `stored` holds; `None` when its form is not one this build
    /// knows.
    pub fn stored(stored: &StoredQuestion) -> Option<Self> {
        let answers = Answers::stored(&stored.kind, stored.criteria.as_ref(), stored.counts.as_ref())?;
        Some(Self { instructions: stored.instructions.clone(), answers })
    }

    /// Of all that is asked: another wording is another question.
    pub fn digest(&self) -> [u8; 32] {
        let json = |v: Option<Value>| v.map(|v| v.to_string()).unwrap_or_default();
        let mut h = Sha256::new();
        for part in [self.answers.kind().to_string(), self.instructions.clone(), json(self.answers.criteria()), json(self.answers.counts())] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        h.finalize().into()
    }
}

/// Most of an answer read.
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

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
            Answers::Noul => {}
            Answers::Choice { options, .. } => map.serialize_entry("criteria", &Options(options))?,
            Answers::Score { levels, .. } => map.serialize_entry("criteria", levels)?,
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
/// "yes" alone), and whether it counts: from the `answer` a server gave and what
/// it says beside it (`diagnostics`); `None` when that is no answer.
fn shares(question: &Wording, answer: &Value, diagnostics: Option<&Value>) -> Option<Vec<(String, f64, bool)>> {
    let share = |v: &Value| v.as_f64().filter(|p| (0.0..=1.0).contains(p));
    if diagnostics.and_then(|d| d.get("label_mass")).is_some_and(|mass| !mass.as_f64().is_some_and(|m| m >= LEAST_LABEL_MASS)) {
        return None;
    }
    // Every one the question has: one left out could be the one that counts.
    let each = |of: Vec<(String, bool)>| -> Option<Vec<(String, f64, bool)>> {
        let given = answer.get("probabilities")?.as_object()?;
        let all: Vec<_> = of.into_iter().map(|(name, counts)| Some((share(given.get(&name)?)?, name, counts))).collect::<Option<_>>()?;
        let sum: f64 = all.iter().map(|(p, ..)| p).sum();
        ((sum - 1.0).abs() <= SUM_TOLERANCE).then(|| all.into_iter().map(|(p, name, counts)| (name, p, counts)).collect())
    };
    match &question.answers {
        Answers::Noul => Some(vec![("yes".to_string(), share(answer.get("noul")?)?, true)]),
        Answers::Choice { options, counts } => each(options.iter().map(|o| (o.name.clone(), counts.contains(&o.name))).collect()),
        Answers::Score { levels, counts } => {
            let counts = |level: usize| counts.iter().any(|c| usize::try_from(*c) == Ok(level));
            each((0..levels.len()).map(|level| (level.to_string(), counts(level))).collect())
        }
    }
}

/// The probability that `question` is answered by what counts; `None` when
/// [`shares`] reads no answer.
fn probability(question: &Wording, answer: &Value, diagnostics: Option<&Value>) -> Option<f32> {
    let counted: f64 = shares(question, answer, diagnostics)?.iter().filter(|(.., counts)| *counts).map(|(_, p, _)| p).sum();
    #[expect(clippy::cast_possible_truncation)]
    Some(counted.clamp(0.0, 1.0) as f32)
}

/// Why one question of an answered call has no probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// The server says so: with this question, the text is too long for the model.
    TooLong,
    /// Left out, or no probability.
    Missing,
}

/// The probability of each question in a whole answer.
fn answers<'a>(answer: &Value, asked: impl Iterator<Item = &'a Wording>) -> Vec<Result<f32, Unanswered>> {
    let of = |member: &str, id: &str| answer.get(member).and_then(|m| m.get(id)).cloned();
    asked
        .enumerate()
        .map(|(at, question)| {
            let id = wire_id(at);
            let given = of("answers", &id).ok_or(Unanswered::Missing)?;
            if given.get("error").and_then(Value::as_str) == Some("max_length_exceeded") {
                return Err(Unanswered::TooLong);
            }
            probability(question, &given, of("diagnostics", &id).as_ref()).ok_or(Unanswered::Missing)
        })
        .collect()
}

/// Where a model is, and what it is asked for by.
pub(crate) struct Model<'a> {
    pub url: &'a str,
    /// Its name, where the address serves several.
    pub name: Option<&'a str>,
    pub key: Option<&'a str>,
}

/// What a model answered.
pub(crate) struct Answered {
    /// The name it gives itself. It proves nothing of its weights.
    pub model: Option<String>,
    /// For each question, in order, the probability that what counts is the
    /// answer, or why there is none.
    pub probabilities: Vec<Result<f32, Unanswered>>,
    /// The answer as it came.
    whole: Value,
}

/// Why a call gave no answer at all.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum NoAnswer {
    /// The text is too long for the model, and will be the next time.
    TooLong,
    /// Not before the deadline.
    Late,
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

/// Ask `questions` about `state`, one text, in one call: a text put beside
/// another could move the answer about it. No retry. `client` holds the egress
/// guard. A text longer than the model reads is the caller's to cut: some
/// models drop what is past their limit and say nothing of it.
pub(crate) async fn ask(
    client: &reqwest::Client,
    model: &Model<'_>,
    state: &str,
    questions: &[&Wording],
    deadline: tokio::time::Instant,
) -> Result<Answered, NoAnswer> {
    let body = Body { model: model.name, state, questions: Questions(questions) };
    let attempt = async {
        let mut request = client.post(format!("{}/v1/systemone", model.url)).json(&body);
        if let Some(key) = model.key {
            request = request.bearer_credential(key);
        }
        // Once connected, a lost connection may be this text's doing: a model
        // server that dies on it closes every one.
        let lost = |e: &reqwest::Error| {
            let what = sanitize_reqwest(e);
            if e.is_connect() { NoAnswer::Transport(what) } else { NoAnswer::Failed(what) }
        };
        let resp = request.send().await.map_err(|e| lost(&e))?;
        let status = resp.status().as_u16();
        let bytes = read_body_capped(resp, MAX_ANSWER_BYTES).await.map_err(|e| match e {
            CappedReadError::Oversized { limit_bytes } => NoAnswer::Failed(format!("the answer exceeds {limit_bytes} bytes")),
            CappedReadError::Transport(e) => lost(&e),
        })?;
        if !(200..300).contains(&status) {
            return Err(refusal(status, &bytes));
        }
        // The place of the error only: its text may quote the answer.
        serde_json::from_slice::<Value>(&bytes)
            .map_err(|e| NoAnswer::Unreadable(format!("not a decision model's answer (line {}, column {})", e.line(), e.column())))
    };
    let answer = tokio::time::timeout_at(deadline, attempt).await.map_err(|_| NoAnswer::Late)??;
    Ok(Answered {
        model: answer.get("model").and_then(Value::as_str).map(str::to_string),
        probabilities: answers(&answer, questions.iter().copied()),
        whole: answer,
    })
}

/// A non-2xx answer. The body is read only to tell a text that is too long from
/// any other bad request; it is never logged or returned.
fn refusal(status: u16, body: &[u8]) -> NoAnswer {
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
    /// The probability of the answers that count.
    pub probability: f32,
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
    /// The detector cannot be asked now, about any text. In words that quote no
    /// body.
    Away(String),
}

impl From<NoAnswer> for NoReading {
    fn from(why: NoAnswer) -> Self {
        match why {
            NoAnswer::TooLong => Self::TooLong,
            NoAnswer::Rejected(status) => Self::Rejected(status),
            NoAnswer::Late => Self::Late,
            NoAnswer::Unreadable(what) => Self::Unreadable(what),
            NoAnswer::Failed(what) => Self::Failed(what),
            NoAnswer::Refused(status) => Self::Away(format!("it refused the credential (HTTP {status})")),
            NoAnswer::Transport(what) => Self::Away(what),
        }
    }
}

/// Ask `detector` one question about `state`, whole, in one call, for `within`
/// at most: not the detector's own timeout, which is a request's. `state` is
/// already no longer than the model reads: it is not cut here.
pub async fn ask_whole(detector: &Detector, question: &Wording, state: &str, within: std::time::Duration) -> Result<Reading, NoReading> {
    if !detector.is_readable() || detector.protocol() != ClassifierProtocol::Decision {
        return Err(NoReading::Away("it is no decision model this version can ask".to_string()));
    }
    let key = match detector.credential.get() {
        Ok(opened) => match &opened.secret {
            VendorSecret::ApiKey { key, .. } => Some(key.as_str()),
            VendorSecret::ServiceAccount { .. } => None,
        },
        // A server of one's own may ask for none.
        Err(CredentialMiss::Absent) => None,
        Err(miss) => return Err(NoReading::Away(format!("its credential cannot be used: {}", miss.as_str()))),
    };
    let clients = crate::extension_http::classifier_clients().map_err(NoReading::Away)?;
    let refused = |e: &dyn std::fmt::Display| NoReading::Away(format!("endpoint refused by the SSRF guard: {e}"));
    let client = clients.for_https_or_private(&detector.url).map_err(|e| refused(&e))?;
    let endpoint = url::Url::parse(&detector.url).ok();
    // One recorded before this call is not this call's.
    let refusal = || endpoint.as_ref().and_then(|u| clients.take_refusal(u));
    let _ = refusal();
    let model = Model { url: &detector.url, name: detector.model.as_deref(), key };
    let answered = match ask(&client, &model, state, &[question], tokio::time::Instant::now() + within).await {
        Ok(answered) => answered,
        // The resolver's refusal reaches the client as a connect error: name it.
        Err(why @ NoAnswer::Transport(_)) => return Err(refusal().map_or_else(|| why.into(), |e| refused(&e))),
        Err(why) => return Err(why.into()),
    };
    read_whole(question, answered)
}

/// The one answer of [`ask_whole`]'s call.
fn read_whole(question: &Wording, answered: Answered) -> Result<Reading, NoReading> {
    let Answered { model, probabilities, whole } = answered;
    let probability = match probabilities.into_iter().next() {
        Some(Ok(p)) => p,
        Some(Err(Unanswered::TooLong)) => return Err(NoReading::TooLong),
        Some(Err(Unanswered::Missing)) | None => return Err(NoReading::Missing),
    };
    let of = |member: &str| whole.get(member).and_then(|m| m.get(wire_id(0)));
    let each = of("answers").and_then(|answer| shares(question, answer, of("diagnostics"))).unwrap_or_default();
    #[expect(clippy::cast_possible_truncation)]
    let each = each.into_iter().map(|(name, p, _)| (name, p as f32)).collect();
    let input_tokens = whole.get("usage").and_then(|u| u.get("input_tokens")).and_then(Value::as_i64).filter(|n| *n >= 0);
    Ok(Reading { probability, each, model, input_tokens })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn worded(instructions: &str, answers: Answers) -> Wording {
        Wording { instructions: instructions.into(), answers }
    }

    fn noul(instructions: &str) -> Wording {
        worded(instructions, Answers::Noul)
    }

    fn choice(options: &[&str], counts: &[&str]) -> Wording {
        let options = options.iter().map(|o| option(o)).collect();
        worded("What is the tone?", Answers::Choice { options, counts: counts.iter().map(|c| c.to_string()).collect() })
    }

    fn score(count: usize, counts: &[u32]) -> Wording {
        worded("How urgent is this?", levels(count, counts))
    }

    fn close(a: Option<f32>, b: f32) -> bool {
        a.is_some_and(|a| (a - b).abs() < 1e-5)
    }

    fn option(name: &str) -> ChoiceOption {
        ChoiceOption { name: name.into(), description: None }
    }

    fn options(options: usize, counts: &[&str]) -> Answers {
        Answers::Choice {
            options: (0..options).map(|i| option(&format!("o{i}"))).collect(),
            counts: counts.iter().map(|c| c.to_string()).collect(),
        }
    }

    fn levels(levels: usize, counts: &[u32]) -> Answers {
        Answers::Score { levels: (0..levels).map(|i| format!("level {i}")).collect(), counts: counts.to_vec() }
    }

    #[test]
    fn each_limit_is_held_on_both_sides() {
        let ok = |a: &Answers| a.check("Is it?").is_ok();
        for (answers, good) in [
            (options(1, &["o0"]), false),
            (options(2, &["o0"]), true),
            (options(26, &["o0"]), true),
            (options(27, &["o0"]), false),
            (levels(1, &[0]), false),
            (levels(2, &[0]), true),
            (levels(10, &[0]), true),
            (levels(11, &[0]), false),
            (levels(3, &[2]), true),
            (levels(3, &[3]), false),
            // None counts, all count, one twice, one that is no answer.
            (options(2, &[]), false),
            (options(2, &["o0", "o1"]), false),
            (options(3, &["o0", "o0"]), false),
            (options(3, &["other"]), false),
            (levels(2, &[]), false),
            (levels(2, &[0, 1]), false),
            (levels(3, &[1, 1]), false),
            (Answers::Choice { options: vec![option("a"), option("a ")], counts: vec!["a".into()] }, false),
            (Answers::Choice { options: vec![option("a"), option(" ")], counts: vec!["a".into()] }, false),
            (Answers::Score { levels: vec!["x".into(), "x".into()], counts: vec![0] }, false),
        ] {
            assert_eq!(ok(&answers), good, "{answers:?}");
        }
        let most = |n: usize| Answers::Noul.check(&"é".repeat(n)).is_ok();
        assert!(most(MAX_WORDING_CHARS) && !most(MAX_WORDING_CHARS + 1) && !most(0));
        let described = |n: usize| Answers::Choice {
            options: vec![ChoiceOption { name: "a".into(), description: Some("d".repeat(n)) }, option("b")],
            counts: vec!["a".into()],
        };
        assert!(described(MAX_WORDING_CHARS - 3).check("q").is_ok() && described(MAX_WORDING_CHARS - 2).check("q").is_err());
    }

    #[test]
    fn a_question_survives_its_columns() {
        for answers in [Answers::Noul, options(3, &["o1"]), levels(3, &[0, 1])] {
            let (criteria, counts) = (answers.criteria(), answers.counts());
            assert_eq!(Answers::stored(answers.kind(), criteria.as_ref(), counts.as_ref()), Some(answers));
        }
        for (kind, criteria, counts) in [
            ("box", None, None),
            ("noul", Some(json!([])), None),
            ("choice", None, Some(json!(["a"]))),
            ("choice", Some(json!({ "a": null })), Some(json!(["a"]))),
            ("score", Some(json!(["x", "y"])), Some(json!([-1]))),
        ] {
            assert_eq!(Answers::stored(kind, criteria.as_ref(), counts.as_ref()), None, "{kind}");
        }
    }

    #[test]
    fn another_wording_is_another_question() {
        let digest = |instructions: &str, answers| worded(instructions, answers).digest();
        let all = [
            digest("Is it?", Answers::Noul),
            digest("Is it so?", Answers::Noul),
            digest("Is it?", options(3, &["o1"])),
            digest("Is it?", options(3, &["o2"])),
            digest("Is it?", options(4, &["o1"])),
            digest("Is it?", levels(3, &[1])),
        ];
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
        assert_eq!(digest("Is it?", Answers::Noul), all[0]);
    }

    /// Which levels count is a list: the lowest can be the one that does, alone,
    /// and one in the middle.
    #[test]
    fn a_low_level_can_count_alone() {
        let answer = json!({ "score": 1.7, "probabilities": { "0": 0.1, "1": 0.2, "2": 0.7 } });
        for (counts, p) in [(vec![0], 0.1), (vec![1], 0.2), (vec![2], 0.7), (vec![0, 2], 0.8), (vec![1, 0], 0.3)] {
            assert!(close(probability(&score(3, &counts), &answer, None), p), "{counts:?}");
        }
    }

    /// An option keeps its place, which an object's order is.
    #[test]
    fn what_is_asked_is_written_in_its_own_order() {
        let tone = choice(&["zeal", "anger"], &["anger"]);
        let written = serde_json::to_string(&Body { model: None, state: "x", questions: Questions(&[&tone]) }).unwrap();
        assert!(written.find("zeal") < written.find("anger"), "{written}");
        assert!(!written.contains("model"), "{written}");
    }

    /// The published examples of the protocol, field for field.
    #[test]
    fn the_answers_of_the_reference_are_read() {
        let yes = json!({ "type": "noul", "noul": 0.98 });
        assert!(close(probability(&noul("Is this message about billing?"), &yes, None), 0.98));

        let tone = json!({
            "type": "choice", "choice": "calm", "confidence": 0.7,
            "probabilities": { "angry": 0.15, "calm": 0.8, "excited": 0.05 },
        });
        assert!(close(probability(&choice(&["angry", "calm", "excited"], &["angry"]), &tone, None), 0.15));
        assert!(close(probability(&choice(&["angry", "calm", "excited"], &["angry", "excited"]), &tone, None), 0.2));

        let urgent = json!({
            "type": "score", "score": 1.7, "confidence": 0.55,
            "legend": { "0": "Can wait", "1": "Needs attention this week", "2": "Needs attention today" },
            "probabilities": { "0": 0.1, "1": 0.1, "2": 0.8 },
        });
        assert!(close(probability(&score(3, &[2]), &urgent, None), 0.8));
        // The worst level may be the lowest.
        assert!(close(probability(&score(3, &[0, 1]), &urgent, None), 0.2));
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
        let asked = [choice(&["billing", "shipping", "security"], &["billing"]), noul("Is it urgent?")];
        let read = |mass| answers(&body(mass), asked.iter());
        assert!(close(read(0.93)[0].ok(), 0.97) && close(read(0.93)[1].ok(), 0.02));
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
        let (yes, tone) = (noul("Is it?"), choice(&["a", "b"], &["a"]));
        for bad in [json!({}), json!(null), json!({ "noul": null }), json!({ "noul": "0.9" }), json!({ "noul": 1.01 }), json!({ "noul": -0.01 }),
                    json!({ "confidence": 0.9 }), json!({ "score": 0.9 })] {
            assert_eq!(probability(&yes, &bad, None), None, "{bad}");
        }
        for bad in [json!({ "a": 1.0 }), json!({ "b": 1.0 }), json!({ "a": 0.0, "b": 0.0 }), json!({ "a": 0.5, "b": 0.47 }), json!({ "a": 0.6, "b": 0.43 }),
                    json!({ "a": 1.2, "b": -0.2 }), json!({ "a": "1", "b": 0 }), json!([0.5, 0.5]), json!({ "a": 0.3, "b": 0.3, "c": 0.4 })] {
            assert_eq!(probability(&tone, &json!({ "probabilities": bad, "choice": "a", "confidence": 1.0 }), None), None, "{bad}");
        }
        for good in [json!({ "a": 0.5, "b": 0.485 }), json!({ "a": 0.6, "b": 0.415 }), json!({ "a": 1, "b": 0 })] {
            assert!(probability(&tone, &json!({ "probabilities": good }), None).is_some(), "{good}");
        }
    }

    /// Each answer's own share is told, not only the sum of those that count.
    #[test]
    fn a_whole_reading_names_every_answer() {
        let question = score(3, &[0, 1]);
        let read = |whole: Value| {
            let probabilities = answers(&whole, std::iter::once(&question));
            read_whole(&question, Answered { model: Some("m".into()), probabilities, whole })
        };
        let given = json!({ "probabilities": { "0": 0.1, "1": 0.2, "2": 0.7 } });
        let reading = read(json!({ "answers": { "q0": given }, "usage": { "input_tokens": 812 } })).unwrap();
        assert!(close(Some(reading.probability), 0.3));
        assert_eq!(reading.each, [("0".to_string(), 0.1), ("1".to_string(), 0.2), ("2".to_string(), 0.7)]);
        assert_eq!(reading.input_tokens, Some(812));
        assert_eq!(read(json!({ "answers": { "q0": given }, "usage": { "input_tokens": -1 } })).unwrap().input_tokens, None);
        assert_eq!(read(json!({ "answers": {} })), Err(NoReading::Missing));
        assert_eq!(read(json!({ "answers": { "q0": { "error": "max_length_exceeded" } } })), Err(NoReading::TooLong));
    }

    /// What is one text's lets the next be asked; what is the detector's does not.
    /// A server that failed on one text is told from one that cannot be asked: a
    /// proxy answers 502 and 504 when the text killed the server, or took it too
    /// long.
    #[test]
    fn a_text_s_failure_is_told_from_the_detector_s() {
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

    /// No answer after the connection is the text's, and no connection is not.
    #[tokio::test]
    async fn a_lost_connection_is_told_from_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let asked = async || {
            let model = Model { url: &url, name: None, key: None };
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            ask(&reqwest::Client::new(), &model, "x", &[&noul("Is it?")], deadline).await.err()
        };
        let died = async {
            use tokio::io::AsyncReadExt;
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut [0; 64]).await;
        };
        assert!(matches!(tokio::join!(asked(), died).0, Some(NoAnswer::Failed(_))));
        drop(listener);
        assert!(matches!(asked().await, Some(NoAnswer::Transport(_))));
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
            for question in [noul("Is it?"), choice(&["a", "b", "c"], &["a"]), score(3, &[0])] {
                for read in answers(&body, std::iter::once(&question)).into_iter().map(Result::ok).chain([probability(&question, &body, Some(&body))]) {
                    prop_assert!(read.is_none_or(|p| (0.0..=1.0).contains(&p)));
                }
            }
        }

        /// What counts and what does not add up to all of it.
        #[test]
        fn the_two_halves_of_a_choice_make_one(parts in prop::collection::vec(1u32..1000, 2..=26), cut in 1usize..26) {
            let cut = cut.min(parts.len() - 1);
            let names: Vec<String> = (0..parts.len()).map(|i| format!("o{i}")).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let total = f64::from(parts.iter().sum::<u32>());
            let probabilities: serde_json::Map<String, Value> =
                names.iter().zip(&parts).map(|(n, p)| (n.to_string(), json!(f64::from(*p) / total))).collect();
            let answer = json!({ "probabilities": probabilities });
            let read = |counts: &[&str]| probability(&choice(&names, counts), &answer, None).unwrap();
            prop_assert!((read(&names[..cut]) + read(&names[cut..]) - 1.0).abs() < 1e-4);
        }
    }
}
