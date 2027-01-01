//! What the organisation's questions say of the tool calls a model asks for.
//!
//! A caller holds a [`CallCheck`] (from the workspace's guardrail), hands it the
//! user's words and the calls ([`judge`]), and gets a result of each question for
//! each call. The text that is read and the limits are this module's.
//!
//! The model that is asked reads the user's words and the call, and nothing the model or a tool
//! wrote beside it: neither can then talk them round.
//!
//! INVARIANT: every call handed in has a result of every question, and one that was
//! not read says why ([`Unchecked`]): it never reads as clean.

mod text;

use std::sync::{Arc, LazyLock};

use dashmap::DashMap;
use futures::StreamExt;
use tokio::sync::Semaphore;

use super::classifier::GuardrailCategory;
use super::question::{refusal, Decision, DetectorAction, DetectorResult, Question, Reader, Unchecked, MOST_IN_A_CALL, UNHURRIED};
use super::settings::DetectorCheck;
use crate::config::TenantId;
use crate::decision::Wording;

pub use text::{latest_words, MOST_REQUEST_CHARS};

/// Most calls of one answer that are read.
pub const MOST_CALLS: usize = 16;

/// How many questions of one answer are asked at once.
const AT_ONCE: usize = 4;

/// How many this process asks one model of a tenant at once, over all answers.
/// Past it a call is not read ([`Unchecked::Busy`]): a queue would hold rows for
/// as long as the model is slow.
const AT_ONCE_A_MODEL: usize = 16;

static ASKING: LazyLock<DashMap<(TenantId, String), Arc<Semaphore>>> = LazyLock::new(DashMap::new);

/// The questions asked about tool calls, each a check that records.
#[derive(Debug, Clone, PartialEq)]
pub struct CallCheck {
    checks: Vec<DetectorCheck>,
}

/// A tool call the client is to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedCall {
    /// Its place among the calls of the answer.
    pub index: usize,
    /// Empty when the protocol gives none.
    pub id: String,
    pub tool: String,
    pub arguments: String,
    /// The answer broke off inside it.
    pub incomplete: bool,
}

impl ProposedCall {
    fn named(&self, result: DetectorResult) -> DetectorResult {
        DetectorResult {
            item: i32::try_from(self.index).unwrap_or(i32::MAX),
            tool_use_id: Some(self.id.clone()).filter(|id| !id.is_empty()),
            tool: Some(self.tool.clone()),
            ..result
        }
    }
}

impl CallCheck {
    pub(super) fn new(checks: Vec<DetectorCheck>) -> Self {
        Self { checks }
    }

    /// `calls`, read for none of the questions.
    pub fn not_judged(&self, calls: &[ProposedCall], why: Unchecked) -> Vec<DetectorResult> {
        calls.iter().flat_map(|call| unread(&self.checks, call, why)).collect()
    }

    /// The questions that are asked in one call: of one model, and so many.
    fn together(&self) -> Vec<Vec<DetectorCheck>> {
        let asked = |check: &DetectorCheck| check.question().map(|q| (q.model().map(str::to_string), q.is_readable()));
        let mut groups: Vec<Vec<DetectorCheck>> = Vec::new();
        for check in &self.checks {
            let fits = |g: &&mut Vec<DetectorCheck>| g.len() < MOST_IN_A_CALL && asked(&g[0]) == asked(check);
            match groups.iter_mut().find(fits) {
                Some(group) => group.push(check.clone()),
                None => groups.push(vec![check.clone()]),
            }
        }
        groups
    }
}

fn unread(checks: &[DetectorCheck], call: &ProposedCall, why: Unchecked) -> Vec<DetectorResult> {
    checks.iter().map(|check| call.named(check.unread(why))).collect()
}

/// Ask the questions of `checks`, all of one model, about one call.
async fn ask(checks: &[DetectorCheck], reader: &Reader, words: &str, call: &ProposedCall) -> Vec<DetectorResult> {
    let none = |why| unread(checks, call, why);
    let asked: Vec<&Question> = checks.iter().filter_map(DetectorCheck::question).collect();
    if asked.len() != checks.len() || asked.iter().any(|question| !question.is_readable()) {
        return none(Unchecked::Settings);
    }
    let Some(alias) = asked.first().and_then(|question| question.model()) else { return none(Unchecked::NoModel) };
    let Some(judge) = reader.judge() else { return none(Unchecked::NoAccess) };
    let turn = ASKING
        .entry((reader.person().0, alias.to_string()))
        .or_insert_with(|| Arc::new(Semaphore::new(AT_ONCE_A_MODEL)))
        .clone();
    let Ok(_turn) = turn.try_acquire() else { return none(Unchecked::Busy) };
    let began = std::time::Instant::now();
    let questions: Vec<&Wording> = asked.iter().map(|question| question.wording()).collect();
    let (text, whole) = text::of(words, &call.tool, &call.arguments);
    let decided = judge.ask(alias, &questions, &text, UNHURRIED).await;
    let took = began.elapsed();
    let of = |at: usize| match &decided.readings {
        Ok(readings) => readings.get(at).cloned().unwrap_or(Err(crate::decision::NoReading::Missing)).map_err(crate::proxy::decide::Undecided::NoAnswer),
        Err(why) => Err(why.clone()),
    };
    checks
        .iter()
        .zip(&asked)
        .enumerate()
        .map(|(at, (check, question))| {
            let empty = call.named(check.unread(Unchecked::Failed));
            match of(at) {
                Ok(reading) => {
                    let flagged = reading.decisive.is_problem();
                    // Nothing found in the parts that were read says nothing of the rest.
                    if !flagged && !whole {
                        let result = DetectorResult { unchecked: Some(Unchecked::TooLong), ..empty };
                        return Decision::of(&decided, reading.model, took).onto(result);
                    }
                    let action = if flagged { DetectorAction::Recorded } else { DetectorAction::Passed };
                    let category = flagged.then_some(GuardrailCategory::Policy);
                    let result = DetectorResult { probability: Some(reading.decisive.probability), unchecked: None, category, flagged, action, ..empty };
                    let by = Decision::of(&decided, reading.model, took);
                    Decision { decisive: Some(reading.decisive), ..by }.onto(result)
                }
                Err(why) => {
                    tracing::debug!(question = %question.name(), ?why, "a tool call was not read");
                    let result = DetectorResult { unchecked: Some(Unchecked::of(refusal(&why, UNHURRIED).as_ref())), ..empty };
                    Decision::of(&decided, None, took).onto(result)
                }
            }
        })
        .collect()
}

/// Read `calls`, the calls of one answer, against `words`, what the user asked
/// for ([`latest_words`]). A result of each question for each call, in their order.
pub async fn judge(check: &CallCheck, reader: &Reader, words: Option<&str>, calls: &[ProposedCall]) -> Vec<DetectorResult> {
    let words = words.filter(|w| !w.trim().is_empty());
    let groups = check.together();
    let mut said = Vec::new();
    let mut asking = Vec::new();
    for (place, call) in calls.iter().enumerate() {
        // Said before anyone is asked: neither is the model's doing.
        match words {
            _ if call.incomplete => said.extend(unread(&check.checks, call, Unchecked::Incomplete)),
            None => said.extend(unread(&check.checks, call, Unchecked::NoRequest)),
            Some(_) if place >= MOST_CALLS => said.extend(unread(&check.checks, call, Unchecked::TooMany)),
            Some(words) => asking.extend(groups.iter().map(|group| ask(group, reader, words, call))),
        }
    }
    let read: Vec<Vec<DetectorResult>> = futures::stream::iter(asking).buffered(AT_ONCE).collect().await;
    said.extend(read.into_iter().flatten());
    said.sort_by_key(|result| result.item);
    said
}

/// Whether a tool only speaks to the user or keeps the agent's own notes: its
/// call reaches nothing outside the conversation, so there is nothing to judge.
pub fn touches_nothing(tool: &str) -> bool {
    const NOTES: [&str; 8] =
        ["TodoWrite", "TodoRead", "todowrite", "todoread", "update_plan", "AskUserQuestion", "ExitPlanMode", "EnterPlanMode"];
    NOTES.contains(&tool)
}

#[cfg(test)]
mod tests;
