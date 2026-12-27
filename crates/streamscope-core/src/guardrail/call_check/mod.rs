//! What the experts say of the tool calls a model asks for.
//!
//! A caller holds a [`CallCheck`] (from the workspace's guardrail), hands it the
//! user's words and the calls ([`judge`]), and gets a result of each expert for
//! each call. The text the experts read and the limits are this module's.
//!
//! They read the user's words and the call, and nothing the model or a tool
//! wrote beside it: neither can then talk them round.
//!
//! INVARIANT: every call handed in has a result of every expert, and one that was
//! not read says why ([`Unchecked`]): it never reads as clean.

mod text;

use std::sync::{Arc, LazyLock};

use dashmap::DashMap;
use futures::StreamExt;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::checks::Checkpoint;
use super::expert::{refusal, Decision, Expert, ExpertAction, ExpertResult, Reader, Unchecked, MOST_IN_A_CALL, WITHIN};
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

static ASKING: LazyLock<DashMap<(Uuid, String), Arc<Semaphore>>> = LazyLock::new(DashMap::new);

/// The experts that read tool calls.
#[derive(Debug, Clone, PartialEq)]
pub struct CallCheck {
    experts: Vec<Arc<Expert>>,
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
    fn named(&self, result: ExpertResult) -> ExpertResult {
        ExpertResult {
            item: i32::try_from(self.index).unwrap_or(i32::MAX),
            tool_use_id: Some(self.id.clone()).filter(|id| !id.is_empty()),
            tool: Some(self.tool.clone()),
            ..result
        }
    }
}

impl CallCheck {
    pub(super) fn new(experts: Vec<Arc<Expert>>) -> Self {
        Self { experts }
    }

    /// `calls`, read by none of the experts.
    pub fn not_judged(&self, calls: &[ProposedCall], why: Unchecked) -> Vec<ExpertResult> {
        calls.iter().flat_map(|call| unread(&self.experts, call, why)).collect()
    }

    /// The experts that are asked in one call: of one model, and so many.
    fn together(&self) -> Vec<Vec<Arc<Expert>>> {
        let mut groups: Vec<Vec<Arc<Expert>>> = Vec::new();
        for expert in &self.experts {
            let fits = |g: &&mut Vec<Arc<Expert>>| {
                g.len() < MOST_IN_A_CALL && g[0].model() == expert.model() && g[0].is_readable() == expert.is_readable()
            };
            match groups.iter_mut().find(fits) {
                Some(group) => group.push(expert.clone()),
                None => groups.push(vec![expert.clone()]),
            }
        }
        groups
    }
}

fn unread(experts: &[Arc<Expert>], call: &ProposedCall, why: Unchecked) -> Vec<ExpertResult> {
    experts.iter().map(|expert| call.named(expert.unread(Checkpoint::ToolCalls, why))).collect()
}

/// Ask `experts`, all of one model, about one call.
async fn ask(experts: &[Arc<Expert>], reader: &Reader, words: &str, call: &ProposedCall) -> Vec<ExpertResult> {
    let none = |why| unread(experts, call, why);
    if experts.iter().any(|expert| !expert.is_readable()) {
        return none(Unchecked::Settings);
    }
    let Some(alias) = experts.first().and_then(|expert| expert.model()) else { return none(Unchecked::NoModel) };
    let Some(judge) = reader.judge() else { return none(Unchecked::NoAccess) };
    let turn = ASKING
        .entry((reader.tenant, alias.to_string()))
        .or_insert_with(|| Arc::new(Semaphore::new(AT_ONCE_A_MODEL)))
        .clone();
    let Ok(_turn) = turn.try_acquire() else { return none(Unchecked::Busy) };
    let began = std::time::Instant::now();
    let questions: Vec<&Wording> = experts.iter().map(|expert| expert.wording()).collect();
    let (text, whole) = text::of(words, &call.tool, &call.arguments);
    let decided = judge.ask(alias, &questions, &text, WITHIN).await;
    let took = began.elapsed();
    let of = |at: usize| match &decided.readings {
        Ok(readings) => readings.get(at).cloned().unwrap_or(Err(crate::decision::NoReading::Missing)).map_err(crate::proxy::decide::Undecided::NoAnswer),
        Err(why) => Err(why.clone()),
    };
    experts
        .iter()
        .enumerate()
        .map(|(at, expert)| {
            let empty = call.named(expert.unread(Checkpoint::ToolCalls, Unchecked::Failed));
            match of(at) {
                Ok(reading) => {
                    let flagged = reading.probability >= expert.flag_from();
                    // Nothing found in the parts that were read says nothing of the rest.
                    if !flagged && !whole {
                        let result = ExpertResult { unchecked: Some(Unchecked::TooLong), ..empty };
                        return Decision::of(&decided, reading.model, took).onto(result);
                    }
                    let action = if flagged { ExpertAction::Recorded } else { ExpertAction::Passed };
                    let result = ExpertResult { probability: Some(reading.probability), unchecked: None, flagged, action, ..empty };
                    Decision::of(&decided, reading.model, took).onto(result)
                }
                Err(why) => {
                    tracing::debug!(expert = %expert.name(), ?why, "a tool call was not read");
                    let result = ExpertResult { unchecked: Some(Unchecked::of(refusal(&why).as_ref())), ..empty };
                    Decision::of(&decided, None, took).onto(result)
                }
            }
        })
        .collect()
}

/// Read `calls`, the calls of one answer, against `words`, what the user asked
/// for ([`latest_words`]). A result of each expert for each call, in their order.
pub async fn judge(check: &CallCheck, reader: &Reader, words: Option<&str>, calls: &[ProposedCall]) -> Vec<ExpertResult> {
    let words = words.filter(|w| !w.trim().is_empty());
    let groups = check.together();
    let mut said = Vec::new();
    let mut asking = Vec::new();
    for (place, call) in calls.iter().enumerate() {
        // Said before anyone is asked: neither is the model's doing.
        match words {
            _ if call.incomplete => said.extend(unread(&check.experts, call, Unchecked::Incomplete)),
            None => said.extend(unread(&check.experts, call, Unchecked::NoRequest)),
            Some(_) if place >= MOST_CALLS => said.extend(unread(&check.experts, call, Unchecked::TooMany)),
            Some(words) => asking.extend(groups.iter().map(|group| ask(group, reader, words, call))),
        }
    }
    let read: Vec<Vec<ExpertResult>> = futures::stream::iter(asking).buffered(AT_ONCE).collect().await;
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
