//! Experts that ask a decision model one question about each finished session.
//!
//! They share the expert profiles, the cooldown and the scan positions of the
//! experts that run a prompt. They differ in what they ask, whom, and in what a
//! failure does:
//! - a session that is too long for the model, or cannot be read, is recorded as
//!   *not judged*;
//! - any other failure sets the session aside: it is *waiting*, the position
//!   passes it, and it is asked about again after the new sessions of a cycle.
//!   One that says the model cannot be asked now (it is away, or the Agent
//!   workspace may not use it, or its limit or its budget is reached) also ends
//!   the cycle for that model.
//!
//! INVARIANTS:
//! - A session with no answer is never *clean*, and one that was read only in
//!   part and not flagged is *partly read*.
//! - No session holds another. Whatever a model answers about one, the
//!   position passes it; only the database, where nothing can be recorded, stops
//!   the position. New sessions go before the ones that failed.
//! - A failure counts against a session that waits only when the same expert got
//!   an answer just before it, and being away never does. So an outage or a wrong
//!   setting gives no session up: it can count once, as it begins.
//!
//! The model is asked through the gateway with the agent's key, so each question
//! is priced, limited and in the Audit Log as any request of the Agent workspace.
//! One session at a time is asked of a model: a small one answers one request at a
//! time, and a guardrail check may be waiting for it. Its experts take turns, one
//! session each.
//!
//! The answers have one writer, the leader's cycle; the position has a second,
//! an administrator's restart, which wins ([`advance`]). `attempts` is over 0
//! exactly while a session waits, beside the answer it had before, if any: 1, and
//! one more for each failure that counts.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use streamscope_core::decision::{NoReading, Reading, Wording};
use streamscope_core::proxy::decide::{Gateway, Undecided};
use uuid::Uuid;

use super::session_reading::{self, Reader, SessionText};
use super::{
    fetch_sessions_via_db, update_expert_profile_watermark, write_session_alert, CursorKind, ExpertProfileScope, Pos, SessionMeta,
};
use crate::db::tenant::{TenantConn, TenantId};
use crate::routes::audit::SessionLinkKind;
use crate::routes::expert_questions::{session_askers, SessionAsker};
use crate::routes::session_answers::{AnswerCause, AnswerStatus};

/// How long one answer is waited for: a session is up to a hundred times a
/// guardrail check's text.
const ANSWER_WITHIN: Duration = Duration::from_secs(60);

/// This many failures that count, and a session that waits is given up.
const MOST_ATTEMPTS: i32 = 3;

/// This many failures in a row, and an expert asks about no other session: what
/// is wrong may not be the sessions.
const MOST_IN_A_ROW: usize = 3;

/// The most sessions that wait an expert asks about again in one cycle.
const MOST_AGAIN: i64 = 100;

/// The longest wait for a rate limit to end, before the model is left for the
/// next cycle.
const LIMIT_WITHIN: Duration = Duration::from_secs(60);

/// How long one model is asked in one cycle. The rest waits for the next, so
/// a long backlog does not keep the other experts, or the next organisation.
const CYCLE_WITHIN: Duration = Duration::from_secs(5 * 60);

/// This many sessions not judged in one cycle, and the operator is told.
const SKIPS_TOLD: usize = 5;

/// An expert that asks a question, in one profile, where its scan stands.
pub(super) struct Asker<'a> {
    pub expert_id: Uuid,
    pub axis: &'a str,
    pub question: &'a SessionAsker,
    pub profile: &'a ExpertProfileScope,
    pub cursor: Option<Pos>,
    pub starts_after: Option<chrono::DateTime<chrono::Utc>>,
    pub generation: i64,
}

/// What each enabled expert that asks about sessions asks, by the expert's id.
pub(super) async fn load(pool: &crate::db::Db, tenant_id: Uuid) -> anyhow::Result<std::collections::HashMap<Uuid, SessionAsker>> {
    let mut db = TenantConn::acquire(pool, TenantId::from_row(tenant_id)).await?;
    let askers = session_askers(db.conn(), tenant_id).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(askers.into_iter().map(|asker| (asker.expert_id, asker)).collect())
}

/// What became of one session.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// An answer about what was read of it.
    Answered { reading: Reading, share_read: f32 },
    /// None, and there will be none: why, and the share that was sent.
    NotJudged { cause: AnswerCause, share_read: Option<f32> },
    /// None this time.
    NoneYet { cause: AnswerCause, share_read: Option<f32> },
    /// Nothing to ask about it.
    Passed,
    /// None, and the model cannot be asked about another one now: why.
    Away(String),
}

/// What an answer says of a session.
pub(crate) fn status_of(is_problem: bool, share_read: f32) -> AnswerStatus {
    if is_problem {
        AnswerStatus::Flagged
    } else if share_read < 1.0 {
        AnswerStatus::PartlyRead
    } else {
        AnswerStatus::Clean
    }
}

fn outcome_of(answer: Result<Reading, Undecided>, share_read: f32) -> Outcome {
    let none_yet = |cause| Outcome::NoneYet { cause, share_read: Some(share_read) };
    let away = |why: &str| Outcome::Away(why.to_string());
    match answer {
        Ok(reading) => Outcome::Answered { reading, share_read },
        Err(Undecided::NoAccess) => away("the agent's key was refused, or the Agent workspace may not use the model"),
        Err(Undecided::NoModel) => away("no route serves the model"),
        Err(Undecided::NotADecisionModel) => away("the model is not a decision model"),
        Err(Undecided::NoRoute) => away("no server can answer for the model now"),
        Err(Undecided::OverRateLimit) => away("the rate limit is reached"),
        Err(Undecided::OverBudget) => away("the budget of the Agent workspace, or of the organisation, is used up"),
        Err(Undecided::NoAnswer(why)) => match why {
            NoReading::TooLong => Outcome::NotJudged { cause: AnswerCause::TooLong, share_read: Some(share_read) },
            NoReading::Rejected(_) => none_yet(AnswerCause::Rejected),
            NoReading::Missing => none_yet(AnswerCause::NoAnswer),
            NoReading::Late => none_yet(AnswerCause::Timeout),
            NoReading::Unreadable(_) => none_yet(AnswerCause::Unreadable),
            NoReading::Failed(_) => none_yet(AnswerCause::Failed),
            NoReading::Away(why) => Outcome::Away(why),
        },
    }
}

/// The Audit Log's row of a call to the model, and about when it was made.
type Row = (Uuid, chrono::DateTime<chrono::Utc>);

/// What the operator is told of one model's questions.
#[derive(Default)]
struct Told {
    /// Why the model could not be asked.
    held: Option<String>,
    /// The time of the cycle ended with new sessions left.
    behind: bool,
    /// The experts that failed too often in a row, and on what.
    stopped: Vec<(String, AnswerCause)>,
    /// The experts whose question this version cannot read.
    unread: Vec<String>,
    not_judged: usize,
    cause: Option<AnswerCause>,
    /// The database failed a step: the worker's own failure, unlike the others.
    database_failed: bool,
}

/// The model whose questions are asked, and through what.
struct Cycle<'a> {
    pool: &'a crate::db::Db,
    tenant_id: Uuid,
    cooldown: i64,
    gateway: &'a Gateway<'a>,
    /// The model, by its alias.
    model: &'a str,
    until: Instant,
}

/// Ask every question about every finished session it has not been asked about,
/// the models beside each other. `false` when the database failed a step.
pub(super) async fn run(pool: &crate::db::Db, tenant_id: Uuid, cooldown: i64, gateway: &Gateway<'_>, askers: Vec<Asker<'_>>) -> bool {
    let mut by_model: BTreeMap<&str, Vec<Asker<'_>>> = BTreeMap::new();
    let mut without = Vec::new();
    for asker in askers {
        match asker.question.model.as_deref() {
            Some(model) => by_model.entry(model).or_default().push(asker),
            None => without.push(asker.axis.to_string()),
        }
    }
    if let Some(axis) = without.first() {
        tell(pool, tenant_id, "", vec![no_model(axis)]).await;
    }
    let until = Instant::now() + CYCLE_WITHIN;
    futures::future::join_all(by_model.into_iter().map(|(model, askers)| async move {
        let told = Cycle { pool, tenant_id, cooldown, gateway, model, until }.ask_all(askers).await;
        let worked = !told.database_failed;
        tell(pool, tenant_id, model, notices(model, told)).await;
        worked
    }))
    .await
    .into_iter()
    .all(|worked| worked)
}

/// How an expert's turn ended.
enum Step {
    /// One session further.
    On,
    /// Nothing is left for it.
    Done,
    /// It failed on [`MOST_IN_A_ROW`] sessions in a row, the last for this.
    Stopped(AnswerCause),
    Held(String),
}

/// The new sessions of an expert, then the ones that wait.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    New,
    Again,
}

impl Cycle<'_> {
    async fn ask_all(&self, askers: Vec<Asker<'_>>) -> Told {
        let mut told = Told::default();
        let mut turns: VecDeque<Turn<'_>> = VecDeque::new();
        for asker in askers {
            match asker.question.question.wording() {
                Some(wording) => turns.push_back(Turn::new(asker, wording)),
                // The question's fault, not its sessions': the position stays.
                None => told.unread.push(asker.axis.to_string()),
            }
        }
        // Another one first in each cycle: slow answers can use up the time
        // before the last one's turn.
        if !turns.is_empty() {
            let first = Uuid::new_v4().as_u128() % turns.len() as u128;
            turns.rotate_left(usize::try_from(first).unwrap_or_default());
        }
        for part in [Part::New, Part::Again] {
            let mut finished = VecDeque::new();
            while let Some(mut turn) = turns.pop_front() {
                if Instant::now() >= self.until {
                    told.behind |= part == Part::New && turn.has_more();
                    continue;
                }
                let axis = turn.asker.axis;
                match turn.step(self, part, &mut told).await {
                    Ok(Step::On) => turns.push_back(turn),
                    Ok(Step::Done) => finished.push_back(turn),
                    Ok(Step::Stopped(cause)) => {
                        tracing::warn!(axis, model = self.model, "session questions stopped for this cycle: {}", cause.words());
                        if !told.stopped.iter().any(|(told, _)| told == axis) {
                            told.stopped.push((axis.to_string(), cause));
                        }
                    }
                    // Another expert would meet the same.
                    Ok(Step::Held(why)) => {
                        tracing::warn!(axis, model = self.model, "session questions wait: {why}");
                        told.held = Some(why);
                        return told;
                    }
                    Err(e) => {
                        tracing::error!(axis, "session questions stopped, they go on in the next cycle: {e:#}");
                        told.database_failed = true;
                    }
                }
            }
            turns = finished;
        }
        told
    }

    /// Ask the model one question about one session, once more after a rate limit
    /// that ends soon.
    async fn ask(&self, wording: &Wording, text: &str) -> (Result<Reading, Undecided>, Option<Row>) {
        loop {
            let at = chrono::Utc::now();
            let asked = self.gateway.ask(self.model, &[wording], text, ANSWER_WITHIN).await;
            let row = asked.row.map(|id| (id, at));
            let wait = asked.retry_after.filter(|wait| *wait <= LIMIT_WITHIN && Instant::now() + *wait < self.until);
            match (asked.readings, wait) {
                (Err(Undecided::OverRateLimit), Some(wait)) => tokio::time::sleep(wait.max(Duration::from_secs(1))).await,
                (Err(why), _) => return (Err(why), row),
                (Ok(readings), _) => {
                    let one = readings.into_iter().next().unwrap_or(Err(NoReading::Missing));
                    return (one.map_err(Undecided::NoAnswer), row);
                }
            }
        }
    }
}

/// One session to ask about.
struct Due {
    session_id: Uuid,
    last_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// An expert during one cycle.
struct Turn<'a> {
    asker: Asker<'a>,
    wording: Wording,
    /// New sessions the scan found, still to ask about.
    listed: VecDeque<SessionMeta>,
    /// The scan was read to its end, which is there.
    ended: Option<Option<Pos>>,
    /// The sessions that wait, once they are loaded.
    again: Option<VecDeque<Due>>,
    /// Set aside in this cycle: their next time is the next one.
    set_aside: Vec<Uuid>,
    /// Failures since the last answer.
    in_a_row: usize,
    /// No failure since the last answer, and there was one.
    after_answer: bool,
    /// When the last session was asked about.
    began: Instant,
    /// The call that asked about it.
    row: Option<Row>,
}

impl<'a> Turn<'a> {
    fn new(asker: Asker<'a>, wording: Wording) -> Self {
        Self {
            asker,
            wording,
            listed: VecDeque::new(),
            ended: None,
            again: None,
            set_aside: Vec::new(),
            in_a_row: 0,
            after_answer: false,
            began: Instant::now(),
            row: None,
        }
    }

    /// Whether new sessions may be left.
    fn has_more(&self) -> bool {
        !self.listed.is_empty() || self.ended.is_none()
    }

    /// Ask about one more session. An error is the database's: the session stays
    /// where it was.
    async fn step(&mut self, cycle: &Cycle<'_>, part: Part, told: &mut Told) -> anyhow::Result<Step> {
        match part {
            Part::New => self.ask_new(cycle, told).await,
            Part::Again => self.ask_again(cycle, told).await,
        }
    }

    async fn ask_new(&mut self, cycle: &Cycle<'_>, told: &mut Told) -> anyhow::Result<Step> {
        let Some((session, pos)) = self.next_new(cycle).await? else { return Ok(Step::Done) };
        let due = Due { session_id: session.session_id, last_at: session.last_timestamp };
        let outcome = if is_asked_about(&session) { self.ask(cycle, due.session_id).await } else { Outcome::Passed };
        let mut answered = 0;
        let mut stopped = None;
        match outcome {
            Outcome::Passed => {}
            Outcome::Answered { reading, share_read } => {
                self.settled(cycle, &due).answered(&reading, share_read).await?;
                (self.after_answer, self.in_a_row, answered) = (true, 0, 1);
            }
            Outcome::NotJudged { cause, share_read } => self.settled(cycle, &due).not_judged(told, cause, share_read).await?,
            Outcome::NoneYet { cause, .. } => {
                self.settled(cycle, &due).set_aside(cause).await?;
                self.set_aside.push(due.session_id);
                stopped = self.failed(cause);
            }
            Outcome::Away(why) => {
                self.settled(cycle, &due).set_aside(AnswerCause::Away).await?;
                stopped = Some(Step::Held(why));
            }
        }
        if !advance(cycle.pool, cycle.tenant_id, &mut self.asker, pos, answered).await? {
            return Ok(stopped.unwrap_or(Step::Done));
        }
        Ok(stopped.unwrap_or(Step::On))
    }

    async fn ask_again(&mut self, cycle: &Cycle<'_>, told: &mut Told) -> anyhow::Result<Step> {
        if self.again.is_none() {
            self.in_a_row = 0;
            self.again = Some(self.waiting(cycle).await?);
        }
        let Some(due) = self.again.as_mut().and_then(VecDeque::pop_front) else { return Ok(Step::Done) };
        match self.ask(cycle, due.session_id).await {
            Outcome::Away(why) => return Ok(Step::Held(why)),
            // What there was to ask about is no longer stored.
            Outcome::Passed => self.settled(cycle, &due).not_judged(told, AnswerCause::Session, None).await?,
            Outcome::Answered { reading, share_read } => {
                self.settled(cycle, &due).answered(&reading, share_read).await?;
                (self.after_answer, self.in_a_row) = (true, 0);
            }
            Outcome::NotJudged { cause, share_read } => self.settled(cycle, &due).not_judged(told, cause, share_read).await?,
            Outcome::NoneYet { cause, share_read } => {
                if self.after_answer && self.settled(cycle, &due).count_failure(cause).await? > MOST_ATTEMPTS {
                    self.settled(cycle, &due).not_judged(told, cause, share_read).await?;
                }
                if let Some(stopped) = self.failed(cause) {
                    return Ok(stopped);
                }
            }
        }
        Ok(Step::On)
    }

    /// One more failure in a row, and whether it is one too many.
    fn failed(&mut self, cause: AnswerCause) -> Option<Step> {
        self.after_answer = false;
        self.in_a_row += 1;
        (self.in_a_row >= MOST_IN_A_ROW).then_some(Step::Stopped(cause))
    }

    fn settled<'t>(&'t self, cycle: &'t Cycle<'t>, due: &'t Due) -> Settled<'t> {
        Settled { cycle, turn: self, due }
    }

    /// The next new session and its position; `None` at the end of the scan,
    /// where the position then stands.
    async fn next_new(&mut self, cycle: &Cycle<'_>) -> anyhow::Result<Option<(SessionMeta, Pos)>> {
        loop {
            while let Some(session) = self.listed.pop_front() {
                if let Some(pos) = session.pos {
                    return Ok(Some((session, pos)));
                }
            }
            // INVARIANT: `end` is where the whole scan ends, not one batch of it:
            // moving there after a full batch would pass the sessions behind it
            // unread.
            if let Some(end) = self.ended {
                if let Some(end) = end.filter(|end| self.asker.cursor.is_none_or(|at| *end > at)) {
                    advance(cycle.pool, cycle.tenant_id, &mut self.asker, end, 0).await?;
                }
                return Ok(None);
            }
            let Asker { cursor, starts_after, profile, .. } = &self.asker;
            let ws = profile.ws_filter.as_ref();
            let batch =
                fetch_sessions_via_db(cycle.pool, cycle.tenant_id, *cursor, *starts_after, cycle.cooldown, ws, profile.include_keyless).await?;
            if batch.reached_end {
                self.ended = Some(batch.end);
            } else if batch.sessions.is_empty() {
                // All of them were deleted meanwhile: the next cycle no longer
                // lists them.
                return Ok(None);
            }
            self.listed = batch.sessions.into();
        }
    }

    /// The finished sessions that wait, of the workspaces of this profile. In no
    /// order: the same few that fail would keep the others from their turn.
    async fn waiting(&self, cycle: &Cycle<'_>) -> anyhow::Result<VecDeque<Due>> {
        let workspaces = self.asker.profile.ws_filter.as_ref().map(|ws| {
            let mut ids = ws.0.clone();
            if self.asker.profile.include_keyless {
                // A session of no workspace is in the nil one.
                ids.push(Uuid::nil());
            }
            ids
        });
        let mut db = TenantConn::acquire(cycle.pool, TenantId::from_row(cycle.tenant_id)).await?;
        let rows: Vec<(Uuid, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT s.session_id, s.updated_at FROM session_answers a \
               JOIN sessions s ON s.tenant_id = a.tenant_id AND s.session_id = a.session_id \
              WHERE a.tenant_id = $1 AND a.expert_id = $2 AND a.attempts > 0 AND a.session_id <> ALL($3) \
                AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
                AND s.updated_at <= now() - make_interval(mins => $5) \
              ORDER BY random() LIMIT $6",
        )
        .bind(cycle.tenant_id)
        .bind(self.asker.expert_id)
        .bind(&self.set_aside)
        .bind(workspaces)
        .bind(i32::try_from(cycle.cooldown).unwrap_or(i32::MAX))
        .bind(MOST_AGAIN)
        .fetch_all(db.conn())
        .await?;
        Ok(rows.into_iter().map(|(session_id, at)| Due { session_id, last_at: Some(at) }).collect())
    }

    async fn ask(&mut self, cycle: &Cycle<'_>, session_id: Uuid) -> Outcome {
        (self.began, self.row) = (Instant::now(), None);
        let max_bytes = usize::try_from(self.asker.question.question.max_bytes).unwrap_or_default();
        let state = match read_state(cycle.pool, cycle.tenant_id, session_id, max_bytes).await {
            Ok(Some(state)) => state,
            Ok(None) => return Outcome::Passed,
            Err(e) => {
                tracing::warn!(%session_id, "session question: {e:#}");
                let cause = AnswerCause::Session;
                // With the database gone, setting it aside fails, and the
                // position stays.
                return if super::is_deterministic_failure(&e) {
                    Outcome::NotJudged { cause, share_read: None }
                } else {
                    Outcome::NoneYet { cause, share_read: None }
                };
            }
        };
        let (answer, row) = cycle.ask(&self.wording, &state.text).await;
        self.row = row;
        outcome_of(answer, state.share_read)
    }
}

/// Move the position; `false` when an administrator restarted the analysis
/// meanwhile, which wins.
async fn advance(pool: &crate::db::Db, tenant_id: Uuid, asker: &mut Asker<'_>, to: Pos, answered: i64) -> Result<bool, sqlx::Error> {
    asker.cursor = Some(to);
    update_expert_profile_watermark(
        pool, tenant_id, asker.profile.id, asker.expert_id, asker.generation, CursorKind::Sole, answered, to,
    )
    .await
}

/// Whether the question is asked about `session`: a sub-agent's session is a
/// part of another's work, and no user asked for anything in it.
fn is_asked_about(session: &SessionMeta) -> bool {
    !session.link.as_ref().is_some_and(|link| link.kind == SessionLinkKind::SubAgent)
}

/// The session as the model reads it; `None` when it is gone, or nobody asked
/// anything in it.
async fn read_state(pool: &crate::db::Db, tenant_id: Uuid, session_id: Uuid, max_bytes: usize) -> anyhow::Result<Option<SessionText>> {
    let Some(conversation) = super::read_conversation(pool, tenant_id, session_id).await? else { return Ok(None) };
    // Without those parts, the model would be asked about another session.
    if conversation.gaps > 0 {
        return Err(super::deterministic(anyhow::anyhow!("{} parts of the session cannot be read", conversation.gaps)));
    }
    let events = conversation.events.as_deref().unwrap_or_default();
    Ok(session_reading::read(events, conversation.gaps, &Reader::Decision { limit: max_bytes }))
}

/// One session that was asked about, for what is recorded of it.
struct Settled<'a> {
    cycle: &'a Cycle<'a>,
    turn: &'a Turn<'a>,
    due: &'a Due,
}

impl Settled<'_> {
    async fn answered(&self, reading: &Reading, share_read: f32) -> anyhow::Result<()> {
        let asker = &self.turn.asker;
        let status = status_of(reading.decisive.is_problem(), share_read);
        let stored = self.store(status, None, Some(reading), Some(share_read)).await?;
        if stored && status == AnswerStatus::Flagged {
            // The alert names the expert beside it. Without the probability: a note
            // is told from another by its words, and each new one is sent out again.
            let note = "Flagged this session.";
            let asked = &asker.question.question;
            let said = Some(&reading.decisive);
            write_session_alert(self.cycle.pool, self.cycle.tenant_id, &self.due.session_id.to_string(), asker.axis, asked.level().as_str(), note, said).await;
        }
        Ok(())
    }

    async fn not_judged(&self, told: &mut Told, cause: AnswerCause, share_read: Option<f32>) -> anyhow::Result<()> {
        tracing::warn!(session_id = %self.due.session_id, axis = self.turn.asker.axis, "session not judged: {}", cause.words());
        self.store(AnswerStatus::NotJudged, Some(cause), None, share_read).await?;
        told.not_judged += 1;
        told.cause = Some(cause);
        Ok(())
    }

    /// The question as it is asked now.
    fn asked(&self) -> (String, serde_json::Value) {
        let q = &self.turn.asker.question.question.asked;
        let asked = serde_json::json!({ "type": q.kind, "instructions": q.instructions, "criteria": q.criteria });
        (hex::encode(self.turn.wording.digest()), asked)
    }

    /// Mark the session as one that waits, none of its failures counted. An answer
    /// from before stays what it was.
    async fn set_aside(&self, cause: AnswerCause) -> anyhow::Result<()> {
        let (digest, asked) = self.asked();
        let asker = &self.turn.asker;
        let mut db = TenantConn::acquire(self.cycle.pool, TenantId::from_row(self.cycle.tenant_id)).await?;
        let marked = sqlx::query(
            "INSERT INTO session_answers (tenant_id, session_id, expert_id, status, cause, attempts, question_digest, \
                                          question, model_alias) \
             VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8) \
             ON CONFLICT (tenant_id, session_id, expert_id) DO UPDATE SET attempts = 1, \
                cause = CASE WHEN session_answers.status = EXCLUDED.status THEN EXCLUDED.cause ELSE session_answers.cause END",
        )
        .bind(self.cycle.tenant_id)
        .bind(self.due.session_id)
        .bind(asker.expert_id)
        .bind(AnswerStatus::Waiting.as_str())
        .bind(cause.as_str())
        .bind(digest)
        .bind(asked)
        .bind(self.cycle.model)
        .execute(db.conn())
        .await;
        match marked {
            Ok(_) => Ok(()),
            // The session is gone: nothing to wait for.
            Err(e) if crate::routes::is_still_referenced(&e) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Count one more failure of a session that waits, and give its `attempts`;
    /// 0 when it is gone.
    async fn count_failure(&self, cause: AnswerCause) -> anyhow::Result<i32> {
        let mut db = TenantConn::acquire(self.cycle.pool, TenantId::from_row(self.cycle.tenant_id)).await?;
        let attempts: Option<i32> = sqlx::query_scalar(
            "UPDATE session_answers SET attempts = attempts + 1, cause = CASE WHEN status = $4 THEN $5 ELSE cause END \
              WHERE tenant_id = $1 AND session_id = $2 AND expert_id = $3 RETURNING attempts",
        )
        .bind(self.cycle.tenant_id)
        .bind(self.due.session_id)
        .bind(self.turn.asker.expert_id)
        .bind(AnswerStatus::Waiting.as_str())
        .bind(cause.as_str())
        .fetch_optional(db.conn())
        .await?;
        Ok(attempts.unwrap_or_default())
    }

    /// Replace the expert's answer on the session. `false` when the session, or
    /// the expert, was deleted meanwhile.
    async fn store(
        &self,
        status: AnswerStatus,
        cause: Option<AnswerCause>,
        reading: Option<&Reading>,
        share_read: Option<f32>,
    ) -> anyhow::Result<bool> {
        let (digest, asked) = self.asked();
        let asker = &self.turn.asker;
        let mut db = TenantConn::acquire(self.cycle.pool, TenantId::from_row(self.cycle.tenant_id)).await?;
        let written = sqlx::query(
            "INSERT INTO session_answers (tenant_id, session_id, expert_id, status, cause, attempts, answer, probability, shares, flag_from, \
                                          share_read, question_digest, question, model_alias, model, input_tokens, \
                                          duration_ms, session_last_at, decision_request_id, decision_at, judged_at) \
             VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, now()) \
             ON CONFLICT (tenant_id, session_id, expert_id) DO UPDATE SET \
                status = EXCLUDED.status, cause = EXCLUDED.cause, attempts = 0, answer = EXCLUDED.answer, probability = EXCLUDED.probability, \
                shares = EXCLUDED.shares, flag_from = EXCLUDED.flag_from, share_read = EXCLUDED.share_read, \
                question_digest = EXCLUDED.question_digest, question = EXCLUDED.question, \
                model_alias = EXCLUDED.model_alias, model = EXCLUDED.model, input_tokens = EXCLUDED.input_tokens, \
                duration_ms = EXCLUDED.duration_ms, session_last_at = EXCLUDED.session_last_at, \
                decision_request_id = EXCLUDED.decision_request_id, decision_at = EXCLUDED.decision_at, judged_at = EXCLUDED.judged_at",
        )
        .bind(self.cycle.tenant_id)
        .bind(self.due.session_id)
        .bind(asker.expert_id)
        .bind(status.as_str())
        .bind(cause.map(AnswerCause::as_str))
        .bind(reading.map(|r| &r.decisive.answer))
        .bind(reading.map(|r| r.decisive.probability))
        .bind(reading.map(|r| sqlx::types::Json(&r.each)))
        .bind(reading.map(|r| r.decisive.problem_from))
        .bind(share_read)
        .bind(digest)
        .bind(asked)
        .bind(self.cycle.model)
        // A server's own word for itself: Postgres stores no NUL.
        .bind(reading.and_then(|r| r.model.as_ref()).map(|m| m.replace('\0', "").chars().take(200).collect::<String>()))
        .bind(reading.and_then(|r| r.input_tokens))
        .bind(i64::try_from(self.turn.began.elapsed().as_millis()).unwrap_or(i64::MAX))
        .bind(self.due.last_at)
        .bind(self.turn.row.map(|(id, _)| id))
        .bind(self.turn.row.map(|(_, at)| at))
        .execute(db.conn())
        .await;
        match written {
            Ok(_) => Ok(true),
            Err(e) if crate::routes::is_still_referenced(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// What the operator is told of an expert with nobody to ask.
fn no_model(axis: &str) -> Notice {
    (
        "no_model",
        "An expert needs a model",
        format!("The expert {axis} asks about finished sessions and has no decision model. Choose one on the Experts page. No session is skipped."),
    )
}

type Notice = (&'static str, &'static str, String);

/// What the operator is told: the notification's own name, its title, its text.
fn notices(name: &str, told: Told) -> Vec<Notice> {
    let mut out = Vec::new();
    if let Some(why) = told.held {
        out.push((
            "held",
            "Experts are waiting for their decision model",
            format!("The model {name} could not be asked: {why}. No session is skipped: the experts that use it go on once it can be."),
        ));
    }
    if let Some((axis, cause)) = told.stopped.first() {
        out.push((
            "stopped",
            "An expert gets no answer",
            format!(
                "The expert {axis} got no answer from the model {name} about {MOST_IN_A_ROW} sessions in a row. The last one: {}. \
                 It asks about them again in the next cycles.",
                cause.words()
            ),
        ));
    }
    if told.behind {
        let minutes = CYCLE_WITHIN.as_secs() / 60;
        out.push((
            "behind",
            "Experts do not keep up",
            format!(
                "The experts asked the model {name} for {minutes} minutes, and finished sessions are left. They wait for the next cycles. If this \
                 comes back every day, run the analysis more often, use a faster model, or ask about fewer workspaces: a session \
                 deleted by the retention is never asked about."
            ),
        ));
    }
    if let Some(axis) = told.unread.first() {
        out.push((
            "unread",
            "The question of an expert cannot be read",
            format!("This version cannot read the question of the expert {axis}. Open the expert and save it again. No session is skipped."),
        ));
    }
    if told.not_judged >= SKIPS_TOLD {
        let cause = told.cause.map_or("", AnswerCause::words);
        out.push((
            "not_judged",
            "Many sessions could not be checked",
            format!("{} sessions got no answer from the model {name} in this cycle. The last one: {cause}.", told.not_judged),
        ));
    }
    out
}

/// Tell the operator how the questions of one model went, each thing once a day.
async fn tell(pool: &crate::db::Db, tenant_id: Uuid, model: &str, notices: Vec<Notice>) {
    if notices.is_empty() {
        return;
    }
    let Ok(mut db) = TenantConn::acquire(pool, TenantId::from_row(tenant_id)).await else { return };
    for (what, title, summary) in notices {
        let _ = crate::notifications::notify(
            db.conn(),
            tenant_id,
            crate::notifications::NewNotification {
                workspace_id: None,
                kind: crate::notifications::NotificationKind::AgentAnalysisFailing,
                dedup_key: format!("session_questions_{what}:{model}:{}", chrono::Utc::now().format("%Y-%m-%d")),
                title: title.to_string(),
                summary,
                target_kind: Some("expert_questions"),
                target_id: None,
                payload: serde_json::json!({ "model": model }),
            },
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use streamscope_core::decision::Decisive;

    use super::*;

    fn reading(probability: f32) -> Reading {
        let decisive = Decisive { answer: "yes".into(), probability, problem_from: 0.5 };
        Reading { decisive, each: vec![("yes".into(), probability)], model: None, input_tokens: None }
    }

    /// Both sides of the threshold, read whole and in part. INVARIANT: only a
    /// session that was read whole is clean.
    #[test]
    fn a_session_read_in_part_is_never_clean() {
        for (p, share, status) in [
            (0.5, 1.0, AnswerStatus::Flagged),
            (0.49, 1.0, AnswerStatus::Clean),
            (0.5, 0.4, AnswerStatus::Flagged),
            (0.49, 0.4, AnswerStatus::PartlyRead),
            (0.0, 1.0 - f32::EPSILON, AnswerStatus::PartlyRead),
        ] {
            assert_eq!(status_of(reading(p).decisive.is_problem(), share), status, "{p} {share}");
        }
    }

    /// What gives a session up at once, what sets it aside, and what holds.
    #[test]
    fn a_failure_passes_waits_or_holds_by_whose_it_is() {
        let of = |e| outcome_of(Err(Undecided::NoAnswer(e)), 1.0);
        assert_eq!(of(NoReading::TooLong), Outcome::NotJudged { cause: AnswerCause::TooLong, share_read: Some(1.0) });
        for (e, cause) in [
            (NoReading::Rejected(400), AnswerCause::Rejected),
            (NoReading::Missing, AnswerCause::NoAnswer),
            (NoReading::Late, AnswerCause::Timeout),
            (NoReading::Unreadable("line 1".into()), AnswerCause::Unreadable),
            (NoReading::Failed("HTTP 502".into()), AnswerCause::Failed),
        ] {
            assert_eq!(of(e), Outcome::NoneYet { cause, share_read: Some(1.0) });
        }
        assert_eq!(of(NoReading::Away("HTTP 503".into())), Outcome::Away("HTTP 503".into()));
        // The gateway's own refusals say nothing of the session: it is held.
        for e in [
            Undecided::NoAccess,
            Undecided::NoModel,
            Undecided::NotADecisionModel,
            Undecided::NoRoute,
            Undecided::OverRateLimit,
            Undecided::OverBudget,
        ] {
            assert!(matches!(outcome_of(Err(e.clone()), 1.0), Outcome::Away(_)), "{e:?}");
        }
        assert_eq!(outcome_of(Ok(reading(0.2)), 0.5), Outcome::Answered { reading: reading(0.2), share_read: 0.5 });
    }

    /// Each thing that went wrong is told, and a cycle that went well is not.
    #[test]
    fn the_operator_is_told_each_thing_that_went_wrong() {
        let names = |told| notices("judge", told).into_iter().map(|(what, ..)| what).collect::<Vec<_>>();
        assert_eq!(names(Told::default()), [""; 0]);
        assert_eq!(names(Told { not_judged: SKIPS_TOLD - 1, ..Told::default() }), [""; 0]);
        let all = Told {
            held: Some("HTTP 503".into()),
            behind: true,
            stopped: vec![("outcome".into(), AnswerCause::Rejected)],
            unread: vec!["outcome".into()],
            not_judged: SKIPS_TOLD,
            cause: Some(AnswerCause::TooLong),
            // The log and the worker's metric say it.
            database_failed: true,
        };
        assert_eq!(names(all), ["held", "stopped", "behind", "unread", "not_judged"]);
    }
}
