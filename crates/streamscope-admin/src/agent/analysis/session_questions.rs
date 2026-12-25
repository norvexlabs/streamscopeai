//! Experts that ask a decision model one question about each finished session.
//!
//! They share the expert profiles, the cooldown and the scan positions of the
//! experts that run a prompt. They differ in what they ask, whom, and in what a
//! failure does:
//! - a session that is too long for the model, or cannot be read, is recorded as
//!   *not judged*;
//! - any other failure sets the session aside: it is *waiting*, the position
//!   passes it, and it is asked about again after the new sessions of a cycle.
//!   One that says the detector is away also ends the cycle for that detector.
//!
//! INVARIANTS:
//! - A session with no answer is never *clean*, and one that was read only in
//!   part and not flagged is *partly read*.
//! - No session holds another. Whatever a detector answers about one, the
//!   position passes it; only the database, where nothing can be recorded, stops
//!   the position. New sessions go before the ones that failed.
//! - A failure counts against a session that waits only when the same expert got
//!   an answer just before it, and being away never does. So an outage or a wrong
//!   setting gives no session up: it can count once, as it begins.
//!
//! One session at a time is asked of a detector: a small one answers one request
//! at a time, and a guardrail check may be waiting for it. Its experts take
//! turns, one session each.
//!
//! The answers have one writer, the leader's cycle; the position has a second,
//! an administrator's restart, which wins ([`advance`]). `attempts` is over 0
//! exactly while a session waits, beside the answer it had before, if any: 1, and
//! one more for each failure that counts.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use streamscope_core::decision::{ask_whole, NoReading, Reading, StoredQuestion, Wording};
use streamscope_core::guardrail::Detector;
use uuid::Uuid;

use super::session_reading::{self, Reader, SessionText};
use super::{
    fetch_sessions_via_db, update_expert_profile_watermark, write_session_alert, CursorKind, ExpertProfileScope, Pos, SessionMeta,
};
use crate::db::tenant::{TenantConn, TenantId};
use crate::routes::audit::SessionLinkKind;
use crate::routes::session_answers::{AnswerCause, AnswerStatus};

/// The input type of an expert that asks a question, its only one.
pub(crate) const INPUT_TYPE: &str = "session_question";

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

/// How long one detector is asked in one cycle. The rest waits for the next, so
/// a long backlog does not keep the other experts, or the next organisation.
const CYCLE_WITHIN: Duration = Duration::from_secs(5 * 60);

/// This many sessions not judged in one cycle, and the operator is told.
const SKIPS_TOLD: usize = 5;

/// What an expert asks.
#[derive(Debug, Clone)]
pub(super) struct SessionQuestion {
    question: StoredQuestion,
    detector_id: Uuid,
    flag_from: f32,
    max_bytes: usize,
    /// The level of the alert a flagged session raises.
    alert: Option<String>,
}

/// An expert that asks a question, in one profile, where its scan stands.
pub(super) struct Asker<'a> {
    pub expert_id: Uuid,
    pub axis: &'a str,
    pub question: &'a SessionQuestion,
    pub profile: &'a ExpertProfileScope,
    pub cursor: Option<Pos>,
    pub starts_after: Option<chrono::DateTime<chrono::Utc>>,
    pub generation: i64,
}

/// What each enabled expert that asks a question asks, by the expert's id.
pub(super) async fn load(pool: &crate::db::Db, tenant_id: Uuid) -> anyhow::Result<std::collections::HashMap<Uuid, SessionQuestion>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        expert_id: Uuid,
        detector_id: Uuid,
        flag_from: f32,
        max_bytes: i32,
        alert: Option<String>,
        id: Uuid,
        name: String,
        kind: String,
        instructions: String,
        criteria: Option<serde_json::Value>,
        counts: Option<serde_json::Value>,
    }
    let mut db = TenantConn::acquire(pool, TenantId::from_row(tenant_id)).await?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT e.id AS expert_id, e.question_detector_id AS detector_id, e.question_flag_from AS flag_from, \
                e.question_max_bytes AS max_bytes, e.question_alert AS alert, \
                q.id, q.name, q.type AS kind, q.instructions, q.criteria, q.counts \
           FROM agent_experts e \
           JOIN detector_questions q ON q.tenant_id = e.tenant_id AND q.id = e.question_id \
          WHERE e.tenant_id = $1 AND e.enabled AND NOT e.suppressed AND $2 = ANY(e.input_types)",
    )
    .bind(tenant_id)
    .bind(INPUT_TYPE)
    .fetch_all(db.conn())
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let question =
                StoredQuestion { id: r.id, name: r.name, kind: r.kind, instructions: r.instructions, criteria: r.criteria, counts: r.counts };
            let max_bytes = usize::try_from(r.max_bytes).unwrap_or_default();
            (r.expert_id, SessionQuestion { question, detector_id: r.detector_id, flag_from: r.flag_from, max_bytes, alert: r.alert })
        })
        .collect())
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
    /// None, and the detector cannot be asked about another one now: why.
    Away(String),
}

/// What an answer says of a session.
pub(crate) fn status_of(probability: f32, flag_from: f32, share_read: f32) -> AnswerStatus {
    if probability >= flag_from {
        AnswerStatus::Flagged
    } else if share_read < 1.0 {
        AnswerStatus::PartlyRead
    } else {
        AnswerStatus::Clean
    }
}

fn outcome_of(answer: Result<Reading, NoReading>, share_read: f32) -> Outcome {
    let none_yet = |cause| Outcome::NoneYet { cause, share_read: Some(share_read) };
    match answer {
        Ok(reading) => Outcome::Answered { reading, share_read },
        Err(NoReading::TooLong) => Outcome::NotJudged { cause: AnswerCause::TooLong, share_read: Some(share_read) },
        Err(NoReading::Rejected(_)) => none_yet(AnswerCause::Rejected),
        Err(NoReading::Missing) => none_yet(AnswerCause::NoAnswer),
        Err(NoReading::Late) => none_yet(AnswerCause::Timeout),
        Err(NoReading::Unreadable(_)) => none_yet(AnswerCause::Unreadable),
        Err(NoReading::Failed(_)) => none_yet(AnswerCause::Failed),
        Err(NoReading::Away(why)) => Outcome::Away(why),
    }
}

/// What the operator is told of one detector's questions.
#[derive(Default)]
struct Told {
    /// Why the detector could not be asked.
    held: Option<String>,
    /// The time of the cycle ended with new sessions left.
    behind: bool,
    /// The experts that failed too often in a row, and on what.
    stopped: Vec<(String, AnswerCause)>,
    /// The experts whose question this version cannot read.
    unread: Vec<String>,
    not_judged: usize,
    cause: Option<AnswerCause>,
}

/// The detector whose questions are asked, and where.
struct Cycle<'a> {
    pool: &'a crate::db::Db,
    tenant_id: Uuid,
    cooldown: i64,
    detector: &'a Detector,
    detector_name: &'a str,
}

/// Ask every question about every finished session it has not been asked about,
/// the detectors beside each other.
pub(super) async fn run(pool: &crate::db::Db, tenant_id: Uuid, cooldown: i64, askers: Vec<Asker<'_>>) {
    let mut by_detector: BTreeMap<Uuid, Vec<Asker<'_>>> = BTreeMap::new();
    for asker in askers {
        by_detector.entry(asker.question.detector_id).or_default().push(asker);
    }
    futures::future::join_all(by_detector.into_iter().map(|(id, askers)| async move {
        match open(pool, tenant_id, id).await {
            Ok((name, detector)) => {
                let told = Cycle { pool, tenant_id, cooldown, detector: &detector, detector_name: &name }.ask_all(askers).await;
                tell(pool, tenant_id, id, &name, told).await;
            }
            Err(e) => tracing::error!(detector = %id, "session questions: the detector could not be loaded: {e}"),
        }
    }))
    .await;
}

async fn open(pool: &crate::db::Db, tenant_id: Uuid, id: Uuid) -> anyhow::Result<(String, Detector)> {
    let mut db = TenantConn::acquire(pool, TenantId::from_row(tenant_id)).await?;
    let stored = crate::routes::detectors::load_stored(db.conn(), tenant_id, id).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    // It may sit behind a CA a super-admin uploaded.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    let detector = Detector::open(&stored, streamscope_core::crypto::get_encryption_key().as_ref());
    Ok((stored.name, detector))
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
        let until = Instant::now() + CYCLE_WITHIN;
        let mut turns: VecDeque<Turn<'_>> = VecDeque::new();
        for asker in askers {
            match Wording::stored(&asker.question.question).filter(|w| w.answers.check(&w.instructions).is_ok()) {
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
                if Instant::now() >= until {
                    told.behind |= part == Part::New && turn.has_more();
                    continue;
                }
                let axis = turn.asker.axis;
                match turn.step(self, part, &mut told).await {
                    Ok(Step::On) => turns.push_back(turn),
                    Ok(Step::Done) => finished.push_back(turn),
                    Ok(Step::Stopped(cause)) => {
                        tracing::warn!(axis, detector = self.detector_name, "session questions stopped for this cycle: {}", cause.words());
                        if !told.stopped.iter().any(|(told, _)| told == axis) {
                            told.stopped.push((axis.to_string(), cause));
                        }
                    }
                    // Another expert would meet the same.
                    Ok(Step::Held(why)) => {
                        tracing::warn!(axis, detector = self.detector_name, "session questions wait: {why}");
                        told.held = Some(why);
                        return told;
                    }
                    Err(e) => tracing::error!(axis, "session questions stopped, they go on in the next cycle: {e:#}"),
                }
            }
            turns = finished;
        }
        told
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
        if !advance(cycle.pool, cycle.tenant_id, &mut self.asker, pos, answered).await {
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
                    advance(cycle.pool, cycle.tenant_id, &mut self.asker, end, 0).await;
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
        self.began = Instant::now();
        let state = match read_state(cycle.pool, cycle.tenant_id, session_id, self.asker.question.max_bytes).await {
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
        outcome_of(ask_whole(cycle.detector, &self.wording, &state.text, ANSWER_WITHIN).await, state.share_read)
    }
}

/// Move the position; `false` when an administrator restarted the analysis
/// meanwhile, which wins.
async fn advance(pool: &crate::db::Db, tenant_id: Uuid, asker: &mut Asker<'_>, to: Pos, answered: i64) -> bool {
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

/// A trial of a question on one session, recorded nowhere.
pub(crate) struct Trial {
    pub reading: Result<Reading, NoReading>,
    pub share_read: f32,
}

/// `None` when nobody asked anything in the session.
pub(crate) async fn try_on_session(
    pool: &crate::db::Db,
    tenant_id: Uuid,
    detector: &Detector,
    wording: &Wording,
    session_id: Uuid,
    max_bytes: usize,
) -> anyhow::Result<Option<Trial>> {
    let Some(state) = read_state(pool, tenant_id, session_id, max_bytes).await? else { return Ok(None) };
    let reading = ask_whole(detector, wording, &state.text, ANSWER_WITHIN).await;
    Ok(Some(Trial { reading, share_read: state.share_read }))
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
        let status = status_of(reading.probability, asker.question.flag_from, share_read);
        let stored = self.store(status, None, Some(reading), Some(share_read)).await?;
        if stored && status == AnswerStatus::Flagged && let Some(level) = &asker.question.alert {
            // Without the probability: a note is told from another by its words,
            // and each new one is sent out again.
            let note = format!("The answer to the question \"{}\" is a finding.", asker.question.question.name);
            write_session_alert(self.cycle.pool, self.cycle.tenant_id, &self.due.session_id.to_string(), asker.axis, level, &note).await;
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
        let q = &self.turn.asker.question.question;
        let asked = serde_json::json!({ "type": q.kind, "instructions": q.instructions, "criteria": q.criteria, "counts": q.counts });
        (hex::encode(self.turn.wording.digest()), asked)
    }

    /// Mark the session as one that waits, none of its failures counted. An answer
    /// from before stays what it was.
    async fn set_aside(&self, cause: AnswerCause) -> anyhow::Result<()> {
        let (digest, asked) = self.asked();
        let asker = &self.turn.asker;
        let mut db = TenantConn::acquire(self.cycle.pool, TenantId::from_row(self.cycle.tenant_id)).await?;
        let marked = sqlx::query(
            "INSERT INTO session_answers (tenant_id, session_id, expert_id, status, cause, attempts, flag_from, question_digest, \
                                          question_name, question, detector_name) \
             VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8, $9, $10) \
             ON CONFLICT (tenant_id, session_id, expert_id) DO UPDATE SET attempts = 1, \
                cause = CASE WHEN session_answers.status = EXCLUDED.status THEN EXCLUDED.cause ELSE session_answers.cause END",
        )
        .bind(self.cycle.tenant_id)
        .bind(self.due.session_id)
        .bind(asker.expert_id)
        .bind(AnswerStatus::Waiting.as_str())
        .bind(cause.as_str())
        .bind(asker.question.flag_from)
        .bind(digest)
        .bind(&asker.question.question.name)
        .bind(asked)
        .bind(self.cycle.detector_name)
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
            "INSERT INTO session_answers (tenant_id, session_id, expert_id, status, cause, attempts, probability, shares, flag_from, \
                                          share_read, question_digest, question_name, question, detector_name, model, input_tokens, \
                                          duration_ms, session_last_at, judged_at) \
             VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, now()) \
             ON CONFLICT (tenant_id, session_id, expert_id) DO UPDATE SET \
                status = EXCLUDED.status, cause = EXCLUDED.cause, attempts = 0, probability = EXCLUDED.probability, \
                shares = EXCLUDED.shares, flag_from = EXCLUDED.flag_from, share_read = EXCLUDED.share_read, \
                question_digest = EXCLUDED.question_digest, question_name = EXCLUDED.question_name, question = EXCLUDED.question, \
                detector_name = EXCLUDED.detector_name, model = EXCLUDED.model, input_tokens = EXCLUDED.input_tokens, \
                duration_ms = EXCLUDED.duration_ms, session_last_at = EXCLUDED.session_last_at, judged_at = EXCLUDED.judged_at",
        )
        .bind(self.cycle.tenant_id)
        .bind(self.due.session_id)
        .bind(asker.expert_id)
        .bind(status.as_str())
        .bind(cause.map(AnswerCause::as_str))
        .bind(reading.map(|r| r.probability))
        .bind(reading.map(|r| sqlx::types::Json(&r.each)))
        .bind(asker.question.flag_from)
        .bind(share_read)
        .bind(digest)
        .bind(&asker.question.question.name)
        .bind(asked)
        .bind(self.cycle.detector_name)
        // A server's own word for itself: Postgres stores no NUL.
        .bind(reading.and_then(|r| r.model.as_ref()).map(|m| m.replace('\0', "").chars().take(200).collect::<String>()))
        .bind(reading.and_then(|r| r.input_tokens))
        .bind(i64::try_from(self.turn.began.elapsed().as_millis()).unwrap_or(i64::MAX))
        .bind(self.due.last_at)
        .execute(db.conn())
        .await;
        match written {
            Ok(_) => Ok(true),
            Err(e) if crate::routes::is_still_referenced(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// What the operator is told: the notification's own name, its title, its text.
fn notices(name: &str, told: Told) -> Vec<(&'static str, &'static str, String)> {
    let mut out = Vec::new();
    if let Some(why) = told.held {
        out.push((
            "held",
            "Session questions are waiting for their detector",
            format!("The detector {name} did not answer: {why}. No session is skipped: the questions go on once it answers."),
        ));
    }
    if let Some((axis, cause)) = told.stopped.first() {
        out.push((
            "stopped",
            "Session questions get no answer",
            format!(
                "The expert {axis} got no answer from the detector {name} about {MOST_IN_A_ROW} sessions in a row. The last one: {}. \
                 It asks about them again in the next cycles.",
                cause.words()
            ),
        ));
    }
    if told.behind {
        let minutes = CYCLE_WITHIN.as_secs() / 60;
        out.push((
            "behind",
            "Session questions do not keep up",
            format!(
                "The detector {name} was asked for {minutes} minutes, and finished sessions are left. They wait for the next cycles. If this \
                 comes back every day, run the analysis more often, use a faster model, or ask about fewer workspaces: a session \
                 deleted by the retention is never asked about."
            ),
        ));
    }
    if let Some(axis) = told.unread.first() {
        out.push((
            "unread",
            "A session question cannot be read",
            format!("This version cannot read the question of the expert {axis}. Save the question again. No session is skipped."),
        ));
    }
    if told.not_judged >= SKIPS_TOLD {
        let cause = told.cause.map_or("", AnswerCause::words);
        out.push((
            "not_judged",
            "Many sessions could not be judged",
            format!("{} sessions got no answer from the detector {name} in this cycle. The last one: {cause}.", told.not_judged),
        ));
    }
    out
}

/// Tell the operator how the questions of one detector went, each thing once a
/// day.
async fn tell(pool: &crate::db::Db, tenant_id: Uuid, detector_id: Uuid, name: &str, told: Told) {
    let notices = notices(name, told);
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
                dedup_key: format!("session_questions_{what}:{detector_id}:{}", chrono::Utc::now().format("%Y-%m-%d")),
                title: title.to_string(),
                summary,
                target_kind: Some("agent_experts"),
                target_id: None,
                payload: serde_json::json!({ "detector_id": detector_id }),
            },
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(probability: f32) -> Reading {
        Reading { probability, each: vec![("yes".into(), probability)], model: None, input_tokens: None }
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
            assert_eq!(status_of(p, 0.5, share), status, "{p} {share}");
        }
    }

    /// What gives a session up at once, what sets it aside, and what holds.
    #[test]
    fn a_failure_passes_waits_or_holds_by_whose_it_is() {
        let of = |e| outcome_of(Err(e), 1.0);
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
        };
        assert_eq!(names(all), ["held", "stopped", "behind", "unread", "not_judged"]);
    }
}
