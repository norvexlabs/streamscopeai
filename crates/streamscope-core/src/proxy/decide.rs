//! Decision models: `POST /v1/systemone`, one text and questions in,
//! probabilities out.
//!
//! A client's request takes the media path ([`super::media`]): what is
//! particular to this wire, for its bill and its row, is read here. The gateway
//! asks a question of its own with [`decide`]: the same request, made in process as
//! the built-in agent.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value};

use super::media::MediaEndpoint;
use crate::auth::{TenantRequestCtx, UserContext};
use crate::config::{TenantConfig, TenantId};
use crate::decision::{self, NoReading, Reading, Wording};
use crate::credential_header::CredentialHeader;
use crate::error::AppError;
use crate::guardrail::{DetectorResults, Judge, Reader};
use crate::http_body::{read_body_capped, sanitize_reqwest, CappedReadError};
use crate::ids::{UserId, WorkspaceId};
use crate::pricing::{Unit, Units};

/// Most bytes of a request's text, of its questions, and of the answers its row
/// keeps, each.
const MAX_CAPTURED: usize = 8_000;

/// Most of an answer read.
pub(super) const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

/// Most bytes one question, or one answer of no form known here, takes in the
/// row's rendered lines.
const MAX_LINE_PART: usize = 300;

/// What the answer says the request consumed.
pub(super) fn units(answer: &[u8]) -> Units {
    #[derive(serde::Deserialize)]
    struct Usage {
        #[serde(default)]
        input_tokens: Option<i64>,
        #[serde(default)]
        output_tokens: Option<i64>,
    }
    #[derive(serde::Deserialize)]
    struct Answer {
        #[serde(default)]
        usage: Option<Usage>,
    }
    let usage = serde_json::from_slice::<Answer>(answer).ok().and_then(|a| a.usage);
    let count = |of: fn(&Usage) -> Option<i64>| usage.as_ref().and_then(of).and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
    let mut units = Units::new();
    units.add(Unit::InputToken, count(|u| u.input_tokens));
    units.add(Unit::OutputToken, count(|u| u.output_tokens));
    units
}

/// How many questions the answer has an answer for.
pub(super) fn answered(answer: &[u8]) -> usize {
    let whole: Option<Value> = serde_json::from_slice(answer).ok();
    whole.as_ref().and_then(|a| a.get("answers")).and_then(Value::as_object).map_or(0, Map::len)
}

/// Whether the provider refused the request for what it says: no other model is
/// asked the same thing.
pub(super) fn is_the_callers(e: &AppError) -> bool {
    matches!(e, AppError::Upstream { status: 400 | 422, .. })
}

/// What a request's row keeps of it. Each part is bounded, and one that is cut
/// or left out says so.
#[derive(Default)]
pub(super) struct Captured {
    /// The text asked about; one that is no string is kept as its JSON.
    pub text: Option<String>,
    /// A line for each question: its words and its answer.
    pub lines: Option<String>,
    /// The model's own name and its answers, as they came.
    pub answers: Option<Value>,
    /// The questions as asked, and what else the request states.
    pub params: Map<String, Value>,
}

/// Read what the row keeps of `request` and, when it was answered, of `answer`.
pub(super) fn capture(request: &[u8], answer: Option<&[u8]>) -> Captured {
    let mut kept = Captured::default();
    let mut request = match serde_json::from_slice::<Value>(request) {
        Ok(Value::Object(request)) => request,
        _ => return kept,
    };
    kept.text = request.remove("state").map(|state| match state {
        Value::String(text) => super::truncate_with_marker(&text, MAX_CAPTURED),
        other => super::truncate_with_marker(&other.to_string(), MAX_CAPTURED),
    });
    request.remove("model");
    let answer: Option<Value> = answer.and_then(|a| serde_json::from_slice(a).ok());
    if let Some(answer) = answer {
        let none = Map::new();
        let questions = request.get("questions").and_then(Value::as_object).unwrap_or(&none);
        let answers = answer.get("answers").and_then(Value::as_object).unwrap_or(&none);
        let mut lines = String::new();
        for (id, question) in questions {
            if lines.len() > MAX_CAPTURED {
                break;
            }
            let words = question.get("instructions").and_then(Value::as_str).unwrap_or_default();
            let said = answers.get(id).map_or_else(|| "no answer".to_string(), said);
            lines.push_str(&format!("{}: {}\n→ {said}\n", super::truncate_with_marker(id, 64), super::truncate_with_marker(words, MAX_LINE_PART)));
        }
        kept.lines = (!lines.is_empty()).then(|| super::truncate_with_marker(lines.trim_end(), MAX_CAPTURED));
        let mut said = Map::new();
        for member in ["model", "answers"] {
            if let Some(v) = answer.get(member) {
                said.insert(member.to_string(), bounded(v.clone()));
            }
        }
        kept.answers = (!said.is_empty()).then_some(Value::Object(said));
    }
    // What the protocol names has a bound each; the rest, which a client may make
    // up, has one for all of it, names included.
    for name in ["questions", "assets"] {
        if let Some(stated) = request.remove(name).filter(|v| !v.is_null()) {
            kept.params.insert(name.to_string(), bounded(stated));
        }
    }
    request.retain(|_, v| !v.is_null());
    let rest = request.iter().map(|(name, v)| name.len() + v.to_string().len()).sum::<usize>();
    if rest > MAX_CAPTURED {
        kept.params.insert("left_out".to_string(), super::media::truncated_structured_placeholder(rest, MAX_CAPTURED));
    } else {
        kept.params.append(&mut request);
    }
    kept
}

fn bounded(v: Value) -> Value {
    let bytes = v.to_string().len();
    if bytes > MAX_CAPTURED { super::media::truncated_structured_placeholder(bytes, MAX_CAPTURED) } else { v }
}

/// One answer in a few words.
fn said(answer: &Value) -> String {
    let number = |key: &str| answer.get(key).and_then(Value::as_f64);
    if let Some(yes) = number("noul") {
        return format!("yes {yes:.2}");
    }
    if let Some(chosen) = answer.get("choice").and_then(Value::as_str) {
        let share = answer.get("probabilities").and_then(|p| p.get(chosen)).and_then(Value::as_f64);
        let chosen = super::truncate_with_marker(chosen, MAX_LINE_PART);
        return share.map_or_else(|| chosen.clone(), |p| format!("{chosen} {p:.2}"));
    }
    if let Some(level) = number("score") {
        return format!("score {level:.2}");
    }
    super::truncate_with_marker(&answer.to_string(), MAX_LINE_PART)
}

/// Why [`decide`] has no answer to any question.
#[derive(Debug, Clone, PartialEq)]
pub enum Undecided {
    /// The Agent workspace holds no live key of the built-in agent, so nothing
    /// says what it may use.
    NoAccess,
    /// The Agent workspace has no model of this name.
    NoModel,
    /// It has it, and it is no decision model.
    NotADecisionModel,
    /// The model has nowhere to be asked: no enabled endpoint serves it.
    NoRoute,
    /// The Agent workspace, or the agent itself, is over its rate limit.
    OverRateLimit,
    /// A budget it spends from is used up.
    OverBudget,
    /// It was asked, and this is what came of it.
    NoAnswer(NoReading),
}

/// What came of asking, and what it cost.
#[derive(Debug)]
pub struct Decided {
    /// The answer to each question, in order.
    pub readings: Result<Vec<Result<Reading, NoReading>>, Undecided>,
    /// The audit row this call wrote, by its request id and time; `None` when it
    /// wrote none: no agent to write it for, or out of time before anything was
    /// sent.
    pub row: Option<(uuid::Uuid, chrono::DateTime<chrono::Utc>)>,
    /// Already charged to the Agent workspace's budget, in the tenant's
    /// accounting currency. A call given up on is charged an estimate.
    pub cost: f64,
    /// `cost` is a floor: the model has no price, or what it counted has none.
    pub unpriced: bool,
}

/// A call the gateway makes itself: the id of its row, and what the row said
/// once there is one.
pub(super) struct Called {
    pub(super) request_id: uuid::Uuid,
    row: OnceLock<Wrote>,
}

#[derive(Clone, Copy)]
struct Wrote {
    at: chrono::DateTime<chrono::Utc>,
    cost: f64,
    unpriced: bool,
}

impl Called {
    /// `record` is this call's row, on its way to the audit trail.
    pub(super) fn wrote(&self, record: &crate::audit::AuditRecord) {
        let unpriced = record.badges.iter().any(|b| matches!(b, crate::audit::AuditBadge::Unpriced));
        let _ = self.row.set(Wrote { at: record.timestamp, cost: record.cost, unpriced });
    }
}

/// Ask the decision model `alias` the `questions` about `text`, in one call, as
/// the built-in agent: with the models the Agent workspace may use, within its
/// limits, on its budget. Within `within` in all, failover included.
///
/// It is a client's `POST /v1/systemone` made in process with the agent's key,
/// so it writes the row such a request writes, refusals too, under the agent and
/// its workspace: never under the person whose text is asked about. Nobody
/// waits for that row.
pub async fn decide(
    state: &Arc<super::AppState>,
    config: &Arc<TenantConfig>,
    alias: &str,
    questions: &[&Wording],
    text: &str,
    within: Duration,
) -> Decided {
    let Some(user) = agent(config) else {
        return Decided { readings: Err(Undecided::NoAccess), row: None, cost: 0.0, unpriced: false };
    };
    let called = Called { request_id: crate::ids::mint_request_id(), row: OnceLock::new() };
    let asked = super::media::ask_in_process(
        state.clone(),
        TenantRequestCtx { user, config: config.clone() },
        MediaEndpoint::Decisions,
        decision::request_body(Some(alias), text, questions).into(),
        &called,
    );
    let readings = match tokio::time::timeout(within, asked).await {
        Err(_) => Err(Undecided::NoAnswer(NoReading::Late)),
        Ok(Err(e)) => Err(undecided(&e)),
        Ok(Ok(answer)) => decision::read_answer(&answer, questions).map_err(|e| Undecided::NoAnswer(e.into())),
    };
    let wrote = called.row.get();
    Decided {
        readings,
        row: wrote.map(|w| (called.request_id, w.at)),
        cost: wrote.map_or(0.0, |w| w.cost),
        unpriced: wrote.is_some_and(|w| w.unpriced),
    }
}

/// The audit row of a decision request, on its answer and on its refusal.
pub const ROW_HEADER: &str = "x-streamscope-request-id";

/// On a refusal: why there is no answer ([`no_answer`]), where a status and a
/// provider's own words do not tell a text that is too long from a server that
/// is away.
pub const NO_ANSWER_HEADER: &str = "x-streamscope-no-answer";

/// What a client gets for a decision request: the answer or the refusal, with
/// the row it wrote.
pub(super) fn to_client(answer: Result<Response, AppError>, request_id: uuid::Uuid) -> Response {
    let why = answer.as_ref().err().map(|e| no_answer(&undecided(e)));
    let mut response = answer.unwrap_or_else(IntoResponse::into_response);
    if let Ok(id) = HeaderValue::from_bytes(request_id.to_string().as_bytes()) {
        response.headers_mut().insert(ROW_HEADER, id);
    }
    if let Some(why) = why {
        response.headers_mut().insert(NO_ANSWER_HEADER, HeaderValue::from_static(why));
    }
    response
}

/// The word [`NO_ANSWER_HEADER`] carries; [`refused`] reads it.
fn no_answer(why: &Undecided) -> &'static str {
    match why {
        Undecided::NoAccess => "no_access",
        Undecided::NoModel => "no_model",
        Undecided::NotADecisionModel => "not_a_decision_model",
        Undecided::NoRoute => "no_route",
        Undecided::OverRateLimit => "over_rate_limit",
        Undecided::OverBudget => "over_budget",
        Undecided::NoAnswer(NoReading::TooLong) => "too_long",
        Undecided::NoAnswer(NoReading::Rejected(_)) => "rejected",
        Undecided::NoAnswer(NoReading::Late) => "late",
        Undecided::NoAnswer(NoReading::Failed(_) | NoReading::Missing | NoReading::Unreadable(_)) => "failed",
        Undecided::NoAnswer(NoReading::Away(_)) => "away",
    }
}

/// Where the gateway is, for a caller in another process, and as whom it asks.
pub struct Gateway<'a> {
    pub client: &'a reqwest::Client,
    pub url: &'a str,
    pub key: &'a str,
    pub app_id: &'a str,
}

/// What came of asking over HTTP.
#[derive(Debug, PartialEq)]
pub struct Asked {
    pub readings: Result<Vec<Result<Reading, NoReading>>, Undecided>,
    /// The row it wrote, by its request id.
    pub row: Option<uuid::Uuid>,
    /// A refusal by a rate limit says when it ends.
    pub retry_after: Option<Duration>,
}

impl Gateway<'_> {
    /// [`decide`], from outside the gateway: `POST {url}/v1/systemone` with the
    /// agent's key. No retry.
    pub async fn ask(&self, alias: &str, questions: &[&Wording], text: &str, within: Duration) -> Asked {
        let nothing = |why| Asked { readings: Err(Undecided::NoAnswer(why)), row: None, retry_after: None };
        let away = |e: &reqwest::Error| {
            let what = sanitize_reqwest(e);
            if e.is_timeout() { NoReading::Late } else { NoReading::Away(what) }
        };
        let request = self
            .client
            .post(format!("{}/v1/systemone", self.url))
            .timeout(within)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("x-app-id", self.app_id)
            .bearer_credential(self.key)
            .body(decision::request_body(Some(alias), text, questions));
        let resp = match request.send().await {
            Ok(resp) => resp,
            Err(e) => return nothing(away(&e)),
        };
        let status = resp.status();
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        let row = header(ROW_HEADER).and_then(|id| id.parse().ok());
        let why = header(NO_ANSWER_HEADER).map(str::to_string);
        let retry_after = header("retry-after").and_then(|s| s.parse().ok()).map(Duration::from_secs);
        let readings = match read_body_capped(resp, MAX_ANSWER_BYTES).await {
            Err(CappedReadError::Oversized { limit_bytes }) => {
                Err(Undecided::NoAnswer(NoReading::Failed(format!("the answer exceeds {limit_bytes} bytes"))))
            }
            Err(CappedReadError::Transport(e)) => Err(Undecided::NoAnswer(away(&e))),
            Ok(body) if status.is_success() => {
                decision::read_answer(&body, questions).map_err(|e| Undecided::NoAnswer(e.into()))
            }
            Ok(_) => Err(refused(status.as_u16(), why.as_deref())),
        };
        Asked { readings, row, retry_after }
    }
}

/// What a refusal with `status` says of the answer, in words of our own.
fn refused(status: u16, why: Option<&str>) -> Undecided {
    let said = || format!("the gateway answered HTTP {status}");
    match why {
        Some("no_access") => Undecided::NoAccess,
        Some("no_model") => Undecided::NoModel,
        Some("not_a_decision_model") => Undecided::NotADecisionModel,
        Some("no_route") => Undecided::NoRoute,
        Some("over_rate_limit") => Undecided::OverRateLimit,
        Some("over_budget") => Undecided::OverBudget,
        Some("too_long") => Undecided::NoAnswer(NoReading::TooLong),
        Some("rejected") => Undecided::NoAnswer(NoReading::Rejected(status)),
        Some("late") => Undecided::NoAnswer(NoReading::Late),
        Some("failed") => Undecided::NoAnswer(NoReading::Failed(said())),
        // Not the gateway, or a word of another release: nothing about the text.
        _ => Undecided::NoAnswer(NoReading::Away(said())),
    }
}

/// Asks the questions' questions for the requests of one tenant ([`decide`]).
struct GatewayJudge {
    state: Arc<super::AppState>,
    config: Arc<TenantConfig>,
}

impl Judge for GatewayJudge {
    fn ask<'a>(
        &'a self,
        alias: &'a str,
        questions: &'a [&'a Wording],
        text: &'a str,
        within: Duration,
    ) -> Pin<Box<dyn Future<Output = Decided> + Send + 'a>> {
        Box::pin(decide(&self.state, &self.config, alias, questions, text, within))
    }

    fn served_by(&self, alias: &str) -> String {
        let served = agent(&self.config).and_then(|agent| {
            let servers = agent.model_map.mappings.get(alias)?;
            Some(servers.iter().map(|m| format!("{:?} {}", m.upstream_server_id, m.model)).collect::<Vec<_>>().join("\n"))
        });
        served.unwrap_or_default()
    }
}

/// Whose request the guardrail reads texts for, able to ask the questions of
/// `workspace` when any is on there.
pub fn reader(state: &Arc<super::AppState>, config: &Arc<TenantConfig>, workspace: WorkspaceId, tenant: TenantId, user: UserId) -> Reader {
    let reader = Reader::new(tenant, user);
    if !config.effective_guardrail(workspace.uuid()).has_questions() {
        return reader;
    }
    let judge = GatewayJudge { state: state.clone(), config: config.clone() };
    reader.asking(Arc::new(judge), DetectorResults::default())
}

/// The built-in agent, by its live key in the Agent workspace. Another key bound
/// there is a person's or an application's, and is never read. The agent has one
/// live key; while it is replaced there may be two, and the lower id is taken.
fn agent(config: &TenantConfig) -> Option<UserContext> {
    let workspace = config.agent_workspace_id?;
    let now = chrono::Utc::now();
    config
        .keys
        .values()
        .filter(|k| k.workspace_id == workspace && k.email.as_deref() == Some(crate::auth::AGENT_EMAIL))
        .filter(|k| !k.forward_auth && k.expires_at.is_none_or(|at| at > now))
        .min_by_key(|k| k.key_id)
        .map(|k| UserContext::clone(k))
}

/// What a refused or failed request says of the answer it did not get.
fn undecided(e: &AppError) -> Undecided {
    let none = Undecided::NoAnswer;
    match e {
        AppError::Auth(_) => Undecided::NoAccess,
        AppError::ModelNotFound { .. } => Undecided::NoModel,
        AppError::ModelKind { .. } => Undecided::NotADecisionModel,
        AppError::Unroutable { .. } => Undecided::NoRoute,
        AppError::RateLimited { .. } => Undecided::OverRateLimit,
        AppError::BudgetExceeded { .. } => Undecided::OverBudget,
        AppError::Upstream { status, body, .. } => none(decision::refusal(*status, body.as_bytes()).into()),
        // It took the request and died on it: this text may be why. A connection that
        // never opened, or nobody answered in time, says nothing of the text.
        AppError::UpstreamUnreachable { kind: "request" | "other", .. } => {
            none(NoReading::Failed("the decision model's server closed the connection".to_string()))
        }
        // It answered, and the answer broke off or is over the cap.
        AppError::Internal(_) => none(NoReading::Failed("the decision model's answer could not be read".to_string())),
        other => none(NoReading::Away(other.client_error().message)),
    }
}

#[cfg(test)]
#[path = "decide_tests.rs"]
mod tests;
