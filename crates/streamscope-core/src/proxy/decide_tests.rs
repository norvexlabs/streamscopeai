//! What a decision request's bill and row are read from, and the gateway asking
//! a decision model as the built-in agent.

use std::collections::{BTreeMap, HashMap};
use std::assert_matches;
use std::sync::{Arc, Mutex};

use serde_json::json;

use super::*;
use crate::auth::RateLimitConfig;
use crate::config::endpoints::{EndpointConfig, EndpointTable};
use crate::config::model_map::{test_upstream_model, ModelMap, Provider, UpstreamModel, DECISION_FORMAT};
use crate::decision::Answers;
use crate::pricing::{Currency, Rate, Rates};
use crate::usage::{UsageMetric, UsageScope, UsageScopeKind, UsageWindowKind};

#[test]
fn the_bill_is_what_the_answer_says_it_used() {
    let of = |v: Value| {
        let u = units(v.to_string().as_bytes());
        (u.get(Unit::InputToken), u.get(Unit::OutputToken))
    };
    assert_eq!(of(json!({ "usage": { "input_tokens": 87, "output_tokens": 12 } })), (87, 12));
    assert_eq!(of(json!({ "usage": { "input_tokens": -1, "output_tokens": 12 } })), (0, 12));
    assert_eq!(of(json!({ "answers": {} })), (0, 0));
    assert!(units(b"not json").is_empty() && units(br#"{"usage":{"input_tokens":0}}"#).is_empty());
}

#[test]
fn a_row_keeps_the_text_the_questions_and_the_answers() {
    let request = json!({
        "model": "decider",
        "state": "I want a refund.",
        "questions": {
            "billing": { "type": "noul", "instructions": "Is this about billing?" },
            "tone": { "type": "choice", "instructions": "What is the tone?", "criteria": { "calm": null, "angry": null } },
            "urgent": { "type": "score", "instructions": "How urgent is it?", "criteria": ["low", "high"] },
            "left": { "type": "noul", "instructions": "Is it left out?" },
        },
        "assets": null,
    });
    let answer = json!({
        "model": "decider-1.3",
        "answers": {
            "billing": { "type": "noul", "noul": 0.98 },
            "tone": { "type": "choice", "choice": "calm", "probabilities": { "calm": 0.8, "angry": 0.2 } },
            "urgent": { "type": "score", "score": 0.7, "probabilities": { "0": 0.3, "1": 0.7 } },
        },
        "usage": { "input_tokens": 9, "output_tokens": 3 },
    });
    let kept = capture(request.to_string().as_bytes(), Some(answer.to_string().as_bytes()));
    assert_eq!(kept.text.as_deref(), Some("I want a refund."));
    let lines = kept.lines.expect("lines");
    for line in ["billing: Is this about billing?\n→ yes 0.98", "→ calm 0.80", "→ score 0.70", "left: Is it left out?\n→ no answer"] {
        assert!(lines.contains(line), "{line:?} in {lines}");
    }
    assert_eq!(kept.answers, Some(json!({ "model": "decider-1.3", "answers": answer["answers"] })));
    assert_eq!(kept.params.get("questions"), Some(&request["questions"]));
    assert_eq!(kept.params.len(), 1, "neither the text nor the model twice, nor a null member");
    assert_eq!(answered(answer.to_string().as_bytes()), 3);

    // Refused: what was asked is kept, and no answer is made up.
    let refused = capture(request.to_string().as_bytes(), None);
    assert!(refused.lines.is_none() && refused.answers.is_none() && refused.text.is_some());
    // A text that is no string is kept as it was sent.
    let turns = capture(br#"{"state":[{"role":"user"}],"questions":{}}"#, None);
    assert_eq!(turns.text.as_deref(), Some(r#"[{"role":"user"}]"#));
}

/// Every part of a row is bounded whatever the request and the answer hold, and
/// says it was cut; at the bound, nothing is.
#[test]
fn a_row_is_bounded_and_says_so() {
    let whole = |n: usize| capture(json!({ "state": "a".repeat(n) }).to_string().as_bytes(), None).text.unwrap();
    assert_eq!(whole(MAX_CAPTURED).len(), MAX_CAPTURED);
    assert!(whole(MAX_CAPTURED + 1).ends_with('…'));

    let questions: Map<String, Value> =
        (0..500).map(|i| (format!("q{i}"), json!({ "type": "noul", "instructions": "é".repeat(400) }))).collect();
    let request = json!({ "state": "x", "questions": questions, "assets": [{ "base64": "A".repeat(50_000) }] });
    let answers: Map<String, Value> = (0..500).map(|i| (format!("q{i}"), json!({ "noul": 0.5 }))).collect();
    let kept = capture(request.to_string().as_bytes(), Some(json!({ "answers": answers, "model": "m" }).to_string().as_bytes()));
    assert!(kept.lines.as_ref().is_some_and(|l| l.ends_with('…') && l.len() <= MAX_CAPTURED + '…'.len_utf8()));
    assert_eq!(kept.params["questions"]["truncated"], true);
    assert_eq!(kept.params["assets"]["truncated"], true);
    let answers = kept.answers.expect("answers");
    assert_eq!((&answers["answers"]["truncated"], &answers["model"]), (&json!(true), &json!("m")));
}

const WORKSPACE: uuid::Uuid = uuid::Uuid::from_u128(5);
const AGENT: uuid::Uuid = uuid::Uuid::from_u128(6);
const KEY: uuid::Uuid = uuid::Uuid::from_u128(8);
const TENANT: uuid::Uuid = uuid::Uuid::from_u128(4);

/// A server that notes each call and answers `/<status>/v1/systemone` with that
/// status; 200 says yes to every question, `/slow` never answers.
async fn provider() -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
    crate::test_egress::install();
    let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let seen = calls.clone();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, axum::Json(body): axum::Json<Value>| {
        let seen = seen.clone();
        async move {
            let path = uri.path().to_string();
            seen.lock().unwrap().push((path.clone(), body.clone()));
            let first = path.split('/').nth(1).unwrap_or_default().to_string();
            if first == "slow" {
                std::future::pending::<()>().await;
            }
            let status: u16 = first.parse().unwrap_or(200);
            let answers: Map<String, Value> =
                body["questions"].as_object().into_iter().flatten().map(|(id, _)| (id.clone(), json!({ "type": "noul", "noul": 0.9 }))).collect();
            let answer = json!({ "model": "decider-1.3", "answers": answers, "usage": { "input_tokens": 1000, "output_tokens": 0 } });
            (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(answer))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, calls)
}

/// $1,000 per million input tokens: the server's 1,000 cost $1.
fn priced() -> Rates {
    Rates::from_units(BTreeMap::from([(Unit::InputToken, Rate::Flat(1000.0))]), Currency::USD)
}

struct Rig {
    state: Arc<super::super::AppState>,
    config: Arc<TenantConfig>,
    rows: tokio::sync::Mutex<crate::audit::AuditReceiver<crate::audit::AuditRecord>>,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
}

/// A tenant whose Agent workspace has the alias `decider` on a target for each of
/// `paths` of one server, tried in that order, and the chat alias `chat`.
///
/// `change` is made to the agent's own key.
async fn rig(paths: &[&str], change: impl FnOnce(&mut UserContext)) -> Rig {
    let (url, calls) = provider().await;
    let mut endpoints = EndpointTable::default();
    let mut target = |path: &str, priority: i32| {
        let server = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, path.as_bytes());
        let endpoint = EndpointConfig {
            id: server,
            url: format!("{url}/{path}"),
            weight: 1,
            max_in_flight: None,
            waiting_threshold: None,
            engine_metrics: false,
            adaptive_concurrency: false,
            adaptive_itl_target: Default::default(),
            engine_since: None,
        };
        endpoints.servers.insert(server, vec![endpoint]);
        UpstreamModel {
            upstream_api_format: Some(DECISION_FORMAT.to_string()),
            upstream_server_id: Some(server.to_string()),
            priority,
            pricing: priced(),
            ..test_upstream_model(Provider::Custom, &format!("model-{path}"))
        }
    };
    let deciders: Vec<_> = paths.iter().zip(0..).map(|(p, at)| target(p, 100 - at)).collect();
    let chat = UpstreamModel { upstream_api_format: Some("chat_completions".to_string()), ..target("chat", 0) };
    let map = ModelMap { mappings: HashMap::from([("decider".to_string(), deciders), ("chat".to_string(), vec![chat])]) };
    let mut user: UserContext = serde_json::from_value(json!({
        "user_id": AGENT, "tenant_id": TENANT, "workspace_id": WORKSPACE, "key_id": KEY,
        "email": crate::auth::AGENT_EMAIL,
        "model_map": map, "rate_limit": RateLimitConfig::unlimited(),
    }))
    .expect("a context");
    change(&mut user);
    // A person's key in the same workspace, with a lower id: never the one read.
    let person = UserContext {
        email: Some("dana@example.com".to_string()),
        user_id: uuid::Uuid::from_u128(1),
        key_id: Some(uuid::Uuid::from_u128(1)),
        ..user.clone()
    };
    let config = Arc::new(TenantConfig {
        keys: HashMap::from([([7; 32], Arc::new(user)), ([6; 32], Arc::new(person))]),
        agent_workspace_id: Some(WORKSPACE),
        content_logging_enabled: true,
        endpoints,
        ..Default::default()
    });
    let (state, rows) = super::super::pending_row::tests::state(4);
    Rig { state, config, calls, rows: tokio::sync::Mutex::new(rows) }
}

impl Rig {
    async fn ask_within(&self, alias: &str, within_ms: u64) -> Decided {
        let question = Wording { instructions: "Is it about billing?".into(), answers: Answers::Noul { problem_from: 0.5 } };
        decide(&self.state, &self.config, alias, &[&question], "a refund", Duration::from_millis(within_ms)).await
    }

    async fn ask(&self, alias: &str) -> Decided {
        self.ask_within(alias, 5000).await
    }

    /// The one row the last call wrote: the agent's, under the id handed back.
    async fn row_of(&self, decided: &Decided) -> crate::audit::AuditRecord {
        let mut rows = self.rows.lock().await;
        let row = tokio::time::timeout(Duration::from_secs(5), rows.recv()).await.expect("in time").expect("a row");
        assert_eq!(Some((row.request_id, row.timestamp)), decided.row);
        assert_eq!((row.user_id, row.workspace_id, row.key_id), (AGENT, WORKSPACE, Some(KEY)), "never a person's");
        assert_eq!(row.app_id.as_deref(), Some(crate::auth::AGENT_APP_ID));
        assert_eq!(row.media_call.as_ref().map(|c| c.endpoint.as_str()), Some("decision"));
        let unpriced = row.badges.iter().any(|b| matches!(b, crate::audit::AuditBadge::Unpriced));
        assert_eq!((row.cost, unpriced), (decided.cost, decided.unpriced));
        assert!(rows.try_recv().is_err(), "one call, one row");
        row
    }

    fn asked(&self) -> Vec<String> {
        self.calls.lock().unwrap().iter().map(|(path, _)| path.trim_end_matches("/v1/systemone").to_string()).collect()
    }

    fn spent_micros(&self) -> u64 {
        let scope = UsageScope { tenant_id: TENANT, scope_kind: UsageScopeKind::Workspace, scope_id: WORKSPACE, metric: UsageMetric::BudgetMicros };
        self.state.usage.estimate(scope, UsageWindowKind::Daily, crate::usage::now_ms())
    }
}

fn why(decided: &Decided) -> &Undecided {
    decided.readings.as_ref().expect_err("no answer")
}

#[tokio::test]
async fn the_agent_asks_with_its_workspace_s_model_and_pays() {
    let rig = rig(&["200"], |_| {}).await;
    let decided = rig.ask("decider").await;
    let row = rig.row_of(&decided).await;
    assert_eq!((row.model_requested.as_str(), row.model_used.as_str()), ("decider", "model-200"));
    assert_eq!((row.prompt_tokens, row.completion_tokens, row.status_code), (1000, 0, None));
    let call = serde_json::to_string(&row.media_call).unwrap();
    assert!(call.contains("a refund") && call.contains("Is it about billing?") && call.contains("yes 0.90"), "{call}");
    let readings = decided.readings.expect("an answer");
    assert_eq!(readings.len(), 1);
    let reading = readings[0].as_ref().expect("a reading");
    assert!((reading.decisive.probability - 0.9).abs() < 1e-5);
    assert_eq!(reading.model.as_deref(), Some("decider-1.3"));
    assert!((decided.cost - 1.0).abs() < 1e-9 && !decided.unpriced);
    assert_eq!(rig.spent_micros(), 1_000_000);
    let calls = rig.calls.lock().unwrap();
    assert_eq!((&calls[0].1["model"], &calls[0].1["state"]), (&json!("model-200"), &json!("a refund")));
}

/// What the Agent workspace may not do is not asked at all, and is refused on a
/// row as a client's is; each beside the same workspace asking what it may.
#[tokio::test]
async fn what_the_agent_may_not_ask_never_leaves() {
    let has = rig(&["200"], |_| {}).await;
    for (alias, want) in [("nothing", Undecided::NoModel), ("chat", Undecided::NotADecisionModel)] {
        let refused = has.ask(alias).await;
        assert_eq!(why(&refused), &want);
        assert!(has.row_of(&refused).await.error_category.is_some());
    }
    assert!(has.asked().is_empty() && has.spent_micros() == 0);
    assert!(has.ask("decider").await.readings.is_ok());

    // The agent's key is a client's credential's, no longer live, or elsewhere:
    // the person's key beside it is not used instead.
    for change in [
        (|u: &mut UserContext| u.forward_auth = true) as fn(&mut UserContext),
        |u| u.expires_at = Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
        |u| u.email = None,
        |u| u.workspace_id = uuid::Uuid::from_u128(99),
    ] {
        let none = rig(&["200"], change).await;
        let decided = none.ask("decider").await;
        assert_eq!((why(&decided), decided.row), (&Undecided::NoAccess, None));
        assert!(none.asked().is_empty() && none.rows.lock().await.try_recv().is_err());
    }
}

#[tokio::test]
async fn the_agent_workspace_s_budget_and_rate_stop_it() {
    let budget = rig(&["200"], |u| u.rate_limit.daily_budget = 1.0).await;
    assert!(budget.ask("decider").await.readings.is_ok());
    budget.rows.lock().await.recv().await.expect("the answered call's row");
    let refused = budget.ask("decider").await;
    assert_eq!(why(&refused), &Undecided::OverBudget);
    assert_eq!(budget.row_of(&refused).await.cost, 0.0);
    assert_eq!(budget.asked().len(), 1);

    let tenant = rig(&["200"], |u| u.tenant_budget = Some(RateLimitConfig { daily_budget: 1.0, ..RateLimitConfig::unlimited() })).await;
    assert!(tenant.ask("decider").await.readings.is_ok());
    assert_eq!(why(&tenant.ask("decider").await), &Undecided::OverBudget);

    let rate = rig(&["200"], |u| u.rate_limit.requests_per_minute = 1).await;
    assert!(rate.ask("decider").await.readings.is_ok());
    assert_eq!(why(&rate.ask("decider").await), &Undecided::OverRateLimit);
    assert_eq!(rate.asked().len(), 1);
}

/// A client's media request counts its tokens and is refused at the limit, the
/// workspace's or its own; the gateway's own question of a detector is neither
/// counted nor refused, so no text goes unread for it.
#[tokio::test]
async fn a_client_is_held_to_its_tokens_per_minute_and_the_gateway_s_question_is_not() {
    let body = json!({ "model": "decider", "state": "a refund", "questions": { "q": { "type": "noul", "instructions": "Is it?" } } });
    // The provider counts 1,000 tokens for each request.
    for (own, limit, answered) in [(false, 1000, 1), (false, 1001, 2), (true, 1000, 1), (false, 0, 3)] {
        let rig = rig(&["200"], |u| {
            let limits = RateLimitConfig { tokens_per_minute: limit, ..RateLimitConfig::unlimited() };
            if own {
                u.user_rate_override = Some(limits);
            } else {
                u.rate_limit = limits;
            }
        })
        .await;
        let ctx = || TenantRequestCtx { user: agent(&rig.config).expect("the agent"), config: rig.config.clone() };
        let ask = || crate::proxy::media::ask_as_a_client(rig.state.clone(), ctx(), MediaEndpoint::Decisions, body.clone());
        for at in 0..3 {
            let refused = match ask().await {
                Ok(answer) => {
                    assert_eq!(answer.status(), 200);
                    false
                }
                Err(AppError::RateLimited { message, .. }) => {
                    assert!(message.contains("tokens-per-minute"), "{message}");
                    true
                }
                Err(other) => panic!("{other:?}"),
            };
            assert_eq!(refused, at >= answered, "limit {limit}, own {own}, request {at}");
            rig.rows.lock().await.recv().await.expect("a row for each, the refused too");
        }
        assert!(rig.ask("decider").await.readings.is_ok(), "the gateway's own question is answered over the limit");
    }

    let rig = rig(&["200"], |u| u.rate_limit.tokens_per_minute = 1000).await;
    assert!(rig.ask("decider").await.readings.is_ok());
    let ctx = TenantRequestCtx { user: agent(&rig.config).expect("the agent"), config: rig.config.clone() };
    let first = crate::proxy::media::ask_as_a_client(rig.state.clone(), ctx, MediaEndpoint::Decisions, body).await;
    assert!(first.is_ok(), "the gateway's question used none of the client's tokens: {first:?}");
}

#[tokio::test]
async fn a_busy_or_broken_provider_is_followed_by_the_next_and_a_bad_request_is_not() {
    for status in ["429", "529", "500", "503", "404", "401", "413"] {
        let rig = rig(&[status, "200"], |_| {}).await;
        let decided = rig.ask("decider").await;
        assert!(decided.readings.is_ok(), "{status}");
        assert_eq!(rig.row_of(&decided).await.moved_on_from.len(), 1);
        // A busy target may be tried again before the next one is.
        let mut asked = rig.asked();
        asked.dedup();
        assert_eq!(asked, [format!("/{status}"), "/200".to_string()]);
        assert_eq!(rig.spent_micros(), 1_000_000, "a refusal is charged nothing");
    }
    for status in [400, 422] {
        let rig = rig(&[&status.to_string(), "200"], |_| {}).await;
        let refused = rig.ask("decider").await;
        assert_eq!(why(&refused), &Undecided::NoAnswer(NoReading::Rejected(status)));
        assert_eq!(rig.row_of(&refused).await.status_code, Some(status));
        assert_eq!(rig.asked(), [format!("/{status}")]);
        assert_eq!(rig.spent_micros(), 0);
    }
}

/// The deadline is one for the whole call, and a provider that may still be
/// working is paid an estimate.
#[tokio::test]
async fn a_late_answer_is_none_and_is_estimated() {
    let rig = rig(&["slow", "200"], |_| {}).await;
    let decided = rig.ask_within("decider", 300).await;
    assert_eq!(why(&decided), &Undecided::NoAnswer(NoReading::Late));
    assert_eq!(rig.asked(), ["/slow"]);
    let row = rig.row_of(&decided).await;
    assert_eq!((row.status_code, row.error_category), (Some(504), Some(crate::audit::ErrorCategory::Timeout)));
    assert!(decided.cost > 0.0 && rig.spent_micros() > 0);
}

#[tokio::test]
async fn a_model_without_a_price_says_so() {
    let mut rig = rig(&["200"], |_| {}).await;
    let key = agent(&rig.config).expect("the agent");
    let mut map = ModelMap::clone(&key.model_map);
    for target in map.mappings.values_mut().flatten() {
        target.pricing = Rates::unknown();
    }
    Arc::get_mut(&mut rig.config).expect("the only holder").keys =
        HashMap::from([([7; 32], Arc::new(UserContext { model_map: Arc::new(map), ..key }))]);
    let decided = rig.ask("decider").await;
    assert!(decided.readings.is_ok() && decided.unpriced && decided.cost == 0.0);
}

/// Over HTTP, an answer and a refusal say what they say in process, and name
/// the row. INVARIANT: only the model's own refusal of a text is about the
/// text; a limit, a budget or a missing model is not.
#[tokio::test]
async fn asking_over_http_says_what_asking_in_process_says() {
    let limited = |resets_at_ms| AppError::RateLimited { message: "slow down".into(), bucket: None, surface: None, resets_at_ms };
    let over_budget = || AppError::BudgetExceeded { message: "no more".into(), bucket: crate::middleware::rate_limit::LimitBucket::Workspace };
    let of_model = |status, body: &str| AppError::upstream(status, body).for_model("decider");
    let refusals: Vec<Box<dyn Fn() -> AppError + Send + Sync>> = vec![
        Box::new(|| AppError::ModelNotFound { model: "decider".into(), ask: false }),
        Box::new(|| AppError::ModelKind { model: "decider".into(), asked: crate::config::model_map::ModelKind::Decision }),
        Box::new(move || limited(Some(crate::usage::now_ms() + 30_000))),
        Box::new(over_budget),
        Box::new(move || of_model(413, "")),
        Box::new(move || of_model(400, r#"{"error":{"code":"max_tokens_exceeded","message":"no"}}"#)),
        Box::new(move || of_model(500, r#"{"error":{"message":"input (9 tokens) is too large to process"}}"#)),
        Box::new(move || of_model(422, "{}")),
        Box::new(move || of_model(502, "{}")),
        Box::new(move || of_model(503, "{}")),
        Box::new(|| AppError::Unroutable { reason: "no endpoint", model: None }),
        Box::new(|| AppError::Auth(crate::error::AuthError::MissingHeader)),
    ];
    let broke = |kind| no_answer(&undecided(&AppError::UpstreamUnreachable { kind, detail: String::new(), model: None }));
    assert_eq!(["request", "other", "connection", "timeout"].map(broke), ["failed", "failed", "away", "away"]);
    for refusal in refusals.into_iter().map(Arc::new) {
        let id = crate::ids::mint_request_id();
        let expected = no_answer(&undecided(&refusal()));
        let limited = expected == "over_rate_limit";
        let asked = over_http(move || to_client(Err(refusal()), id)).await;
        assert_eq!(asked.readings.as_ref().err().map(no_answer), Some(expected));
        assert_eq!(asked.row, Some(id));
        assert_eq!(asked.retry_after.is_some(), limited);
    }

    let id = crate::ids::mint_request_id();
    let asked = over_http(move || {
        let body = json!({ "model": "d-1", "answers": { "q0": { "type": "noul", "noul": 0.75 } } }).to_string();
        to_client(Ok(Response::new(axum::body::Body::from(body))), id)
    })
    .await;
    assert_eq!(asked.row, Some(id));
    let readings = asked.readings.expect("an answer");
    assert_eq!(readings[0].as_ref().map(|r| r.decisive.probability), Ok(0.75));

    // Something else answers there, or nothing does: it says nothing of the text.
    let other = over_http(|| (axum::http::StatusCode::SERVICE_UNAVAILABLE, "away").into_response()).await;
    assert_matches!(other.readings, Err(Undecided::NoAnswer(NoReading::Away(_))));
    let gone = Gateway { client: &reqwest::Client::new(), url: "http://127.0.0.1:1", key: "k", app_id: "agent" };
    let question = Wording { instructions: "Is it?".into(), answers: Answers::Noul { problem_from: 0.5 } };
    let gone = gone.ask("decider", &[&question], "a refund", Duration::from_secs(5)).await;
    assert_matches!(gone.readings, Err(Undecided::NoAnswer(NoReading::Away(_))));
}

async fn over_http(answer: impl Fn() -> Response + Clone + Send + Sync + 'static) -> Asked {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route("/v1/systemone", axum::routing::post(async move || answer()));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let question = Wording { instructions: "Is it about billing?".into(), answers: Answers::Noul { problem_from: 0.5 } };
    let gateway = Gateway { client: &reqwest::Client::new(), url: &url, key: "ak-agent", app_id: "agent" };
    let asked = gateway.ask("decider", &[&question], "a refund", Duration::from_secs(5)).await;
    server.abort();
    asked
}

/// A client makes up what its request states: the row keeps the questions, and the
/// rest only when all of it, names included, is small.
#[test]
fn what_a_request_adds_is_kept_only_when_all_of_it_is_small() {
    let request = |members: usize| {
        let mut body = json!({ "model": "m", "state": "x", "questions": { "q": { "instructions": "Is it?" } } });
        for n in 0..members {
            body[format!("extra{n}")] = "y".repeat(100).into();
        }
        capture(body.to_string().as_bytes(), None).params
    };
    let few = request(3);
    assert_eq!((few.len(), few.contains_key("questions"), few.contains_key("extra2")), (4, true, true));
    let many = request(2_000);
    assert_eq!((many.len(), many.contains_key("questions"), &many["left_out"]["truncated"]), (2, true, &json!(true)));
}
