//! The wire: OTLP over HTTP, protobuf, to an address a tenant set.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};
use opentelemetry_proto::tonic::common::v1::{any_value, AnyValue, ArrayValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use streamscope_core::audit::AlertLevel;
use streamscope_core::secret_store::credential::Credential;
use streamscope_mcp_auth::ssrf::SsrfError;

use super::queue::SecurityEvent;
use crate::conversation::export::ExportLevel;
use crate::conversation::otlp;

/// The most one request weighs, unless one span alone weighs more.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);
/// An OTLP answer is a few counters.
const ANSWER_CAP: u64 = 64 * 1024;
/// The length of a span id.
const ID: usize = 8;

/// Why a send failed. Each message is ours: nothing the destination answered
/// is quoted, so it is safe to store and to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    #[error("the address is refused by the gateway's outbound rules (a private address must be on the platform's export egress list)")]
    Refused,
    #[error("a header's value could not be read from its secret store")]
    Secret,
    #[error("the address is not one the gateway can send to")]
    BadAddress,
    #[error("the product's name does not resolve")]
    Unresolved,
    #[error("the product did not answer in time")]
    Timeout,
    #[error("the connection to the product failed (its address, TLS or certificate)")]
    Transport,
    #[error("the product answered HTTP {0}")]
    Status(u16),
    #[error("the stored headers cannot be read; enter them again")]
    Headers,
}

impl SendError {
    /// Whether the same data would be refused again: the sender gives it up.
    /// Anything else is the destination's state or its settings.
    pub fn for_good(&self) -> bool {
        matches!(self, Self::Status(300..=399 | 400 | 413 | 415 | 422))
    }

    /// Whether the destination itself cannot be used now, whatever is sent:
    /// everything for it waits. Any other failure is about what was sent — one
    /// signal it does not serve, one session it fails on — and says nothing of
    /// the rest.
    pub fn of_destination(&self) -> bool {
        !matches!(self, Self::Status(_)) || matches!(self, Self::Status(401 | 403 | 429 | 502 | 503 | 504))
    }
}

/// Where to send, ready to use.
pub struct Target {
    pub url: String,
    /// Where each header's value comes from.
    from: BTreeMap<String, Credential>,
    /// The values as they were last read.
    values: Mutex<BTreeMap<String, String>>,
}

impl Target {
    /// Read each header's value, a short wait at most for one of a secret store.
    pub async fn open(url: String, from: BTreeMap<String, Credential>) -> Result<Self, SendError> {
        let mut values = BTreeMap::new();
        for (name, value) in &from {
            let value = value.get().await.map_err(|miss| {
                tracing::warn!(header = name, "export: the value of a header cannot be used: {miss}");
                SendError::Secret
            })?;
            values.insert(name.clone(), value.to_string());
        }
        headers(&values).map_err(|_| SendError::Headers)?;
        Ok(Self { url, from, values: Mutex::new(values) })
    }

    fn values(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, String>> {
        self.values.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The destination refused what it was sent. True: a secret store gives another value
    /// for a header, which is sent from now on.
    async fn replaced(&self) -> bool {
        let mut another = false;
        for (name, value) in &self.from {
            let used = self.values().get(name).cloned().unwrap_or_default();
            if let Some(current) = value.refused(&used).await {
                self.values().insert(name.clone(), current.to_string());
                another = true;
            }
        }
        another
    }
}

/// The header names a tenant may not set: the request's own framing.
const RESERVED: &[&str] =
    &["host", "content-type", "content-length", "content-encoding", "transfer-encoding", "connection", "te", "upgrade", "trailer"];

/// The headers as a request carries them; the name of the first that is not
/// one.
pub fn headers(given: &BTreeMap<String, String>) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::new();
    for (name, value) in given {
        let header = HeaderName::try_from(name.trim()).ok().filter(|h| !RESERVED.contains(&h.as_str()));
        // From bytes: the text constructors take ASCII alone.
        let (Some(header), Ok(mut value)) = (header, HeaderValue::from_bytes(value.trim().as_bytes())) else { return Err(name.clone()) };
        value.set_sensitive(true);
        map.insert(header, value);
    }
    Ok(map)
}

/// The address of `signal` (`traces`, `logs`) under the base `url`.
fn endpoint(url: &str, signal: &'static str) -> String {
    format!("{}/v1/{signal}", url.trim_end_matches('/'))
}

/// POST one protobuf body, once more when the destination refuses a credential that its
/// secret store has replaced. The answer's body, on success.
async fn post(target: &Target, signal: &'static str, body: Vec<u8>) -> Result<bytes::Bytes, SendError> {
    let body = bytes::Bytes::from(body);
    match post_once(target, signal, body.clone()).await {
        Err(SendError::Status(401 | 403)) if target.replaced().await => post_once(target, signal, body).await,
        answer => answer,
    }
}

async fn post_once(target: &Target, signal: &'static str, body: bytes::Bytes) -> Result<bytes::Bytes, SendError> {
    let headers = headers(&target.values()).map_err(|_| SendError::Headers)?;
    let url = endpoint(&target.url, signal);
    let clients = streamscope_core::extension_http::export_clients().map_err(|e| {
        tracing::error!("export: no HTTP client: {e}");
        SendError::Transport
    })?;
    let refused = |e: &SsrfError| match e {
        SsrfError::InternalAddress => SendError::Refused,
        SsrfError::DnsLookup(_) | SsrfError::NoAddresses => SendError::Unresolved,
        _ => SendError::BadAddress,
    };
    let client = clients.for_endpoint(&url).map_err(|e| refused(&e))?;
    let sent = client
        .post(&url)
        .headers(headers)
        .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
        .timeout(TIMEOUT)
        .body(body)
        .send()
        .await;
    let response = match sent {
        Ok(response) => response,
        Err(e) => {
            let verdict = url::Url::parse(&url).ok().and_then(|u| clients.take_refusal(&u));
            tracing::debug!("export: send failed: {e}");
            return Err(match verdict {
                Some(v) => refused(&v),
                None if e.is_timeout() => SendError::Timeout,
                None => SendError::Transport,
            });
        }
    };
    let status = response.status();
    if !status.is_success() {
        return Err(SendError::Status(status.as_u16()));
    }
    // It took the data: an answer that cannot be read changes nothing.
    Ok(streamscope_core::http_body::read_body_capped(response, ANSWER_CAP).await.unwrap_or_default())
}

/// Send traces. How many spans the destination says it refused.
pub async fn traces(target: &Target, request: &ExportTraceServiceRequest) -> Result<i64, SendError> {
    let answer = post(target, "traces", request.encode_to_vec()).await?;
    Ok(ExportTraceServiceResponse::decode(answer).ok().and_then(|r| r.partial_success).map_or(0, |p| p.rejected_spans))
}

/// Send a security event.
pub async fn event(target: &Target, request: &ExportLogsServiceRequest) -> Result<(), SendError> {
    post(target, "logs", request.encode_to_vec()).await.map(drop)
}

/// An empty request of each kind the destination is to take: it checks the
/// address, the headers and the format, and stores nothing there.
pub async fn probe(target: &Target, logs: bool) -> Result<(), SendError> {
    traces(target, &ExportTraceServiceRequest::default()).await?;
    if logs {
        event(target, &ExportLogsServiceRequest::default()).await?;
    }
    Ok(())
}

/// The highest of `levels`, given in order, the destination holds span `id` at.
fn held_at(held: &HashSet<&[u8]>, id: &[u8], levels: impl IntoIterator<Item = ExportLevel>) -> Option<ExportLevel> {
    levels.into_iter().filter(|l| held.contains(otlp::at_level(id, *l).as_slice())).last()
}

/// The levels from `level` up.
fn from(level: ExportLevel) -> impl Iterator<Item = ExportLevel> {
    [ExportLevel::Metadata, ExportLevel::Redacted, ExportLevel::Full].into_iter().filter(move |l| l.rank() >= level.rank())
}

/// One HTTP request of a session, and what is recorded once it was taken.
pub struct Batch {
    pub request: ExportTraceServiceRequest,
    /// The ids of its spans.
    pub ids: Vec<u8>,
    /// The sessions its spans are of, each with the level it was built at.
    sessions: BTreeSet<(String, &'static str)>,
}

impl Batch {
    /// As an audit entry lists them.
    pub fn sessions(&self) -> serde_json::Value {
        self.sessions.iter().map(|(id, level)| serde_json::json!({ "session_id": id, "content_level": level })).collect()
    }
}

/// The spans of `document` the destination does not hold, at their level or
/// a higher one, in requests of at most `max` bytes of spans each. Every
/// request states the resource and the scope.
///
/// A trace stays one: where some of it is held at a higher level, all that
/// follows goes there too. Its root may be held, in the document, or still to
/// come (it waits for its question to be over), and is named at that level; a
/// parent that is sent with its child, or after it, keeps its own id.
pub fn requests(document: ExportTraceServiceRequest, held: &[u8], max: usize) -> Vec<Batch> {
    let held: HashSet<&[u8]> = held.as_chunks::<ID>().0.iter().map(|id| id.as_slice()).collect();
    let top = |id: &[u8]| otlp::at_level(id, ExportLevel::Full);
    let spans = || document.resource_spans.iter().flat_map(|r| &r.scope_spans).flat_map(|s| &s.spans);
    // The highest level each trace is held at, by its id at the top one.
    let mut traces: HashMap<Vec<u8>, ExportLevel> = HashMap::new();
    for span in spans() {
        if let Some(level) = held_at(&held, &span.span_id, from(otlp::level_of(&span.span_id))) {
            let known = traces.entry(top(&span.trace_id)).or_insert(level);
            *known = if level.rank() > known.rank() { level } else { *known };
        }
    }
    // The spans that keep the id they have here: all but the roots.
    let children: HashSet<Vec<u8>> = spans().filter(|s| !s.parent_span_id.is_empty()).map(|s| s.span_id.clone()).collect();

    let mut out = Vec::new();
    for resource in document.resource_spans {
        for scope in resource.scope_spans {
            let wrap = |spans: Vec<Span>| ExportTraceServiceRequest {
                resource_spans: vec![ResourceSpans {
                    resource: resource.resource.clone(),
                    scope_spans: vec![ScopeSpans { scope: scope.scope.clone(), spans, schema_url: scope.schema_url.clone() }],
                    schema_url: resource.schema_url.clone(),
                }],
            };
            let (mut batch, mut ids, mut sessions, mut weight) = (Vec::new(), Vec::new(), BTreeSet::new(), 0);
            for mut span in scope.spans {
                let own = otlp::level_of(&span.span_id);
                if held_at(&held, &span.span_id, from(own)).is_some() {
                    continue;
                }
                let session = otlp::text_of(&span, "gen_ai.conversation.id").map(str::to_string);
                if let Some(level) = traces.get(&top(&span.trace_id)).copied() {
                    span.trace_id = otlp::at_level(&span.trace_id, level);
                    if span.parent_span_id.is_empty() {
                        span.span_id = otlp::at_level(&span.span_id, level);
                    } else if let Some(at) = held_at(&held, &span.parent_span_id, from(own)) {
                        span.parent_span_id = otlp::at_level(&span.parent_span_id, at);
                    } else if !children.contains(&span.parent_span_id) {
                        span.parent_span_id = otlp::at_level(&span.parent_span_id, level);
                    }
                }
                let bytes = span.encoded_len();
                if !batch.is_empty() && weight + bytes > max {
                    let (request, ids, sessions) = (wrap(std::mem::take(&mut batch)), std::mem::take(&mut ids), std::mem::take(&mut sessions));
                    out.push(Batch { request, ids, sessions });
                    weight = 0;
                }
                weight += bytes;
                ids.extend_from_slice(&span.span_id);
                sessions.extend(session.map(|id| (id, own.as_str())));
                batch.push(span);
            }
            if !batch.is_empty() {
                out.push(Batch { request: wrap(batch), ids, sessions });
            }
        }
    }
    out
}

/// What an event says beside what fired.
pub struct EventContext {
    pub session_id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub workspace: Option<String>,
    /// By address, or the destination's pseudonym of them.
    pub user: Option<String>,
    pub url: Option<String>,
}

fn text(v: impl Into<String>) -> AnyValue {
    AnyValue { value: Some(any_value::Value::StringValue(v.into())) }
}

/// A security event as an OTLP log record: what fired, when, on whom and
/// where to look. Nothing that was said.
pub fn event_log(event: &SecurityEvent, about: EventContext, now: chrono::DateTime<chrono::Utc>) -> ExportLogsServiceRequest {
    let nanos = |t: chrono::DateTime<chrono::Utc>| t.timestamp_nanos_opt().and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
    let mut attributes: Vec<KeyValue> = Vec::new();
    let mut set = |key: &str, value: AnyValue| attributes.push(KeyValue { key: key.into(), value: Some(value), ..Default::default() });
    // The same however often it is sent: a log has no id of its own.
    set("streamscope.event.id", text(format!("{}:{}", about.session_id, event.key())));
    set("streamscope.event.trigger", text(event.trigger.clone()));
    set("streamscope.event.severity", text(event.severity.as_str()));
    set("streamscope.event.blocked", AnyValue { value: Some(any_value::Value::BoolValue(event.blocked)) });
    if let Some(category) = event.category {
        let values = vec![text(category.badge_str())];
        set("streamscope.guardrail.categories", AnyValue { value: Some(any_value::Value::ArrayValue(ArrayValue { values })) });
    }
    // The conventions' fields of an evaluation, where one found it.
    let judged = match (&event.axis, event.category) {
        (Some(axis), _) => Some((axis.as_str(), event.severity.as_str())),
        (None, Some(category)) => Some((category.badge_str(), if event.blocked { "blocked" } else { "flagged" })),
        (None, None) => None,
    };
    if let Some((name, label)) = judged {
        set("gen_ai.evaluation.name", text(name));
        set("gen_ai.evaluation.score.label", text(label));
    }
    set("gen_ai.conversation.id", text(about.session_id.to_string()));
    set("session.id", text(about.session_id.to_string()));
    set("streamscope.workspace_id", text(about.workspace_id.to_string()));
    for (key, value) in [
        ("streamscope.alert.axis", event.axis.clone()),
        ("streamscope.request_id", event.request_id.map(|r| r.to_string())),
        ("streamscope.workspace", about.workspace),
        ("user.id", about.user),
        ("streamscope.session_url", about.url),
    ] {
        if let Some(value) = value {
            set(key, text(value));
        }
    }
    let (number, name) = match event.severity {
        AlertLevel::Info => (SeverityNumber::Info, "INFO"),
        AlertLevel::Minor => (SeverityNumber::Warn, "WARN"),
        AlertLevel::Major => (SeverityNumber::Error, "ERROR"),
    };
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: [("service.name", "streamscope"), ("service.version", streamscope_core::VERSION)]
                    .map(|(k, v)| KeyValue { key: k.into(), value: Some(text(v)), ..Default::default() })
                    .into(),
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope { name: "streamscope.security".into(), version: streamscope_core::VERSION.into(), ..Default::default() }),
                log_records: vec![LogRecord {
                    time_unix_nano: nanos(event.at),
                    observed_time_unix_nano: nanos(now),
                    severity_number: number as i32,
                    severity_text: name.into(),
                    body: Some(text(format!("streamscope {}", event.trigger))),
                    attributes,
                    event_name: "streamscope.security".into(),
                    ..Default::default()
                }],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Ids as the document makes them at `full`.
    fn span(n: u8, bytes: usize) -> Span {
        Span { span_id: otlp::at_level(&[n * 4; ID], ExportLevel::Full), trace_id: vec![1; 16], name: "x".repeat(bytes), ..Default::default() }
    }

    fn document(spans: Vec<Span>) -> ExportTraceServiceRequest {
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans { scope_spans: vec![ScopeSpans { spans, ..Default::default() }], resource: Some(Resource::default()), ..Default::default() }],
        }
    }

    fn sent(requests: &[Batch]) -> Vec<Vec<u8>> {
        for Batch { request, ids, .. } in requests {
            let carried: Vec<u8> = request.resource_spans[0].scope_spans[0].spans.iter().flat_map(|s| s.span_id.clone()).collect();
            assert_eq!(&carried, ids, "the ids recorded are the ones carried");
            assert!(request.resource_spans[0].resource.is_some());
        }
        requests.iter().map(|b| b.ids.chunks(ID).map(|c| c[0] / 4).collect()).collect()
    }

    #[test]
    fn only_spans_the_destination_lacks_are_sent() {
        let all = || document(vec![span(1, 10), span(2, 10), span(3, 10)]);
        assert_eq!(sent(&requests(all(), &[], 1000)), [vec![1, 2, 3]]);
        let held = |ns: &[u8], level| ns.iter().flat_map(|n| otlp::at_level(&[n * 4; ID], level)).collect::<Vec<u8>>();
        assert_eq!(sent(&requests(all(), &held(&[1, 3], ExportLevel::Full), 1000)), [vec![2]]);
        assert!(requests(all(), &held(&[1, 2, 3], ExportLevel::Full), 1000).is_empty());
        // Held at a lower level is not held at this one.
        assert_eq!(sent(&requests(all(), &held(&[1, 2, 3], ExportLevel::Redacted), 1000)), [vec![1, 2, 3]]);
    }

    /// A level that fell: what is held above it is not sent again, and what is
    /// new joins the trace it belongs to. A level that rose: all of it goes.
    #[test]
    fn what_is_held_at_a_higher_level_is_held() {
        let at = |n: u8, parent: u8, level| Span {
            trace_id: otlp::at_level(&[40; 16], level),
            span_id: otlp::at_level(&[n * 4; ID], level),
            parent_span_id: if parent == 0 { Vec::new() } else { otlp::at_level(&[parent * 4; ID], level) },
            attributes: vec![KeyValue { key: "gen_ai.conversation.id".into(), value: Some(text("s")), ..Default::default() }],
            ..Default::default()
        };
        let low = document(vec![at(1, 0, ExportLevel::Redacted), at(2, 1, ExportLevel::Redacted)]);
        let full_root = otlp::at_level(&[4; ID], ExportLevel::Full);
        let out = requests(low, &full_root, 1000);
        let spans = &out[0].request.resource_spans[0].scope_spans[0].spans;
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].span_id, otlp::at_level(&[8; ID], ExportLevel::Redacted), "its own id says what it is");
        assert_eq!((&spans[0].parent_span_id, &spans[0].trace_id), (&full_root, &otlp::at_level(&[40; 16], ExportLevel::Full)));
        // Sent redacted before, asked in full now: the turn goes in full.
        let high = document(vec![at(2, 1, ExportLevel::Full)]);
        assert_eq!(requests(high, &otlp::at_level(&[8; ID], ExportLevel::Redacted), 1000).len(), 1);

        // A root that waited goes where its steps already are, and so does what comes with it.
        let late = document(vec![at(1, 0, ExportLevel::Redacted), at(2, 1, ExportLevel::Redacted), at(3, 1, ExportLevel::Redacted)]);
        let out = requests(late, &otlp::at_level(&[8; ID], ExportLevel::Full), 1000);
        let spans = &out[0].request.resource_spans[0].scope_spans[0].spans;
        assert_eq!(spans.len(), 2, "the step it holds is not sent again");
        assert_eq!((&spans[0].span_id, &spans[1].parent_span_id), (&full_root, &full_root));
        assert!(spans.iter().all(|s| s.trace_id == otlp::at_level(&[40; 16], ExportLevel::Full)));
        assert_eq!(out[0].sessions(), json!([{ "session_id": "s", "content_level": "redacted" }]), "what left, not what it is filed under");

        // A new step's own tools follow it there, and name it as it is sent; so
        // they do while the root is still to come.
        for root in [true, false] {
            let mut spans = vec![at(2, 1, ExportLevel::Redacted), at(3, 1, ExportLevel::Redacted), at(4, 3, ExportLevel::Redacted)];
            if root {
                spans.insert(0, at(1, 0, ExportLevel::Redacted));
            }
            let out = requests(document(spans), &otlp::at_level(&[8; ID], ExportLevel::Full), 1000);
            let spans = &out[0].request.resource_spans[0].scope_spans[0].spans;
            let (step, tool) = (&spans[spans.len() - 2], &spans[spans.len() - 1]);
            assert_eq!((&step.parent_span_id, &tool.parent_span_id), (&full_root, &step.span_id), "root={root}");
            assert!(spans.iter().all(|s| s.trace_id == otlp::at_level(&[40; 16], ExportLevel::Full)), "root={root}");
        }
    }

    /// Both sides of the bound, and a span over it goes alone rather than not.
    #[test]
    fn a_request_holds_what_fits() {
        let weight = span(1, 100).encoded_len();
        let three = || document(vec![span(1, 100), span(2, 100), span(3, 100)]);
        assert_eq!(sent(&requests(three(), &[], weight * 2)), [vec![1, 2], vec![3]]);
        assert_eq!(sent(&requests(three(), &[], weight * 2 - 1)), [vec![1], vec![2], vec![3]]);
        assert_eq!(sent(&requests(document(vec![span(1, 9), span(2, 5000), span(3, 9)]), &[], 100)), [vec![1], vec![2], vec![3]]);
    }

    #[test]
    fn what_a_retry_cannot_mend_is_given_up() {
        for status in [301, 302, 400, 413, 415, 422] {
            assert!(SendError::Status(status).for_good(), "{status}");
        }
        for status in [401, 403, 404, 408, 429, 500, 502, 503, 504] {
            assert!(!SendError::Status(status).for_good(), "{status}");
        }
        assert!(!SendError::Timeout.for_good() && !SendError::Refused.for_good() && !SendError::Transport.for_good());
    }

    #[test]
    fn one_refused_signal_does_not_stop_the_destination() {
        for e in [SendError::Timeout, SendError::Transport, SendError::Refused, SendError::Headers, SendError::Status(401), SendError::Status(503)] {
            assert!(e.of_destination(), "{e}");
        }
        for status in [400, 404, 408, 413, 500] {
            assert!(!SendError::Status(status).of_destination(), "{status}");
        }
    }

    #[test]
    fn a_header_that_frames_the_request_is_refused() {
        let one = |k: &str, v: &str| headers(&BTreeMap::from([(k.to_string(), v.to_string())]));
        assert_eq!(one("Authorization", " Bearer x ").unwrap()["authorization"], "Bearer x");
        assert_eq!(one("x-team", "Qualité").unwrap()["x-team"].as_bytes(), "Qualité".as_bytes());
        for (name, value) in [("Host", "x"), ("content-length", "1"), ("Content-Type", "x"), ("a b", "x"), ("", "x"), ("x", "a\r\nb: c")] {
            assert_eq!(one(name, value).unwrap_err(), name);
        }
    }

    #[test]
    fn the_signal_is_under_the_base_address() {
        assert_eq!(endpoint("http://phoenix:6006/", "traces"), "http://phoenix:6006/v1/traces");
        assert_eq!(endpoint("https://x.example/api/public/otel", "logs"), "https://x.example/api/public/otel/v1/logs");
    }

    #[test]
    fn an_event_says_what_fired_and_keeps_its_id() {
        let mut event = SecurityEvent {
            trigger: "guardrail".into(),
            workspace_id: uuid::Uuid::from_u128(2),
            at: chrono::DateTime::UNIX_EPOCH,
            severity: AlertLevel::Minor,
            request_id: Some(uuid::Uuid::from_u128(5)),
            axis: None,
            category: Some(streamscope_core::guardrail::GuardrailCategory::PromptInjection),
            blocked: true,
        };
        let about = || EventContext { session_id: uuid::Uuid::from_u128(1), workspace_id: uuid::Uuid::from_u128(2), workspace: Some("w".into()), user: None, url: None };
        let log = event_log(&event, about(), chrono::Utc::now());
        let record = &log.resource_logs[0].scope_logs[0].log_records[0];
        let of = |key: &str| record.attributes.iter().find(|a| a.key == key).and_then(|a| a.value.clone());
        assert_eq!(of("streamscope.event.id"), Some(text(format!("{}:guardrail:{}:prompt_injection", uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(5)))));
        assert_eq!((record.severity_number, record.severity_text.as_str()), (SeverityNumber::Warn as i32, "WARN"));
        assert_eq!(of("user.id"), None);
        assert!(of("streamscope.guardrail.categories").is_some());
        // An alert is one event per expert and level, whatever its words.
        event.request_id = None;
        event.axis = Some("quality".into());
        event.trigger = "alert".into();
        assert_eq!(event.key(), "alert:quality:minor");
    }
}
