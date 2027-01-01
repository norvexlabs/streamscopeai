use super::*;

/// Write a row whose first `failures` attempts end as `failed` says, and count the attempts.
async fn attempts(failures: usize, failed: fn() -> Option<sqlx::Error>) -> usize {
    let mut row = RowWrite::new(Trail::Admin, Uuid::nil());
    let mut made = 0;
    loop {
        made += 1;
        let failing = made <= failures;
        let attempt = async move {
            match failing.then(failed) {
                None => Ok(()),
                Some(Some(e)) => Err(e),
                Some(None) => std::future::pending().await,
            }
        };
        if row.settled(attempt).await {
            return made;
        }
    }
}

const NO_ANSWER: fn() -> Option<sqlx::Error> = || Some(sqlx::Error::PoolTimedOut);

#[tokio::test(start_paused = true)]
async fn an_audit_row_is_written_again_until_the_database_answers() {
    assert_eq!(attempts(0, NO_ANSWER).await, 1);
    assert_eq!(attempts(3, NO_ANSWER).await, 4);
    assert_eq!(attempts(1, || None).await, 2, "a write that never ends is made again");
}

#[tokio::test(start_paused = true)]
async fn an_audit_row_the_database_never_takes_is_given_up_within_its_bound() {
    let started = tokio::time::Instant::now();
    let made = attempts(usize::MAX, NO_ANSWER).await;
    let took = started.elapsed();
    assert!(made > 5, "tried {made} times only");
    assert!(took < GIVE_UP_AFTER && took > GIVE_UP_AFTER / 2, "gave up after {took:?}");
}

/// However many rows wait, only [`WRITERS`] of a trail ask the pool at once, and
/// each row still ends within its bound when none of them is answered.
#[tokio::test(start_paused = true)]
async fn waiting_audit_rows_leave_the_pool_to_the_others() {
    let (asking, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let started = tokio::time::Instant::now();
    let rows = (0..200).map(|i| {
        let (asking, most) = (&asking, &most);
        async move {
            let mut row = RowWrite::new(Trail::Security, Uuid::nil());
            let attempt = || async move {
                most.fetch_max(asking.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(5)).await;
                asking.fetch_sub(1, Ordering::Relaxed);
                if i == 0 { Ok(()) } else { Err(sqlx::Error::PoolTimedOut) }
            };
            while !row.settled(attempt()).await {}
        }
    });
    futures::future::join_all(rows).await;
    assert!((1..=WRITERS).contains(&most.load(Ordering::Relaxed)), "{most:?} asked at once");
    assert!(started.elapsed() <= GIVE_UP_AFTER + ATTEMPT_TIMEOUT, "ended after {:?}", started.elapsed());
}

/// A row the database refuses for what it holds is refused every time: one try.
#[tokio::test(start_paused = true)]
async fn an_audit_row_the_database_refuses_is_not_tried_again() {
    use crate::routes::db_unavailable_tests::pg;
    for refused in [|| Some(sqlx::Error::RowNotFound), || Some(pg("22001")), || Some(pg("23503")), || Some(pg("42501"))] {
        assert_eq!(attempts(usize::MAX, refused).await, 1, "{:?}", refused());
    }
    // Of the moment, not of the row: a read-only server, a deadlock, no memory, a
    // lost connection.
    for passing in [|| Some(pg("25006")), || Some(pg("40P01")), || Some(pg("53200")), || Some(sqlx::Error::WorkerCrashed)] {
        assert_eq!(attempts(1, passing).await, 2, "{:?}", passing());
    }
}

/// The answer waits a moment for its row; past it the row is still written.
#[tokio::test(start_paused = true)]
async fn a_slow_audit_write_outlives_the_answer() {
    let done = Arc::new(tokio::sync::Notify::new());
    let written = done.clone();
    let started = tokio::time::Instant::now();
    record_change(Trail::Admin, async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        written.notify_one();
    })
    .await;
    assert_eq!(started.elapsed().as_millis(), ANSWER_WAIT.as_millis());
    done.notified().await;
    assert!(started.elapsed() >= Duration::from_secs(20));
}

/// Up to the bound a row is taken; past it a change waits for its own row, and an
/// attempt nobody has signed in for is refused.
#[tokio::test(start_paused = true)]
async fn a_full_backlog_holds_a_change_and_refuses_an_attempt() {
    for trail in [Trail::Portal, Trail::Security] {
        let mut held: Vec<_> = (0..BACKLOG_MAX - 1).map(|_| InBacklog::join(trail).0).collect();
        let (last, full) = InBacklog::join(trail);
        assert!(!full, "{trail:?}: the last place is free");
        held.push(last);
        assert!(InBacklog::join(trail).1, "{trail:?}: every place is taken");

        let started = tokio::time::Instant::now();
        let ran = Arc::new(AtomicUsize::new(0));
        let count = ran.clone();
        let write = async move {
            tokio::time::sleep(ANSWER_WAIT * 4).await;
            count.fetch_add(1, Ordering::Relaxed);
        };
        if trail == Trail::Portal {
            record_change(trail, write).await;
            assert_eq!(ran.load(Ordering::Relaxed), 1, "the answer waited for its row");
            assert!(started.elapsed() >= ANSWER_WAIT * 4);
        } else {
            record_attempt(Uuid::nil(), write);
            tokio::time::sleep(ANSWER_WAIT * 8).await;
            assert_eq!(ran.load(Ordering::Relaxed), 0, "the attempt's row was refused");
        }
    }
}

/// A session export is audited like a mutation on both planes, with its
/// level in the recorded path; the conversation read beside it is not.
#[test]
fn a_session_export_is_an_audited_read_and_the_conversation_is_not() {
    for template in ["/api/v1/admin/sessions/{session_id}/export", "/sessions/{session_id}/export", "/sessions/{id}/export"] {
        assert!(is_audited(&Method::GET, Some(template)), "{template}");
    }
    for template in ["/api/v1/admin/sessions/{session_id}/conversation", "/sessions/{id}/conversation", "/sessions/{id}/linked"] {
        assert!(!is_audited(&Method::GET, Some(template)), "{template}");
    }
    assert!(!is_audited(&Method::GET, None), "an unmatched GET");
    assert!(!is_audited(&Method::HEAD, Some("/sessions/{id}/export")), "only the listed method");
    assert!(is_audited(&Method::DELETE, Some("/sessions/{id}")), "every mutation stays audited");
    assert_eq!(
        audited_path(&Method::GET, "/api/v1/admin/sessions/x/export", Some("level=metadata"), None),
        "/api/v1/admin/sessions/x/export?level=metadata"
    );
    // A default the handler applied is what the row names.
    let stated = AuditedQuery("level=redacted".into());
    assert_eq!(audited_path(&Method::GET, "/p", None, Some(&stated)), "/p?level=redacted");
    assert_eq!(audited_path(&Method::GET, "/p", Some("level=bogus"), Some(&stated)), "/p?level=redacted");
    assert_eq!(audited_path(&Method::GET, "/p", Some(""), None), "/p");
    // With no stated query (a refusal before the handler), only the known
    // parameters are recorded, and only plain values.
    assert_eq!(
        audited_path(&Method::GET, "/p", Some("token=hush&level=bogus&workspace_id=0b1c-2d&x=1"), None),
        "/p?level=bogus&workspace_id=0b1c-2d"
    );
    assert_eq!(audited_path(&Method::GET, "/p", Some("level=a%20b&note=hi"), None), "/p");
    assert_eq!(audited_path(&Method::POST, "/p", Some("a=1"), None), "/p", "a mutation's path is recorded as it always was");
}

#[test]
fn an_export_is_recorded_under_its_own_action_on_each_plane() {
    let admin = derive_action(
        &Method::GET,
        Some("/api/v1/admin/sessions/{session_id}/export"),
        "/api/v1/admin/sessions/0b1c/export",
        &["/api/v1/admin"],
        ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(admin, ("session.export".into(), "session".into(), Some("0b1c".into())));
    let portal = derive_action(
        &Method::GET,
        Some("/api/v1/portal/sessions/{id}/export"),
        "/api/v1/portal/sessions/0b1c/export",
        &["/api/v1/portal"],
        CONTROL_PLANE_ACTION_OVERRIDES,
    );
    assert_eq!(portal, ("portal_session.export".into(), "portal_session".into(), Some("0b1c".into())));
}
use axum::http::StatusCode;
use serde_json::json;

const ADMIN_PREFIX: &[&str] = &["/api/v1/admin"];
const PORTAL_PREFIX: &[&str] = &["/api/v1/portal"];

fn json_request(body: Body) -> Request {
    Request::builder()
        .method(Method::PATCH)
        .uri("/x")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap()
}

/// `{"v":"xx…"}` of exactly `len` bytes.
fn json_of_len(len: usize) -> Vec<u8> {
    format!(r#"{{"v":"{}"}}"#, "x".repeat(len - 8)).into_bytes()
}

/// The body as read; panics when it was refused.
async fn read(req: Request, limit: usize) -> (Request, Option<Value>) {
    match buffer_request_body(req, limit).await {
        Ok(read) => read,
        Err(_) => panic!("the body was refused"),
    }
}

/// The refusal; panics when the body was read.
async fn refuse(req: Request, limit: usize) -> (Parts, BodyUnread) {
    match buffer_request_body(req, limit).await {
        Ok(_) => panic!("the body was read"),
        Err(refused) => *refused,
    }
}

/// The limit a refusal names, `None` for an incomplete body.
fn too_large(unread: &BodyUnread) -> Option<usize> {
    match unread {
        BodyUnread::TooLarge { limit } => Some(*limit),
        BodyUnread::Incomplete(_) => None,
    }
}

/// What an incomplete-body refusal tells the client, `None` for a size one.
fn cause(unread: &BodyUnread) -> Option<&str> {
    match unread {
        BodyUnread::Incomplete(cause) => Some(cause),
        BodyUnread::TooLarge { .. } => None,
    }
}

#[tokio::test]
async fn a_body_up_to_the_limit_reaches_the_handler_whole_and_one_byte_more_is_refused() {
    const LIMIT: usize = 100;
    let (req, json) = read(json_request(Body::from(json_of_len(LIMIT))), LIMIT).await;
    assert_eq!(json.unwrap()["v"].as_str().unwrap().len(), LIMIT - 8);
    let handed_on = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
    assert_eq!(handed_on.len(), LIMIT);

    let (parts, unread) = refuse(json_request(Body::from(json_of_len(LIMIT + 1))), LIMIT).await;
    assert_eq!(too_large(&unread), Some(LIMIT));
    assert_eq!(parts.uri, "/x", "the request's head comes back with the refusal");
    let err = unread.into_api_error();
    assert_eq!((err.status, err.code), (StatusCode::PAYLOAD_TOO_LARGE, ApiErrorCode::PayloadTooLarge));
}

#[tokio::test]
async fn the_limit_counts_the_whole_body_not_one_frame() {
    const LIMIT: usize = 100;
    let framed = |sizes: &'static [usize]| {
        json_request(Body::from_stream(futures::stream::iter(
            sizes.iter().map(|n| Ok::<_, std::io::Error>(Bytes::from(vec![b' '; *n]))),
        )))
    };
    // No frame is over the limit; the body is, by one byte, or exactly at it.
    let (_, unread) = refuse(framed(&[40, 40, 21]), LIMIT).await;
    assert_eq!(too_large(&unread), Some(LIMIT));
    let (req, _) = read(framed(&[40, 40, 20]), LIMIT).await;
    assert_eq!(axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap().len(), LIMIT);
}

#[tokio::test]
async fn a_body_too_large_to_keep_still_names_who_sent_it() {
    let pad = "x".repeat(MAX_PARSED_BODY_BYTES);
    let unparsed = serde_json::to_vec(&json!({"pad": pad, "workspace_id": "w-1", "password": "p"})).unwrap();
    let (_, json) = read(json_request(Body::from(unparsed.clone())), CONSOLE_BODY_LIMIT).await;
    assert_eq!(json, Some(json!({ "_truncated": true, "_bytes": unparsed.len(), "workspace_id": "w-1" })));

    // Parsed, but over the persist cap: the same record.
    let parsed = serde_json::to_vec(&json!({"email": "a@b.c", "pad": "x".repeat(MAX_PERSISTED_BODY_BYTES)})).unwrap();
    assert_eq!(
        parse_and_redact(&Bytes::from(parsed.clone())),
        Some(json!({ "_truncated": true, "_bytes": parsed.len(), "email": "a@b.c" })),
    );
}

#[test]
fn a_change_diff_past_its_cap_is_recorded_by_its_size() {
    let small = json!({"before": {"a": 1}, "after": {"a": 2}});
    assert_eq!(*capped_change_diff(&small), small);
    let at_cap = json!({"a": "x".repeat(MAX_PERSISTED_DIFF_BYTES - 8)});
    assert_eq!(serde_json::to_vec(&at_cap).unwrap().len(), MAX_PERSISTED_DIFF_BYTES);
    assert_eq!(*capped_change_diff(&at_cap), at_cap);
    let big = json!({"a": "x".repeat(MAX_PERSISTED_DIFF_BYTES - 7)});
    let len = serde_json::to_vec(&big).unwrap().len();
    assert_eq!(*capped_change_diff(&big), json!({ "_truncated": true, "_bytes": len }));
}

#[test]
fn identity_survives_a_stray_field_and_never_carries_a_long_value() {
    let id = "w-1";
    let body = format!(
        r#"{{"email": 5, "workspace_id": "{id}", "username": "{long}", "nested": {{"email": "no"}}, "client_id": "a", "client_id": "b"}}"#,
        long = "u".repeat(MAX_IDENTITY_VALUE_BYTES + 1),
    );
    assert_eq!(
        Value::Object(identity_of_unparsed(body.as_bytes(), false)),
        json!({ "workspace_id": id, "client_id": "b" }),
    );
    let form = format!("email=a%40b.c&pad=x&tenant_slug={}", "t".repeat(MAX_IDENTITY_VALUE_BYTES + 1));
    assert_eq!(Value::Object(identity_of_unparsed(form.as_bytes(), true)), json!({ "email": "a@b.c" }));
    assert!(identity_of_unparsed(b"[1, 2]", false).is_empty());
    // A value exactly at the bound is kept.
    let at = "e".repeat(MAX_IDENTITY_VALUE_BYTES);
    let at_bound = format!(r#"{{"email": "{at}"}}"#);
    assert_eq!(Value::Object(identity_of_unparsed(at_bound.as_bytes(), false)), json!({ "email": at }));
    // A form's later bad value removes an earlier good one, as in JSON.
    let repeated = format!("workspace_id=A&workspace_id={}", "w".repeat(MAX_IDENTITY_VALUE_BYTES + 1));
    assert!(identity_of_unparsed(repeated.as_bytes(), true).is_empty());
    // The last occurrence decides, as on a parsed body.
    assert!(identity_of_unparsed(br#"{"workspace_id": "A", "workspace_id": null}"#, false).is_empty());
    // Broken after the field: what was read before the break is kept.
    let broken = br#"{"workspace_id": "w-2", "pad": "x", oops"#;
    assert_eq!(Value::Object(identity_of_unparsed(broken, false)), json!({ "workspace_id": "w-2" }));
}

#[tokio::test]
async fn a_body_past_its_deadline_is_refused_naming_the_deadline() {
    use streamscope_core::middleware::body_deadline::DeadlineBody;
    let never = futures::stream::pending::<Result<Bytes, std::io::Error>>();
    let body = Body::new(DeadlineBody::new(Body::from_stream(never), std::time::Duration::from_secs(1)));
    let (_, unread) = refuse(json_request(body), 1024).await;
    assert_eq!(cause(&unread), Some("request body not received in full within 1s"));
}

/// A body declaring `len` bytes that sends none: it ends at once, or
/// (`stalls`) never answers a read.
struct Declared {
    len: u64,
    stalls: bool,
}
impl http_body::Body for Declared {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.stalls { std::task::Poll::Pending } else { std::task::Poll::Ready(None) }
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.len)
    }
}

#[tokio::test]
async fn a_client_waiting_to_send_is_refused_without_being_asked_for_its_body() {
    let mut req = json_request(Body::new(Declared { len: 101, stalls: true }));
    req.headers_mut().insert(axum::http::header::EXPECT, "100-continue".parse().unwrap());
    let (_, unread) = tokio::time::timeout(std::time::Duration::from_secs(1), refuse(req, 100))
        .await
        .expect("answered without reading the body");
    assert_eq!(too_large(&unread), Some(100));
}

#[tokio::test]
async fn a_stalled_refused_body_does_not_hold_its_refusal() {
    let (_, unread) = tokio::time::timeout(
        REFUSAL_DRAIN_WAIT + std::time::Duration::from_secs(2),
        refuse(json_request(Body::new(Declared { len: 101, stalls: true })), 100),
    )
    .await
    .expect("answered once the drain gives up");
    assert_eq!(too_large(&unread), Some(100));
}

#[tokio::test]
async fn a_body_declared_over_the_limit_is_refused_on_its_word() {
    let (_, unread) = refuse(json_request(Body::new(Declared { len: 101, stalls: false })), 100).await;
    assert_eq!(too_large(&unread), Some(100));
    let (_, json) = read(json_request(Body::new(Declared { len: 100, stalls: false })), 100).await;
    assert_eq!(json, None, "a declared length at the limit is read");
}

#[tokio::test]
async fn a_body_that_breaks_off_is_refused_never_handed_on_empty() {
    let parts = futures::stream::iter([
        Ok(Bytes::from_static(br#"{"v":"#)),
        Err(std::io::Error::other("connection reset")),
    ]);
    let (_, unread) = refuse(json_request(Body::from_stream(parts)), 1024).await;
    // The transport's own text stays in the log; the client reads a fixed one.
    assert_eq!(cause(&unread), Some("the connection broke off"));
    let err = unread.into_api_error();
    assert_eq!((err.status, err.code), (StatusCode::BAD_REQUEST, ApiErrorCode::RequestBodyIncomplete));
}

#[tokio::test]
async fn a_refusal_handed_to_the_handler_fails_its_read() {
    let body = BodyUnread::TooLarge { limit: 7 }.into_failing_body();
    let err = axum::body::to_bytes(body, usize::MAX).await.unwrap_err();
    assert!(err.to_string().contains("larger than 7 bytes"), "{err}");
}

#[tokio::test]
async fn a_body_over_the_parse_bound_is_recorded_by_its_size_and_handed_on_whole() {
    // Not JSON, so a parse records nothing and the size marker shows the
    // body was not parsed.
    let raw = |len: usize| json_request(Body::from(vec![b'x'; len]));
    let (_, at_bound) = read(raw(MAX_PARSED_BODY_BYTES), CONSOLE_BODY_LIMIT).await;
    assert_eq!(at_bound, None, "a body at the bound is parsed");
    let len = MAX_PARSED_BODY_BYTES + 1;
    let (req, json) = read(raw(len), CONSOLE_BODY_LIMIT).await;
    assert_eq!(json, Some(json!({ "_truncated": true, "_bytes": len })));
    assert_eq!(axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap().len(), len);
}

#[tokio::test]
async fn a_response_too_large_to_read_reaches_the_client_whole() {
    let big = format!(r#"{{"id":"r-1","v":"{}"}}"#, "x".repeat(MAX_ERROR_BODY_BYTES));
    let resp = Response::new(Body::from(big.clone()));
    let (resp, id) = capture_created_id(resp, "id").await;
    assert_eq!(id, None, "a body past the cap is not read for an id");
    let sent = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(sent, big.as_bytes());

    // Within the cap: read, and still handed on.
    let small = r#"{"id":"r-2"}"#;
    let (resp, id) = capture_created_id(Response::new(Body::from(small)), "id").await;
    assert_eq!(id.as_deref(), Some("r-2"));
    assert_eq!(axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(), small.as_bytes());

    // Exactly at the cap: read.
    let at_cap = format!(r#"{{"id":"r-3","v":"{}"}}"#, "x".repeat(MAX_ERROR_BODY_BYTES - 19));
    assert_eq!(at_cap.len(), MAX_ERROR_BODY_BYTES);
    let (_, id) = capture_created_id(Response::new(Body::from(at_cap)), "id").await;
    assert_eq!(id.as_deref(), Some("r-3"));

    let error = Response::builder().status(500).body(Body::from(big.clone())).unwrap();
    let (resp, json) = capture_error_body(error, 500).await;
    assert_eq!(json, None);
    assert_eq!(axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(), big.as_bytes());
}

/// A handler stamps its natural struct; the middleware reads it masked.
/// The ordinary field beside the secret is the positive control: the
/// masking is of the secret, not of the diff.
#[test]
fn a_secret_a_handler_stamps_reaches_the_row_masked() {
    let sink = AuditDiffSink::default();
    sink.record(
        Some(&json!({"agent_api_key": "sk-old", "name": "before", "nested": {"client_secret": "s1"}})),
        Some(&json!({"agent_api_key": "sk-new", "name": "after", "nested": {"client_secret": "s2"}})),
    );
    let diff = sink.take().expect("the stamped diff");
    for side in ["before", "after"] {
        assert_eq!(diff[side]["agent_api_key"], "[REDACTED]", "{diff}");
        assert_eq!(diff[side]["nested"]["client_secret"], "[REDACTED]", "{diff}");
    }
    assert_eq!((diff["before"]["name"].as_str(), diff["after"]["name"].as_str()), (Some("before"), Some("after")));
    assert!(sink.take().is_none(), "taken once");
}

#[test]
fn redact_object_top_level() {
    let mut v = json!({"email": "x@y.z", "password": "hunter2"});
    redact_in_place(&mut v);
    assert_eq!(v["email"], "x@y.z");
    assert_eq!(v["password"], "[REDACTED]");
}

#[test]
fn rclone_config_is_redacted_from_the_audit_row() {
    // A refused backup body is recorded too: its rclone config holds cloud credentials.
    let mut v = json!({"destination": "b:x", "rclone_config": "[b]\nsecret_access_key = k\n"});
    redact_in_place(&mut v);
    assert_eq!(v["rclone_config"], "[REDACTED]");
    assert_eq!(v["destination"], "b:x");
}

#[test]
fn a_reference_to_a_secret_is_recorded_and_a_secret_is_not() {
    let mut body = json!({
        "api_key": "secret://main/acme/openai#key",
        "credential": "sk-live secret://main/acme/openai#key",
        "client_secret": "secret://",
        "secret_inputs": { "token": "secret://main/acme/jira" },
    });
    redact_in_place(&mut body);
    assert_eq!(body["api_key"], "secret://main/acme/openai#key");
    for key in ["credential", "client_secret", "secret_inputs"] {
        assert_eq!(body[key], "[REDACTED]", "{key}");
    }
}

#[test]
fn redact_nested() {
    let mut v = json!({"upstream": {"name": "anthropic", "api_key": "sk-..."}});
    redact_in_place(&mut v);
    assert_eq!(v["upstream"]["api_key"], "[REDACTED]");
    assert_eq!(v["upstream"]["name"], "anthropic");
}

/// The end of a provider's credential is what an administrator entered, not
/// a secret: a change of it alone is a diff. The credential beside it stays masked.
#[test]
fn the_end_of_a_credential_is_audited() {
    let row = |ends: &str| {
        let mut v = json!({"name": "srv", "credential_expires_at": ends, "encrypted_key": "k", "credential_nonce": "n"});
        redact_in_place(&mut v);
        v
    };
    assert_eq!(row("2027-03-01")["encrypted_key"], "[REDACTED]");
    assert_eq!(row("2027-03-01")["credential_nonce"], "[REDACTED]");
    let diff = wrap_diff(row("2027-03-01"), row("2028-03-01")).expect("a diff").to_string();
    assert!(diff.contains("2027-03-01") && diff.contains("2028-03-01"), "{diff}");
}

#[test]
fn a_urls_user_and_password_are_masked_under_any_key() {
    let mut v = json!({
        "url": "http://someone:pw-1@classifier.internal:8000/v1",
        "urls": [" https://token-1@a.test ", "https://:pw-1@a.test/"],
        "refused": ["http://someone:my pw-1@a.test:8000", "http://someone:pw-1@a.test:80000", "ftp://someone:pw-1@a.test", "https://someone:p@w-1@a.test"],
        "args": ["--index-url=https://bot:pw-1@a.test/simple", "copy postgres://app:pw-1@db/main to https://b:pw-1@c.test"],
        "plain": "https://a.test/@team?to=a@b.test",
        "email": "dana@example.com",
        "text": "see https://a.test ask @dana",
    });
    redact_in_place(&mut v);
    assert_eq!(v, json!({
        "url": "http://REDACTED@classifier.internal:8000/v1",
        "urls": [" https://REDACTED@a.test ", "https://REDACTED@a.test/"],
        "refused": ["http://REDACTED@a.test:8000", "http://REDACTED@a.test:80000", "ftp://REDACTED@a.test", "https://REDACTED@a.test"],
        "args": ["--index-url=https://REDACTED@a.test/simple", "copy postgres://REDACTED@db/main to https://REDACTED@c.test"],
        "plain": "https://a.test/@team?to=a@b.test",
        "email": "dana@example.com",
        "text": "see https://a.test ask @dana",
    }));
}

/// An address is refused for how it is typed, and its request is audited.
#[test]
fn a_password_in_a_mistyped_address_is_masked() {
    for (typed, kept) in [
        ("someone:pw-1@classifier.internal:8000", "REDACTED@classifier.internal:8000"),
        ("some one:pw-1@classifier.internal", "REDACTED@classifier.internal"),
        ("http:someone:pw-1@a.test/v1", "http:REDACTED@a.test/v1"),
        ("http:/someone:pw-1@a.test", "http:/REDACTED@a.test"),
        ("http:///someone:pw-1@a.test", "http:///REDACTED@a.test"),
        (r"http:\\someone:pw-1@a.test", r"http:\\REDACTED@a.test"),
        ("//someone:pw-1@a.test", "//REDACTED@a.test"),
        ("sk-pw-1:@a.test", "REDACTED@a.test"),
        (r"https://CORP\dana:pw-1@a.test", "https://REDACTED@a.test"),
        ("https://a.test/?to=https://bot:pw-1@b.test/", "https://a.test/?to=https://REDACTED@b.test/"),
        ("https://a:pw-1@a.test\nhttps://b:pw-1@b.test", "https://REDACTED@a.test\nhttps://REDACTED@b.test"),
        (" http://someone:p@w-1@a.test", " http://REDACTED@a.test"),
        ("http://a.test/@team?to=a@b.test", "http://a.test/@team?to=a@b.test"),
        ("https://someone:Ab/pw-1@a.test/v1", "https://REDACTED@a.test/v1"),
        ("https://someone:Ab?pw-1@a.test", "https://REDACTED@a.test"),
        ("https://someone:Ab#p@w-1@a.test", "https://REDACTED@a.test"),
        ("someone:Ab/pw-1@a.test:8000", "REDACTED@a.test:8000"),
        ("a.test:8000/v1", "a.test:8000/v1"),
    ] {
        for key in ["url", "classifier_url", "Redirect_URI", "endpoint", "token_endpoint", "issuer", "origin"] {
            let mut v = json!({ key: typed, "changed": { key: { "old": typed, "new": [typed] } } });
            redact_in_place(&mut v);
            assert_eq!(v, json!({ key: kept, "changed": { key: { "old": kept, "new": [kept] } } }));
        }
    }
    // Under another key a text with an `@` is only a text.
    for key in ["text", "curl", "email", "endpoint_note"] {
        let mut v = json!({ key: "Note: ask dana@example.com" });
        redact_in_place(&mut v);
        assert_eq!(v[key], "Note: ask dana@example.com");
    }
}

#[test]
fn redact_inside_arrays() {
    let mut v = json!({"items": [{"token": "abc"}, {"token": "def"}]});
    redact_in_place(&mut v);
    assert_eq!(v["items"][0]["token"], "[REDACTED]");
    assert_eq!(v["items"][1]["token"], "[REDACTED]");
}

#[test]
fn redact_case_insensitive() {
    let mut v = json!({"API_KEY": "x", "Password": "y"});
    redact_in_place(&mut v);
    assert_eq!(v["API_KEY"], "[REDACTED]");
    assert_eq!(v["Password"], "[REDACTED]");
}

/// An MCP header input's value travels under `inputs` when the declaration
/// says it is not secret and under `secret_inputs` when it is. The header
/// names keying both maps say nothing about secrecy (`X-Jira-Token`), and a
/// refused body (a secret sent under `inputs` by mistake) is audited too, so
/// the redactor blanks both maps whole.
#[test]
fn mcp_input_values_are_blanked_whole_in_a_request_body() {
    let body = Bytes::from(
        r#"{"inputs": {"X-Jira-Url": "https://jira.example"},
                "secret_inputs": {"X-Jira-Token": "t0k3n-value", "Authorization/token": "b34rer"}}"#,
    );
    let v = parse_and_redact(&body).expect("a JSON body is recorded");
    assert_eq!(v["secret_inputs"], "[REDACTED]");
    assert!(!v.to_string().contains("t0k3n-value"), "{v}");
    assert!(!v.to_string().contains("b34rer"), "{v}");
    // A secret sent under `inputs` by mistake is refused, but the body is
    // still audited: the map is blanked whole too.
    assert_eq!(v["inputs"], "[REDACTED]");
    assert!(!v.to_string().contains("jira.example"), "{v}");
    // Positive control: a neighbouring field is kept.
    let v = parse_and_redact(&Bytes::from(r#"{"inputs": {"a": "b"}, "name": "jicon"}"#)).expect("JSON");
    assert_eq!(v["name"], "jicon");
}

#[test]
fn the_texts_a_question_is_tried_on_are_not_recorded() {
    let body = r#"{"question": {"instructions": "Is it rude?"}, "detector_id": "d", "texts": ["a real message"]}"#;
    let v = parse_and_redact(&Bytes::from(body)).expect("JSON");
    assert_eq!(v["texts"], "[REDACTED]");
    assert_eq!(v["question"]["instructions"], "Is it rude?");
}

#[test]
fn redact_substring_not_matched() {
    let mut v = json!({"key": "k"});
    redact_in_place(&mut v);
    assert_eq!(v["key"], "k");
}

#[test]
fn first_string_field_picks_first_present() {
    let v = json!({"client_id": "abc", "email": "x@y.z"});
    assert_eq!(first_string_field(Some(&v), &["email", "client_id"]), Some("x@y.z"));
    assert_eq!(first_string_field(Some(&v), &["username", "client_id"]), Some("abc"));
    assert_eq!(first_string_field(Some(&v), &["missing"]), None);
    assert_eq!(first_string_field(None, &["email"]), None);
}

#[test]
fn workspace_id_from_path_lifts_manager_route() {
    let ws = "11111111-1111-1111-1111-111111111111";
    let member = "22222222-2222-2222-2222-222222222222";
    let template = "/api/v1/portal/workspaces/{id}/members/{uid}/keys";
    let raw = format!("/api/v1/portal/workspaces/{ws}/members/{member}/keys");
    assert_eq!(
        workspace_id_from_path(Some(template), &raw),
        Some(uuid::Uuid::parse_str(ws).unwrap())
    );
}

#[test]
fn workspace_id_from_path_none_without_segment() {
    // A self-service key route carries no `workspaces` segment → None.
    assert_eq!(
        workspace_id_from_path(Some("/api/v1/portal/keys"), "/api/v1/portal/keys"),
        None
    );
    // No template (unmatched) → None.
    assert_eq!(workspace_id_from_path(None, "/api/v1/portal/workspaces/x/y"), None);
}

#[test]
fn derive_action_simple_create() {
    let (action, kind, id) = derive_action(
        &Method::POST, Some("/users"), "/api/v1/admin/users",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "users.create");
    assert_eq!(kind, "users");
    assert_eq!(id, None);
}

#[test]
fn derive_action_with_id() {
    let (action, kind, id) = derive_action(
        &Method::PATCH, Some("/users/{id}"), "/api/v1/admin/users/abc-123",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "users.update");
    assert_eq!(kind, "users");
    assert_eq!(id.as_deref(), Some("abc-123"));
}

#[test]
fn derive_action_admin_keys_not_shadowed_by_portal() {
    // The admin plane uses ADMIN_ACTION_OVERRIDES, which has NO `/keys`
    // entry — so admin key create/revoke derive generically as `keys.*`,
    // never the portal plane's `portal_key.*`. Guards the cross-plane
    // override-collision regression.
    let (create, ck, _) = derive_action(
        &Method::POST, Some("/keys"), "/api/v1/admin/keys",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(create, "keys.create");
    assert_eq!(ck, "keys");
    let (revoke, rk, id) = derive_action(
        &Method::POST, Some("/keys/{id}/actions/revoke"),
        "/api/v1/admin/keys/k-9/actions/revoke",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(revoke, "keys.revoke");
    assert_eq!(rk, "keys");
    assert_eq!(id.as_deref(), Some("k-9"));
}

#[test]
fn derive_action_subresource_fallthrough() {
    let (action, _kind, _id) = derive_action(
        &Method::POST, Some("/widgets/{id}/labels"),
        "/api/v1/admin/widgets/w1/labels",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "widgets.create_labels");
}

#[test]
fn derive_action_kebab_normalised() {
    let (action, kind, _id) = derive_action(
        &Method::POST, Some("/tool-rules"), "/api/v1/admin/tool-rules",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "tool_rules.create");
    assert_eq!(kind, "tool_rules");
}

#[test]
fn derive_action_override_maintenance_purge() {
    let (action, kind, id) = derive_action(
        &Method::POST, Some("/maintenance/purge-audit"),
        "/api/v1/admin/maintenance/purge-audit",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "maintenance.purge_audit");
    assert_eq!(kind, "maintenance");
    assert_eq!(id, None);
}

#[test]
fn derive_action_override_add_member() {
    let (action, kind, id) = derive_action(
        &Method::POST, Some("/workspaces/{id}/members"),
        "/api/v1/admin/workspaces/w-1/members",
        ADMIN_PREFIX, ADMIN_ACTION_OVERRIDES,
    );
    assert_eq!(action, "workspaces.add_member");
    assert_eq!(kind, "workspaces");
    assert_eq!(id.as_deref(), Some("w-1"));
}

#[test]
fn derive_action_security_login() {
    // Security plane uses CONTROL_PLANE_ACTION_OVERRIDES; the override
    // matches on the nested template regardless of mount prefix.
    let (action, kind, _id) = derive_action(
        &Method::POST, Some("/login"), "/api/v1/auth/login",
        &["/api/v1/auth"], CONTROL_PLANE_ACTION_OVERRIDES,
    );
    assert_eq!(action, "auth.login");
    assert_eq!(kind, "auth");
}

#[test]
fn derive_action_portal_keys() {
    // Portal plane DOES get the distinct portal_key.* naming.
    let (create, ck, _) = derive_action(
        &Method::POST, Some("/keys"), "/api/v1/portal/keys",
        PORTAL_PREFIX, CONTROL_PLANE_ACTION_OVERRIDES,
    );
    assert_eq!(create, "portal_key.create");
    assert_eq!(ck, "portal_key");
    let (revoke, rk, _) = derive_action(
        &Method::POST, Some("/keys/{id}/actions/revoke"),
        "/api/v1/portal/keys/k-1/actions/revoke",
        PORTAL_PREFIX, CONTROL_PLANE_ACTION_OVERRIDES,
    );
    assert_eq!(revoke, "portal_key.revoke");
    assert_eq!(rk, "portal_key");
}

/// The authorization code is a bearer on the way in and must never be
/// persisted; the PKCE verifier and sealed flow token likewise.
#[test]
fn a_request_bodys_oauth_material_is_redacted() {
    let body = Bytes::from(
        serde_json::json!({
            "code": "authz-code-abc",
            "code_verifier": "pkce-verifier-xyz",
            "flow_token": "sealed-blob",
            "id_token_hint": "eyJhbGciOiJSUzI1NiJ9.payload.sig",
            "grant_type": "authorization_code",
        })
        .to_string(),
    );
    let out = parse_and_redact(&body).expect("parses");
    for key in ["code", "code_verifier", "flow_token", "id_token_hint"] {
        assert_eq!(out[key], "[REDACTED]", "{key} must not be persisted");
    }
    // Non-secret context has to survive, or the row says nothing.
    assert_eq!(out["grant_type"], "authorization_code");
}

/// `code` names two different things, and only one of them is a secret.
///
/// In a request body it is the OAuth authorization code. In an error body it
/// is `ApiErrorCode` — the field the whole audit trail is read by. Redacting
/// it there would blind an operator to *why* anything was refused, across
/// every plane, which is the opposite of what the audit is for.
#[test]
fn an_error_bodys_code_is_kept_because_it_is_the_error_code() {
    let body = Bytes::from(
        serde_json::json!({
            "error": {
                "message": "the identity provider did not verify this email address",
                "type": "forbidden",
                "code": "oidc_email_not_verified",
            }
        })
        .to_string(),
    );
    let out = parse_error_body(&body).expect("parses");
    assert_eq!(out["error"]["code"], "oidc_email_not_verified");
}

/// A secret keeps its name wherever it appears — only `code` is scoped.
#[test]
fn an_error_bodys_genuine_secrets_are_still_redacted() {
    let body = Bytes::from(
        serde_json::json!({"error": {"code": "bad_request", "client_secret": "shh"}})
            .to_string(),
    );
    let out = parse_error_body(&body).expect("parses");
    assert_eq!(out["error"]["code"], "bad_request");
    assert_eq!(out["error"]["client_secret"], "[REDACTED]");
}

/// The deserialiser's own words, for each kind of value it quotes.
#[test]
fn a_refused_body_keeps_no_value_it_quotes() {
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Kind { One }
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Login { password: Option<String>, inputs: Option<std::collections::BTreeMap<String, String>>, kind: Option<Kind>, port: Option<u16> }
    for body in [
        r#"{"password": 90210777}"#,
        r#"{"password": 90210777.5}"#,
        r#"{"inputs": "sk-90210777"}"#,
        r#"{"inputs": "a\"\n, expected 90210777"}"#,
        r#"{"kind": "90210777"}"#,
        r#"{"port": 90210777}"#,
    ] {
        let said = serde_json::from_str::<Login>(body).expect_err(body).to_string();
        assert!(said.contains("90210777"), "the value is quoted: {said}");
        let kept = parse_error_body(&Bytes::from(format!("Failed to deserialize the JSON body: {said}"))).expect("parses");
        let kept = kept["raw"].as_str().expect("text");
        assert!(!kept.contains("90210777") && kept.contains("[REDACTED], expected "), "{kept}");
    }
}

/// Masked before the text is cut.
#[test]
fn a_plain_text_error_keeps_no_login() {
    let refused = |before: &str| {
        let text = format!("{before}no route to https://bot:pw-1@c.test");
        parse_error_body(&Bytes::from(text)).expect("parses")["raw"].as_str().expect("text").to_owned()
    };
    assert_eq!(refused(""), "no route to https://REDACTED@c.test");
    // The cut falls inside the login.
    let cut = refused(&"x".repeat(2048 - "no route to https://bot:pw".len()));
    assert!(cut.len() <= 2048 && !cut.contains("bot"), "{}", &cut[2000..]);
    assert_eq!(refused(&"é".repeat(2000)).len(), 2048);
}

/// The token endpoints are form-encoded, so this is the shape the busiest
/// security-audit surface actually arrives in. Parsing it is what keeps
/// `actor_identity` (lifted from `client_id`) from going NULL on every
/// grant attempt.
#[test]
fn a_form_encoded_grant_is_parsed_and_redacted() {
    let body = Bytes::from(concat!(
        "grant_type=authorization_code",
        "&code=authz-abc",
        "&client_id=cli",
        "&code_verifier=pkce-xyz",
        "&redirect_uri=http%3A%2F%2F127.0.0.1%3A8731%2Fcb",
    ));
    let out = parse_form_and_redact(&body).expect("parses");
    assert_eq!(out["grant_type"], "authorization_code");
    assert_eq!(out["client_id"], "cli", "actor_identity is lifted from this");
    assert_eq!(out["redirect_uri"], "http://127.0.0.1:8731/cb", "percent-decoded");
    assert_eq!(out["code"], "[REDACTED]");
    assert_eq!(out["code_verifier"], "[REDACTED]");
}

#[test]
fn an_empty_or_unparseable_form_yields_nothing_rather_than_an_empty_row() {
    assert!(parse_form_and_redact(&Bytes::new()).is_none());
}

#[test]
fn parse_and_redact_oversized_truncated() {
    let big = "x".repeat(MAX_PERSISTED_BODY_BYTES + 1);
    let raw = serde_json::to_vec(&json!({"value": big})).unwrap();
    let result = parse_and_redact(&Bytes::from(raw)).unwrap();
    assert_eq!(result["_truncated"], true);
}
