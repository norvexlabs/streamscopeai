use super::*;
use streamscope_edge_api::ingest::Content;

/// [`take_content`], its rows read back into the content they hold.
fn take_into(record: &mut AuditRecord, content: &mut Content) {
    let mut rows = Vec::new();
    take_content(record, &mut rows);
    for (key, bytes) in rows {
        match key {
            ContentRef::Message(_) => content.messages.push(serde_json::from_slice(&bytes).unwrap()),
            ContentRef::ToolDefinition(_) => content.tool_definitions.push(serde_json::from_slice(&bytes).unwrap()),
            ContentRef::SystemPrompt(_) => content.system_prompts.push(serde_json::from_slice(&bytes).unwrap()),
            ContentRef::Blob(_) => content.blobs.push(serde_json::from_slice(&bytes).unwrap()),
        }
    }
}

/// Every audit-loss counter and cache outcome reaches the wire field
/// named for it — a swap would show a loss as a hold, or misses as hits.
#[test]
fn the_report_names_each_loss_counter_and_cache_outcome_by_its_own_field() {
    let mut s = crate::stats::ProxyStats::new().snapshot();
    s.audit_held_total = 11;
    s.audit_dropped_total = 12;
    s.outbox_evicted_total = 13;
    s.cache_lookups = [1, 2, 3, 4];
    let r = reported_stats(s);
    assert_eq!((r.audit_held_total, r.audit_dropped_total, r.outbox_evicted_total), (11, 12, 13));
    let c = r.cache;
    assert_eq!((c.hits_total, c.observe_hits_total, c.misses_total, c.bypasses_total), (1, 2, 3, 4));
}

/// One tenant whose write the outbox refuses loses its own records only:
/// every other tenant's in the same batch land, and the loss is counted
/// for exactly the refused records.
#[tokio::test]
async fn a_tenant_whose_write_fails_takes_no_other_tenants_records_with_it() {
    use sqlx::{Connection, Executor};
    let dir = std::env::temp_dir().join(format!("streamscope_sink_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let outbox = Arc::new(OutboxV2::open(dir.to_str().unwrap()).await.unwrap());
    let file = dir.join(crate::outbox_v2::store_file());
    let refused = uuid::Uuid::new_v4();
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", file.display())).await.unwrap();
    conn.execute(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON records WHEN NEW.tenant_id = '{refused}' \
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )))
    .await
    .unwrap();
    drop(conn);
    let event = |tenant: uuid::Uuid, seq: i64| {
        Record::McpSseEvent(Box::new(McpSseEventRecord {
            tenant_id: tenant,
            user_id: uuid::Uuid::nil(),
            mcp_session_id: "s".into(),
            virtual_server_id: None,
            event_id: format!("e{seq}"),
            sequence: seq,
            event_data: b"x".to_vec(),
            created_at: chrono::Utc::now(),
        }))
    };
    // Eight other tenants: whatever order the batch is written in, most
    // are written after the refused one.
    let others: Vec<uuid::Uuid> = (0..8).map(|_| uuid::Uuid::new_v4()).collect();
    let batch = others.iter().map(|t| event(*t, 1)).chain([event(refused, 1), event(refused, 2)]);
    let sink = OutboxSink::new(outbox.clone());
    let mut held = 0;
    let lost = sink.enqueue_plain(batch, |_| held += 1).await;
    assert_eq!((held, lost), (8, 2), "the refused tenant's two records lost, every other held");
    assert_eq!(outbox.pending().await.unwrap(), 8);
    drop(outbox);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A forwarded LLM record's request memory share is given back once its
/// tenant's records are stored — and once they are lost too: a share
/// never outlives the content it counts.
#[tokio::test]
async fn a_forwarded_records_request_share_is_given_back_once_stored_or_lost() {
    use sqlx::{Connection, Executor};
    use streamscope_core::memory_budget::MemoryBudget;
    let dir = std::env::temp_dir().join(format!("streamscope_sink_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let outbox = Arc::new(OutboxV2::open(dir.to_str().unwrap()).await.unwrap());
    let file = dir.join(crate::outbox_v2::store_file());
    let (stored, refused) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", file.display())).await.unwrap();
    conn.execute(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON records WHEN NEW.tenant_id = '{refused}' \
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )))
    .await
    .unwrap();
    drop(conn);
    const MIB: u64 = 1024 * 1024;
    let budget = MemoryBudget::exactly(4 * MIB);
    let record = |tenant: uuid::Uuid| {
        let mut hold = budget.hold();
        hold.grow_to(MIB).expect("room");
        AuditRecord {
            request_id: uuid::Uuid::new_v4(),
            tenant_id: tenant,
            request_memory: Some(streamscope_core::proxy::request_memory::shared(hold, None)),
            ..Default::default()
        }
    };
    let batch = vec![record(stored), record(refused)];
    // Positive control: the records alone hold their shares.
    assert_eq!(budget.held_bytes(), 2 * MIB, "a queued record keeps its request's share");
    let sink = OutboxSink::new(outbox.clone());
    let lost = AuditForwarderTrait::forward_batch(&sink, batch).await.unwrap();
    assert_eq!(lost, 1, "the refused tenant's record is lost, the other stored");
    assert_eq!(outbox.pending().await.unwrap(), 1);
    assert_eq!(budget.held_bytes(), 0, "both shares given back: the stored one's and the lost one's");
    drop(outbox);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the edge carries for a turn is every body the record names
/// (`Record::content_keys`, which admin-api checks), each under the key
/// the record names it by — so a turn with all its bodies names none
/// unavailable.
#[test]
fn a_turn_carries_every_body_its_record_names() {
    let call: streamscope_core::api::domain_request::DomainMediaCall = serde_json::from_value(serde_json::json!({
        "endpoint": "image_edit",
        "model": "m",
        "input": [{"type": "blob_ref", "content_hash": "up", "media_type": "image/png"}],
        "output": [
            {"type": "blob_ref", "content_hash": "out", "media_type": "image/png", "blob_type": "response_body"},
            {"type": "blob_ref", "content_hash": "out2", "media_type": "image/png", "blob_type": "response_body"},
        ],
    }))
    .unwrap();
    let mut record = AuditRecord {
        link_hashes: Some(vec!["h1".into(), "h2".into()]),
        request_messages_json: Some(vec![
            CapturedMessage::Body(r#"{"role":"user","content":"a"}"#.into()),
            CapturedMessage::Body(r#"{"role":"user","content":"b"}"#.into()),
        ]),
        tools_available_hash: Some("tools".into()),
        tool_definitions_to_buffer: vec![streamscope_core::audit::ToolDefinitionBlobEntry {
            hash: "tools".into(),
            tenant_id: String::new(),
            definition_json: "[]".into(),
            content_size: 2,
        }],
        system_prompt: Some("be brief".into()),
        media_call: Some(call),
        media_blob_data: Some(bytes::Bytes::from_static(b"up")),
        media_response_blob_data: Some(bytes::Bytes::from_static(b"out")),
        message_blobs: vec![streamscope_core::audit::MessageBlobEntry {
            content_hash: "out2".into(),
            blob_type: BlobType::ResponseBody,
            media_type: "image/png".into(),
            data: bytes::Bytes::from_static(b"out2"),
            size_bytes: 4,
        }, streamscope_core::audit::MessageBlobEntry {
            // Stripped: no bytes to store, so never named.
            content_hash: "stripped".into(),
            blob_type: BlobType::ChatImage,
            media_type: "image/png".into(),
            data: bytes::Bytes::new(),
            size_bytes: 0,
        }],
        ..Default::default()
    };
    let mut content = Content::default();
    take_into(&mut record, &mut content);
    let prompt_hash = streamscope_core::audit::system_prompt_hash("be brief");
    assert_eq!(record.system_prompt, None, "the prompt travels as content");
    assert_eq!(record.system_prompt_hash.as_deref(), Some(prompt_hash.as_str()));
    assert_eq!(content.system_prompts.len(), 1);
    assert_eq!((content.system_prompts[0].prompt.as_str(), content.system_prompts[0].content_size), ("be brief", 8));
    assert_eq!(record.buffered_blobs, vec![BlobRef { content_hash: "out2".into(), blob_type: BlobType::ResponseBody }]);
    let carried: std::collections::HashSet<_> = content.keys().collect();
    let named = Record::LlmAudit(Box::new(record)).content_keys();
    assert_eq!(named.len(), 7, "{named:?}");
    for key in &named {
        assert!(carried.contains(key), "{key:?} is named but not carried");
    }
    // No prompt, or an empty one: nothing is carried or named.
    let mut empty = AuditRecord { system_prompt: Some(String::new()), ..Default::default() };
    let mut content = Content::default();
    take_into(&mut empty, &mut content);
    assert!(content.is_empty());
    assert_eq!(empty.system_prompt_hash, None);
}

/// A message the content store holds is named by its stored key and not
/// carried; one beside it that it lacks is carried under its own.
#[test]
fn a_known_message_is_named_and_not_carried() {
    let body = r#"{"role":"user","content":"new"}"#;
    let mut record = AuditRecord {
        link_hashes: Some(vec!["h1".into(), "h2".into()]),
        request_messages_json: Some(vec![
            CapturedMessage::Known { key: "k".repeat(64) },
            CapturedMessage::Body(body.into()),
        ]),
        ..Default::default()
    };
    let mut content = Content::default();
    take_into(&mut record, &mut content);
    let new_key = streamscope_core::proxy::content::stored_message_key(&serde_json::from_str(body).unwrap()).0;
    assert_eq!(record.message_hashes, Some(vec!["k".repeat(64), new_key.clone()]));
    assert_eq!(content.messages.iter().map(|m| m.hash.clone()).collect::<Vec<_>>(), vec![new_key]);
}

/// A message is stored, and its turn names it, under the hash of the
/// stored bytes: two messages the session-link hash cannot tell apart — a
/// teammate's `<system-reminder>`, their `name` — are two bodies, so one
/// user's message is never read back for another's turn.
#[test]
fn a_message_is_named_by_the_hash_of_what_is_stored() {
    let ship = |link: &str, messages: &[serde_json::Value]| {
        let mut record = AuditRecord {
            link_hashes: Some(vec![link.to_string(); messages.len()]),
            request_messages_json: Some(messages.iter().map(|m| CapturedMessage::Body(m.to_string())).collect()),
            ..Default::default()
        };
        let mut content = Content::default();
        take_into(&mut record, &mut content);
        (record.message_hashes.unwrap_or_default(), content.messages)
    };
    let prompt = |reminder: &str| serde_json::json!({"role": "user", "content": [
        {"type": "text", "text": format!("<system-reminder>{reminder}</system-reminder>")},
        {"type": "text", "text": "commit"},
    ]});
    // One link hash (the reminder left out), two different messages.
    let (alice, alice_bodies) = ship("same-link", &[prompt("alice@example.com")]);
    let (bob, bob_bodies) = ship("same-link", &[prompt("bob@example.com")]);
    assert_ne!(alice, bob, "two different messages are two stored bodies");
    for (keys, bodies) in [(&alice, &alice_bodies), (&bob, &bob_bodies)] {
        let stored = serde_json::to_string(&bodies[0].message).unwrap();
        assert_eq!(keys[0], hex::encode(<sha2::Sha256 as sha2::Digest>::digest(stored.as_bytes())), "the key is the hash of the stored bytes");
        assert_eq!(bodies[0].hash, keys[0], "the body travels under the key its turn names");
        assert_eq!(bodies[0].content_size as usize, stored.len());
    }
    // A field the link hash does not read is part of the message, too.
    let (named_a, _) = ship("l", &[serde_json::json!({"role": "user", "name": "alice", "content": "hi"})]);
    let (named_b, _) = ship("l", &[serde_json::json!({"role": "user", "name": "bob", "content": "hi"})]);
    assert_ne!(named_a, named_b);
    // The body is stored exactly as sent — a member named like a cache
    // breakpoint in a tool's arguments included.
    let call = serde_json::json!({"role": "model", "parts": [{"functionCall": {"name": "fetch", "args": {"cache_control": "no-store"}}}]});
    let (_, call_bodies) = ship("l", std::slice::from_ref(&call));
    assert_eq!(call_bodies[0].message, call);
    // Positive control: the same message, sent twice, is one body.
    let plain = serde_json::json!({"role": "user", "content": [{"type": "text", "text": "hi"}]});
    let (p1, _) = ship("l", std::slice::from_ref(&plain));
    let (p2, _) = ship("l", std::slice::from_ref(&plain));
    assert_eq!(p1, p2);
    // A message with no body to ship names a key no stored body has.
    let mut record = AuditRecord { link_hashes: Some(vec!["abc".into()]), ..Default::default() };
    let mut content = Content::default();
    take_into(&mut record, &mut content);
    assert_eq!(record.message_hashes, Some(vec!["unstored-abc".to_string()]));
    assert!(content.messages.is_empty());
}

#[tokio::test]
async fn a_record_moving_on_during_a_count_is_counted() {
    // One record moves one stage on (0 the stream tasks, 1 the channels, 2
    // the outbox) right after the count's `after`-th read, whichever stage
    // that read was: read in the order a record moves, some read still
    // counts it, between any two of the three reads.
    for from in 0..2u8 {
        for after in 1..=2u8 {
            let at = std::cell::Cell::new(from);
            let reads = std::cell::Cell::new(0u8);
            let read = |stage: u8| {
                let seen = u64::from(at.get() == stage);
                reads.set(reads.get() + 1);
                if reads.get() == after && at.get() < 2 {
                    at.set(at.get() + 1);
                }
                seen
            };
            let counted: Result<u64, ()> =
                count_upstream_first(|| read(0), || read(1), || async { Ok(read(2)) }).await;
            assert!(
                counted.expect("counted") >= 1,
                "a record moving on from stage {from} after read {after} was counted by no read"
            );
        }
    }
}

#[test]
fn only_admins_own_refusal_settles_a_blob() {
    use reqwest::StatusCode as S;
    let read = |status, body: &[u8]| match upload_refusal(status, body) {
        Some(Refusal::TenantGone) => "tenant gone",
        Some(Refusal::Settled) => "settled",
        None => "retried",
    };
    let answer = |code: &str| format!(r#"{{"error":{{"message":"m","type":"invalid_request","code":"{code}"}}}}"#).into_bytes();
    assert_eq!(read(S::GONE, &answer("tenant_not_found")), "tenant gone");
    assert_eq!(read(S::BAD_REQUEST, &answer("validation_failed")), "settled");
    assert_eq!(read(S::PAYLOAD_TOO_LARGE, &answer("payload_too_large")), "settled");
    assert_eq!(read(S::UNPROCESSABLE_ENTITY, &answer("edge_blob_refused")), "settled");
    // The same status from an ingress, or a code that does not go with it: retried.
    assert_eq!(read(S::PAYLOAD_TOO_LARGE, b"<html>413 Request Entity Too Large</html>"), "retried");
    assert_eq!(read(S::BAD_REQUEST, b""), "retried");
    assert_eq!(read(S::PAYLOAD_TOO_LARGE, &answer("edge_blob_refused")), "retried");
    assert_eq!(read(S::NOT_FOUND, &answer("tenant_not_found")), "retried");
    assert_eq!(read(S::INTERNAL_SERVER_ERROR, &answer("internal_error")), "retried");
}

#[test]
fn only_records_admin_stored_or_refused_count_as_shipped() {
    let ok = || -> Result<Applied, anyhow::Error> { Ok(Applied::Deleted) };
    let rejected = ShareOutcome::Rejected { rows: vec![], reason: "bad".into() };
    assert_eq!(shipped_records(&ShareOutcome::Committed, &ok(), 3), 3);
    assert_eq!(shipped_records(&rejected, &ok(), 3), 3);
    assert_eq!(shipped_records(&ShareOutcome::TenantDeleted, &ok(), 3), 0, "dropped, not shipped");
    assert_eq!(shipped_records(&ShareOutcome::Retry { missing: vec![] }, &Ok(Applied::Kept), 3), 0);
    assert_eq!(
        shipped_records(&ShareOutcome::Committed, &Err(anyhow::anyhow!("disk")), 3),
        0,
        "the outbox still holds what it failed to let go"
    );
}

#[test]
fn a_blob_goes_up_under_its_media_type_only_when_admin_can_read_it_back() {
    let sent = |m: &str| upload_media_type(m).to_str().unwrap().to_string();
    assert_eq!(sent("image/png"), "image/png");
    assert_eq!(sent("image/png; name=\"a b\""), "image/png; name=\"a b\"");
    let longest = format!("image/{}", "x".repeat(UPLOAD_MEDIA_TYPE_MAX_BYTES - 6));
    assert_eq!(sent(&longest), longest);
    for unreadable in [
        String::new(),
        format!("{longest}x"),
        "image/png;name=é".to_string(),
        "image/png\u{7f}".to_string(),
        "image/png\n".to_string(),
    ] {
        assert_eq!(sent(&unreadable), "application/octet-stream", "{unreadable:?}");
    }
}

#[test]
fn one_shot_events_are_numbered_in_order_and_kept_until_answered() {
    let mut o = OneShots::default();
    let missing = |m: &str| {
        EdgeHealthEvent::ModelMissing(streamscope_core::proxy::health::EndpointModelMissing {
            tenant_id: uuid::Uuid::nil(),
            endpoint_id: uuid::Uuid::nil(),
            model: m.into(),
            url: "http://e".into(),
        })
    };
    o.push(missing("a"));
    o.push(missing("b"));
    let carried = o.next_id;
    o.push(missing("c"));
    assert_eq!(o.model_missing.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1, 2, 3]);
    o.answered(carried);
    assert_eq!(o.model_missing.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3], "a later event stays");
    assert_eq!(o.health.len() + o.model_missing.len(), 1);
}

#[test]
fn one_shot_events_are_held_to_their_cap_dropping_the_oldest() {
    let mut o = OneShots::default();
    let missing = || {
        EdgeHealthEvent::ModelMissing(streamscope_core::proxy::health::EndpointModelMissing {
            tenant_id: uuid::Uuid::nil(),
            endpoint_id: uuid::Uuid::nil(),
            model: "m".into(),
            url: "http://e".into(),
        })
    };
    for _ in 0..ONE_SHOTS_MAX {
        o.push(missing());
    }
    assert_eq!(o.model_missing.len(), ONE_SHOTS_MAX, "at the cap: all kept");
    assert_eq!(o.model_missing[0].id, 1);
    o.push(missing());
    assert_eq!(o.model_missing.len(), ONE_SHOTS_MAX, "past it: held to it");
    assert_eq!(o.model_missing[0].id, 2, "the oldest went");
    assert_eq!(o.model_missing.last().map(|e| e.id), Some(ONE_SHOTS_MAX as u64 + 1));
}

#[test]
fn unanswered_usage_is_held_to_its_cap_dropping_the_oldest_windows() {
    use streamscope_core::usage::{UsageMetric, UsageScopeKind, UsageWindowKind};
    let key = |w: u64| UsageCounterKey {
        tenant_id: uuid::Uuid::nil(),
        scope_kind: UsageScopeKind::Tenant,
        scope_id: uuid::Uuid::nil(),
        metric: UsageMetric::BudgetMicros,
        window_kind: UsageWindowKind::Minute,
        window_start_ms: w,
    };
    let mut usage: HashMap<UsageCounterKey, u64> = (0..UNANSWERED_USAGE_MAX as u64).map(|w| (key(w), 1)).collect();
    hold_usage_to_its_cap(&mut usage);
    assert_eq!(usage.len(), UNANSWERED_USAGE_MAX, "at the cap: all kept");
    usage.insert(key(UNANSWERED_USAGE_MAX as u64), 1);
    usage.insert(key(UNANSWERED_USAGE_MAX as u64 + 1), 1);
    hold_usage_to_its_cap(&mut usage);
    assert_eq!(usage.len(), UNANSWERED_USAGE_MAX);
    assert!(!usage.contains_key(&key(0)) && !usage.contains_key(&key(1)), "the oldest windows went");
    assert!(usage.contains_key(&key(UNANSWERED_USAGE_MAX as u64 + 1)), "the newest stays");
}

#[test]
fn an_mcp_user_event_reaches_the_bus_of_its_user_and_virtual_server() {
    let bus = crate::mcp::event_bus::PerUserEventBus::new(8);
    let (t, u, vs) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2), uuid::Uuid::from_u128(3));
    let mut rx = bus.subscribe(TenantId::from_config(t), McpAccount::new(u), VirtualServerId::new(vs));
    let event = |body: serde_json::Value| Event { id: 1, tenant: t, body };
    dispatch_event(&bus, &event(serde_json::json!({
        "type": "mcp_user_event", "tenant_id": t, "user_id": u, "method": "notifications/tools/list_changed",
        "mcp_session_id": "s1", "virtual_server_id": vs,
    })));
    let got = rx.try_recv().expect("published");
    let text = String::from_utf8(got.0.to_vec()).unwrap();
    assert!(text.starts_with("event: notification\ndata: "));
    assert!(text.contains("notifications/tools/list_changed") && text.contains("s1"));
    // An event of another kind, or one naming no virtual server, is not published.
    dispatch_event(&bus, &event(serde_json::json!({ "type": "other" })));
    dispatch_event(&bus, &event(serde_json::json!({
        "type": "mcp_user_event", "tenant_id": t, "user_id": u, "method": "m",
    })));
    assert!(rx.try_recv().is_err());
}

#[test]
fn backoff_doubles_to_its_cap_and_resets() {
    let mut b = Backoff::new(Duration::from_secs(8));
    let first = b.fail();
    let second = b.fail();
    assert!(second > first.mul_f64(1.5), "doubles (jitter is at most a quarter)");
    for _ in 0..20 {
        b.fail();
    }
    let max = Duration::from_secs(8);
    assert!(b.fail() >= max, "reaches its own cap");
    assert!(b.fail() <= max + max / 4);
    assert!(Backoff::for_sync().max <= LONGEST_WAIT, "the sync loop's never passes the live window's share");
    b.reset();
    assert!(b.fail() <= Backoff::initial() + Backoff::initial() / 4);
}

#[test]
fn only_a_retry_that_forgot_an_ack_goes_again_without_backing_off() {
    let asked = ShareOutcome::Retry { missing: vec![streamscope_edge_api::ingest::ContentKey::Message { hash: "m".into() }] };
    assert!(!backs_off(&asked, &Ok(Applied::Asked)), "the bodies it forgot go now");
    assert!(backs_off(&asked, &Ok(Applied::Kept)), "nothing forgotten: the same share would be asked again");
    assert!(backs_off(&asked, &Err(anyhow::anyhow!("disk full"))), "an ask not recorded is named again");
    assert!(backs_off(&ShareOutcome::Retry { missing: vec![] }, &Ok(Applied::Kept)), "a transient retry");
    assert!(!backs_off(&ShareOutcome::Committed, &Ok(Applied::Deleted)));
}
