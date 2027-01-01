use super::*;

/// The rows of `content`, each made as it is taken.
fn content_rows(content: Content) -> impl Iterator<Item = ContentRow> {
    let Content { messages, tool_definitions, system_prompts, blobs } = content;
    messages
        .into_iter()
        .filter_map(|m| content_row(ContentRef::Message(m.hash.clone()), &m))
        .chain(tool_definitions.into_iter().filter_map(|d| content_row(ContentRef::ToolDefinition(d.hash.clone()), &d)))
        .chain(system_prompts.into_iter().filter_map(|p| content_row(ContentRef::SystemPrompt(p.hash.clone()), &p)))
        .chain(blobs.into_iter().filter_map(|b| content_row(ContentRef::Blob(b.blob_ref()), &b)))
}

impl OutboxV2 {
    /// [`OutboxV2::enqueue`] of `content`'s rows.
    async fn enqueue_content(&self, tenant: uuid::Uuid, records: &[Enqueued], content: Content) -> Result<Vec<usize>, EnqueueError> {
        self.enqueue(TenantId::from_config(tenant), records, content_rows(content).collect()).await
    }
}
use std::assert_matches;
use streamscope_core::audit::McpAuditRecord;
use streamscope_core::config::mcp::McpUserCredential;
use streamscope_core::mcp::sse_events::McpSseEventRecord;
use streamscope_edge_api::ingest::RowRef;
use std::collections::BTreeMap;

/// The keys a share's records name that it neither carries nor names
/// unavailable: the bodies admin-api acked, left out.
fn left_out(p: &PendingShare) -> Vec<ContentKey> {
    let carried: BTreeSet<(String, String)> = content_rows(p.share.content.clone()).map(|(r, _)| r.key()).collect();
    let unavailable: BTreeSet<(String, String)> = p.share.unavailable.iter().map(row_key).collect();
    let mut seen = BTreeSet::new();
    p.share
        .records
        .iter()
        .flat_map(Record::content_keys)
        .filter(|k| {
            let key = row_key(k);
            !carried.contains(&key) && !unavailable.contains(&key) && seen.insert(key)
        })
        .collect()
}

/// A share's content keys, by kind.
fn content_key_set(share: &TenantShare) -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut out: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    out.entry("message").or_default().extend(share.content.messages.iter().map(|m| m.hash.clone()));
    out.entry("tool_definition").or_default().extend(share.content.tool_definitions.iter().map(|t| t.hash.clone()));
    out.entry("blob").or_default().extend(share.content.blobs.iter().map(|b| b.content_hash.clone()));
    out
}

async fn outbox() -> OutboxV2 {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    OutboxV2::open(dir.to_str().unwrap()).await.unwrap()
}

fn event(tenant: uuid::Uuid, seq: i64) -> Record {
    Record::McpSseEvent(Box::new(McpSseEventRecord {
        tenant_id: tenant,
        user_id: uuid::Uuid::nil(),
        mcp_session_id: "s".into(),
        virtual_server_id: None,
        event_id: format!("e{seq}"),
        sequence: seq,
        event_data: vec![b'x'; 16],
        created_at: "2026-10-03T10:00:00Z".parse().unwrap(),
    }))
}

fn rotation(tenant: uuid::Uuid, token: &str, expires: Option<&str>) -> Record {
    Record::CredentialRotation(Box::new(McpUserCredential {
        tenant_id: tenant,
        user_id: uuid::Uuid::from_u128(1),
        upstream_server_id: uuid::Uuid::from_u128(2),
        encrypted_access_token: token.into(),
        encrypted_refresh_token: None,
        expires_at: expires.map(|s| s.parse().unwrap()),
        scope: None,
        connected_at: None,
    }))
}

fn message(hash: &str) -> MessageContent {
    MessageContent { hash: hash.into(), message: serde_json::json!({"role": "user", "content": hash}), content_size: 1 }
}

fn blob(hash: &str, len: usize) -> BlobContent {
    BlobContent {
        content_hash: hash.into(),
        blob_type: BlobType::ChatImage,
        media_type: "image/png".into(),
        data_base64: "A".repeat(len),
    }
}

fn blob_ref(hash: &str) -> ContentRef {
    ContentRef::Blob(BlobRef { content_hash: hash.into(), blob_type: BlobType::ChatImage })
}

/// A blob at the platform's cap is buffered whole, past the room other
/// content gets; one past the cap's row is not.
#[test]
fn a_blob_at_the_platform_cap_is_buffered_and_one_past_its_row_is_not() {
    let encoded = |decoded: usize| serde_json::to_vec(&blob("h", decoded.div_ceil(3) * 4)).unwrap();
    let cap = streamscope_edge_api::ingest::CONTENT_MAX_BYTES + 1024 * 1024;
    assert!(fit_content_under(&blob_ref("h"), encoded(cap), cap).is_some(), "the cap is buffered");
    let past = blob_row_max_bytes(cap) + 1;
    assert!(fit_content_under(&blob_ref("h"), vec![b'x'; past], cap).is_none(), "past the cap's row it is refused");
    assert!(fit_content_under(&blob_ref("h"), vec![b'x'; past - 1], cap).is_some(), "the row's bound itself is buffered");
}

fn with(record: Record) -> Enqueued {
    Enqueued { record }
}

/// An LLM turn of `tenant`, keyed by `seq`, naming `refs` — as its
/// history, tool set, system prompt and blobs: the content it needs.
fn turn_naming(tenant: uuid::Uuid, seq: i64, refs: Vec<ContentRef>) -> Enqueued {
    let mut turn = streamscope_core::audit::AuditRecord {
        request_id: uuid::Uuid::from_u128(1 << 64 | seq as u128),
        timestamp: "2026-10-03T10:00:00Z".parse().unwrap(),
        tenant_id: tenant,
        ..Default::default()
    };
    for r in refs {
        match r {
            ContentRef::Message(h) => turn.message_hashes.get_or_insert_with(Vec::new).push(h),
            ContentRef::ToolDefinition(h) => turn.tools_available_hash = Some(h),
            ContentRef::SystemPrompt(h) => turn.system_prompt_hash = Some(h),
            ContentRef::Blob(b) => turn.buffered_blobs.push(b),
        }
    }
    Enqueued { record: Record::LlmAudit(Box::new(turn)) }
}

async fn content_count(o: &OutboxV2) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM content").fetch_one(&o.reads).await.unwrap().0
}

#[tokio::test]
async fn the_process_epoch_grows_with_every_start_survives_a_reopen_and_a_restore() {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let o = OutboxV2::open(path).await.unwrap();
    let first = o.start_process().await.unwrap();
    assert!(first >= now, "at least the clock");
    let second = o.start_process().await.unwrap();
    assert!(second > first, "and always more than the last, however fast the restarts");
    drop(o);
    let reopened = OutboxV2::open(path).await.unwrap();
    let third = reopened.start_process().await.unwrap();
    assert!(third > second);
    // A store restored from an older backup: its counter is far behind.
    // The next start is the clock again — past every epoch a process of
    // this store started at before the restore (one per second, at most).
    sqlx::query("UPDATE meta SET value = 5 WHERE key = 'process_epoch'").execute(&mut *reopened.writer.acquire().await.unwrap()).await.unwrap();
    let restored = reopened.start_process().await.unwrap();
    assert!(restored >= now && restored > 5, "a restored counter restarts at the clock, not at its own value");
}

#[tokio::test]
async fn a_record_is_buffered_once_per_natural_key_and_content_once_per_hash() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let content = Content { messages: vec![message("m1")], ..Default::default() };
    o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("m1".into())])], content.clone()).await.unwrap();
    o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("m1".into())])], content.clone()).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 1);
    assert_eq!(content_count(&o).await, 1);
    // Positive control: another key is another record.
    o.enqueue_content(t, &[with(event(t, 2))], Content::default()).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 2);
}

#[tokio::test]
async fn a_share_carries_its_records_content_and_tenants_never_mix() {
    let o = outbox().await;
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    o.enqueue_content(
        a,
        &[turn_naming(a, 1, vec![ContentRef::Message("m1".into()), blob_ref("b1")])],
        Content { messages: vec![message("m1"), message("unused")], blobs: vec![blob("b1", 8)], ..Default::default() },
    )
    .await
    .unwrap();
    o.enqueue_content(b, &[turn_naming(b, 1, vec![ContentRef::Message("m2".into())])], Content { messages: vec![message("m2")], ..Default::default() })
        .await
        .unwrap();
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares.len(), 2);
    // Oldest tenant first.
    assert_eq!(shares[0].share.tenant, a);
    let keys = content_key_set(&shares[0].share);
    assert_eq!(keys["message"], BTreeSet::from(["m1".to_string()]), "only referenced content travels");
    assert_eq!(keys["blob"], BTreeSet::from(["b1".to_string()]));
    assert!(shares[0].share.records.iter().all(|r| r.tenant_id() == a));
    assert_eq!(shares[1].share.tenant, b);
    assert_eq!(content_key_set(&shares[1].share)["message"], BTreeSet::from(["m2".to_string()]));
}

#[tokio::test]
async fn the_oldest_records_age_counts_the_seconds_since_it_was_stored() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    assert_eq!(o.oldest_age_secs().await.unwrap(), 0, "nothing waits");
    o.enqueue_content(t, &[with(event(t, 1))], Content::default()).await.unwrap();
    assert!(o.oldest_age_secs().await.unwrap() < 60, "just stored");
    sqlx::query("UPDATE records SET created_at = created_at - 90000").execute(&o.writer).await.unwrap();
    o.enqueue_content(t, &[with(event(t, 2))], Content::default()).await.unwrap();
    let age = o.oldest_age_secs().await.unwrap();
    assert!((90..150).contains(&age), "the older of the two: {age}");
}

#[tokio::test]
async fn content_survives_until_its_last_referencing_record_commits() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let content = Content { messages: vec![message("shared")], ..Default::default() };
    o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("shared".into())])], content.clone()).await.unwrap();
    // The first share holds only the first record (a budget one record wide).
    let first = o.assemble_with(usize::MAX, 1, &Uploads::idle()).await.unwrap().remove(0);
    o.enqueue_content(t, &[turn_naming(t, 2, vec![ContentRef::Message("shared".into())])], content.clone()).await.unwrap();
    assert_eq!(first.share.records.len(), 1);
    assert_eq!(o.apply(&first, &ShareOutcome::Committed).await.unwrap(), Applied::Deleted);
    assert_eq!(o.pending().await.unwrap(), 1);
    assert_eq!(content_count(&o).await, 1, "the second record still needs the content");
    // Admin-api acked it with the first: the second record names it.
    let second = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert!(second.share.content.messages.is_empty());
    assert_eq!(left_out(&second), vec![ContentKey::Message { hash: "shared".into() }]);
    o.apply(&second, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 0);
    assert_eq!(content_count(&o).await, 0);
}

#[tokio::test]
async fn retry_keeps_everything_and_rejected_drops_like_committed() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("m".into())])], Content { messages: vec![message("m")], ..Default::default() })
        .await
        .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(o.apply(&share, &ShareOutcome::Retry { missing: vec![] }).await.unwrap(), Applied::Kept);
    assert_eq!(o.pending().await.unwrap(), 1);
    assert_eq!(content_count(&o).await, 1);
    let again = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(again.share.records.len(), 1, "a kept share is assembled again");
    let rejected = ShareOutcome::Rejected {
        rows: vec![RowRef { kind: RecordKind::McpSseEvent, key: again.share.records[0].natural_key() }],
        reason: "22003".into(),
    };
    assert_eq!(o.apply(&again, &rejected).await.unwrap(), Applied::Deleted);
    assert_eq!(o.pending().await.unwrap(), 0);
    assert_eq!(content_count(&o).await, 0);
}

#[tokio::test]
async fn tenant_deleted_drops_that_tenant_only() {
    let o = outbox().await;
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for t in [a, b] {
        o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("m".into())])], Content { messages: vec![message("m")], ..Default::default() })
            .await
            .unwrap();
    }
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    let of_a = shares.iter().find(|s| s.share.tenant == a).unwrap();
    o.apply(of_a, &ShareOutcome::TenantDeleted).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 1);
    assert_eq!(content_count(&o).await, 1);
    assert_eq!(o.assemble(usize::MAX, &Uploads::idle()).await.unwrap()[0].share.tenant, b);
}

/// A blob larger than any request carries is buffered whole (up to the
/// platform's cap, see `fit_content_under`) and goes up by itself, first;
/// the records then name it.
#[tokio::test]
async fn a_blob_past_what_a_request_carries_is_buffered_and_goes_up_by_itself() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    o.enqueue_content(t, &[turn_naming(t, 1, vec![blob_ref("huge"), blob_ref("fits")])], Content {
        blobs: vec![blob("huge", limit), blob("fits", 1024)],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(content_count(&o).await, 2, "both are buffered");
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].upload().map(|b| b.content_hash.as_str()), Some("huge"), "the large one goes up first");
    assert!(shares[0].share.records.is_empty());
    o.apply(&shares[0], &ShareOutcome::Committed).await.unwrap();
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert!(shares[0].upload().is_none());
    assert_eq!(left_out(&shares[0]), vec![ContentKey::Blob { content_hash: "huge".into(), blob_type: BlobType::ChatImage }]);
    let carried: BTreeSet<String> = shares[0].share.content.blobs.iter().map(|b| b.content_hash.clone()).collect();
    assert_eq!(carried, BTreeSet::from(["fits".to_string()]), "the small one travels with its record");
}

#[tokio::test]
async fn an_oversized_message_is_stored_as_a_marker_that_keeps_its_shape() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let big = MessageContent {
        hash: "m".into(),
        message: serde_json::json!({"role": "tool", "tool_call_id": "c1", "content": "x".repeat(limit)}),
        content_size: limit as i32,
    };
    o.enqueue_content(t, &[turn_naming(t, 1, vec![ContentRef::Message("m".into())])], Content {
        messages: vec![big],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0).share;
    let m = &share.content.messages[0].message;
    assert_eq!(m["tool_call_id"], "c1", "every other field is kept");
    assert_eq!(m["content"][1]["type"], "stripped");
    assert!(serde_json::to_vec(m).unwrap().len() < limit);
}

#[tokio::test]
async fn an_oversized_message_keeps_the_parts_that_pair_a_call_with_its_result() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let bulk = "x".repeat(limit);
    let anthropic = MessageContent {
        hash: "a".into(),
        message: serde_json::json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "is_error": false, "content": [{"type": "text", "text": bulk}]},
            {"type": "text", "text": "and a remark"},
            {"type": "mcp_tool_use", "id": "mcptoolu_1", "name": "search", "server_name": "s", "input": {"q": "x"}},
        ]}),
        content_size: limit as i32,
    };
    let gemini = MessageContent {
        hash: "g".into(),
        message: serde_json::json!({"role": "user", "parts": [
            {"functionResponse": {"name": "read_file", "id": "fc_1", "response": {"output": bulk},
                                  "parts": [{"inlineData": {"mimeType": "image/png", "data": bulk}}]}},
        ]}),
        content_size: limit as i32,
    };
    let refs = vec![ContentRef::Message("a".into()), ContentRef::Message("g".into())];
    o.enqueue_content(t, &[turn_naming(t, 1, refs)], Content { messages: vec![anthropic, gemini], ..Default::default() })
        .await
        .unwrap();
    let messages = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().into_iter().flat_map(|s| s.share.content.messages).collect::<Vec<_>>();
    let by_hash = |h: &str| messages.iter().find(|m| m.hash == h).unwrap().message.clone();

    let a = by_hash("a");
    let a_parts = a["content"].as_array().unwrap();
    assert_eq!(a_parts.len(), 4, "the result, the call, the note and the stripped part — not the plain text: {a}");
    assert_eq!((&a_parts[0]["type"], &a_parts[0]["tool_use_id"], &a_parts[0]["is_error"]), (&"tool_result".into(), &"toolu_1".into(), &false.into()));
    assert!(a_parts[0]["content"].as_str().unwrap().starts_with("[message not stored:"));
    assert_eq!((&a_parts[1]["id"], &a_parts[1]["name"], &a_parts[1]["input"]), (&"mcptoolu_1".into(), &"search".into(), &serde_json::json!({})));
    assert_eq!(a_parts[3]["type"], "stripped");

    let g = by_hash("g");
    let g_parts = g["parts"].as_array().unwrap();
    assert_eq!(g_parts.len(), 3, "{g}");
    let fr = &g_parts[0]["functionResponse"];
    assert_eq!((&fr["name"], &fr["id"]), (&"read_file".into(), &"fc_1".into()), "the call's name and id pair it");
    assert!(fr["response"]["note"].as_str().unwrap().starts_with("[message not stored:"));
    assert!(fr.get("parts").is_none(), "its bulk is gone");
    assert!(serde_json::to_vec(&g).unwrap().len() < limit);
}

#[tokio::test]
async fn a_record_too_large_is_shrunk_and_one_that_cannot_be_keeps_its_identity() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    // Built, not parsed: a value this deep is past what serde_json reads.
    let mut deep_params = serde_json::Value::Null;
    for _ in 0..MAX_DEPTH {
        deep_params = serde_json::Value::Array(vec![deep_params]);
    }
    // Bulk no string replacement can remove.
    let wide_params = serde_json::Value::Array(vec![serde_json::json!(1234567); limit / 4]);
    let mcp = |seq: u128, params: serde_json::Value| -> Record {
        let mut r: McpAuditRecord = serde_json::from_value(serde_json::json!({
            "request_id": uuid::Uuid::from_u128(seq), "timestamp": "2026-10-03T10:00:00Z",
            "tenant_id": t, "workspace_id": t, "user_id": t, "latency_total_ms": 1,
            "virtual_server_id": t, "method": "tools/call", "status_code": 200,
            "badges": [{"code": "mcp_legacy_sse"}], "error_message": "why".repeat(200),
        }))
        .unwrap();
        r.params = Some(streamscope_core::audit::mcp::JsonText::of(&params));
        Record::McpAudit(Box::new(r))
    };
    let mut large = mcp(0, serde_json::json!([1]));
    if let Record::McpAudit(r) = &mut large {
        r.error_detail = Some("e".repeat(limit));
    }
    o.enqueue_content(
        t,
        &[
            with(large),
            with(mcp(1, deep_params)),
            with(mcp(2, serde_json::json!([1]))),
            with(mcp(3, wide_params)),
        ],
        Content::default(),
    )
    .await
    .unwrap();
    assert_eq!(o.pending().await.unwrap(), 4, "nothing is dropped");
    let records = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().into_iter().flat_map(|s| s.share.records).collect::<Vec<_>>();
    let Record::McpAudit(r) = &records[0] else { unreachable!() };
    assert!(r.error_detail.as_deref().unwrap().starts_with("[not stored:"), "the largest string became a note");
    assert!(!r.badges.iter().any(|b| b.code() == "record_stripped"), "shrunk, not stripped");
    assert_matches!(&records[2], Record::McpAudit(r) if r.params.as_ref().map(|p| p.value()) == Some(serde_json::json!([1])), "a record that fits is untouched");
    for (record, seq, reason) in [(&records[1], 1, "too_deep"), (&records[3], 3, "oversized")] {
        let Record::McpAudit(r) = record else { unreachable!() };
        assert_eq!(r.request_id, uuid::Uuid::from_u128(seq), "its identity is kept");
        assert_eq!((r.status_code, r.method.as_str()), (Some(200), "tools/call"), "its status is kept");
        assert_eq!(r.params, None, "its payload is left out");
        assert_eq!(r.error_message.as_deref(), Some("why".repeat(200).as_str()), "a string that fits is kept whole");
        assert_eq!(
            r.badges,
            vec![
                streamscope_core::audit::AuditBadge::McpLegacySse,
                streamscope_core::audit::AuditBadge::RecordStripped { reason: reason.into() }
            ],
            "badged beside the badges it had"
        );
    }
}

#[test]
fn an_llm_audit_record_that_cannot_travel_keeps_its_identity_and_its_counters() {
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let t = uuid::Uuid::new_v4();
    let record = streamscope_core::audit::AuditRecord {
        request_id: uuid::Uuid::from_u128(7),
        tenant_id: t,
        model_used: "m".into(),
        prompt_tokens: 11,
        cost: 0.5,
        status_code: Some(200),
        request_params: Some(serde_json::Value::Array(vec![serde_json::json!(1234567); limit / 4])),
        message_hashes: Some(vec!["h1".into()]),
        ..Default::default()
    };
    let body = fit_record(&Record::LlmAudit(Box::new(record))).unwrap().expect("kept, not dropped").body;
    let Record::LlmAudit(r) = serde_json::from_slice::<Record>(&body).unwrap() else { unreachable!() };
    assert_eq!((r.request_id, r.tenant_id, r.model_used.as_str()), (uuid::Uuid::from_u128(7), t, "m"));
    assert_eq!((r.prompt_tokens, r.cost, r.status_code), (11, 0.5, Some(200)), "its counters are kept");
    assert_eq!(r.request_params, None);
    assert_eq!(r.message_hashes, Some(vec!["h1".to_string()]), "its turn still links its messages");
    assert_eq!(r.badges, vec![streamscope_core::audit::AuditBadge::RecordStripped { reason: "oversized".into() }]);
}

#[test]
fn an_event_or_a_credential_that_cannot_travel_whole_is_not_stripped() {
    let mut record = event(uuid::Uuid::new_v4(), 3);
    if let Record::McpSseEvent(e) = &mut record {
        e.event_data = vec![b'x'; streamscope_edge_api::ingest::CONTENT_MAX_BYTES];
    }
    assert!(fit_record(&record).unwrap().is_none(), "an emptied event would be replayed as nothing");
    let mut renamed = event(uuid::Uuid::new_v4(), 4);
    if let Record::McpSseEvent(e) = &mut renamed {
        e.event_id = "e".repeat(streamscope_edge_api::ingest::CONTENT_MAX_BYTES);
    }
    assert!(fit_record(&renamed).unwrap().is_none(), "a noted id would replay under a made-up id");
    let token = "t".repeat(streamscope_edge_api::ingest::CONTENT_MAX_BYTES);
    let credential = rotation(uuid::Uuid::new_v4(), &token, None);
    assert!(fit_record(&credential).unwrap().is_none(), "a noted token would replace a working credential");
    assert!(fit_record(&rotation(uuid::Uuid::new_v4(), "small", None)).unwrap().is_some());
    // Positive control: the same event, small, travels.
    assert!(fit_record(&event(uuid::Uuid::new_v4(), 3)).unwrap().is_some());
}

#[test]
fn a_record_whose_badges_are_the_bulk_keeps_one_of_each_code() {
    let limit = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    // Bulk no string replacement can remove: many badges, each short.
    let alert = |n: usize| streamscope_core::audit::AuditBadge::AgentAlert {
        axis: format!("x{n}"),
        level: streamscope_core::audit::badge::AlertLevel::Minor,
    };
    let record = streamscope_core::audit::AuditRecord {
        request_id: uuid::Uuid::from_u128(8),
        badges: std::iter::once(streamscope_core::audit::AuditBadge::Unpriced).chain((0..limit / 32).map(alert)).collect(),
        message_hashes: Some(vec!["m".into()]),
        tools_available_hash: Some("t".into()),
        system_prompt_hash: Some("p".into()),
        ..Default::default()
    };
    let body = fit_record(&Record::LlmAudit(Box::new(record))).unwrap().expect("kept, not dropped").body;
    let stripped = serde_json::from_slice::<Record>(&body).unwrap();
    // Past keeping its turn, it names no body: none is stored with no turn.
    assert!(stripped.content_keys().is_empty(), "{:?}", stripped.content_keys());
    let Record::LlmAudit(r) = stripped else { unreachable!() };
    assert_eq!(r.request_id, uuid::Uuid::from_u128(8));
    assert_eq!(
        r.badges,
        vec![
            streamscope_core::audit::AuditBadge::Unpriced,
            alert(0),
            streamscope_core::audit::AuditBadge::RecordStripped { reason: "oversized".into() }
        ],
        "one badge of each code it raised, and the stripped one"
    );
}

#[tokio::test]
async fn a_record_nested_past_the_default_parse_limit_but_within_the_bound_ships() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // Deeper than serde_json's default of 128, well within what the outbox admits.
    let mut params = serde_json::Value::Null;
    for _ in 0..200 {
        params = serde_json::Value::Array(vec![params]);
    }
    let mut r: McpAuditRecord = serde_json::from_value(serde_json::json!({
        "request_id": uuid::Uuid::from_u128(1), "timestamp": "2026-10-03T10:00:00Z",
        "tenant_id": t, "workspace_id": t, "user_id": t, "latency_total_ms": 1,
        "virtual_server_id": t, "method": "tools/call",
    }))
    .unwrap();
    r.params = Some(streamscope_core::audit::mcp::JsonText::of(&params));
    o.enqueue_content(t, &[with(Record::McpAudit(Box::new(r)))], Content::default()).await.unwrap();
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares.len(), 1, "read back, not dropped");
    assert_matches!(&shares[0].share.records[0], Record::McpAudit(r) if r.params.as_ref().map(|p| p.value()) == Some(params.clone()));
}

#[tokio::test]
async fn a_lone_record_sheds_content_no_request_could_carry_with_it() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let each = streamscope_edge_api::ingest::CONTENT_MAX_BYTES - 4096;
    let msg = |h: &str| MessageContent {
        hash: h.into(),
        message: serde_json::json!({"role": "user", "content": "y".repeat(each - 64)}),
        content_size: 1,
    };
    o.enqueue_content(
        t,
        &[turn_naming(t, 1, vec![ContentRef::Message("a".into()), ContentRef::Message("b".into())])],
        Content { messages: vec![msg("a"), msg("b")], ..Default::default() },
    )
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0).share;
    assert_eq!(share.records.len(), 1, "the record still ships");
    assert_eq!(share.content.messages.len(), 1, "one message was shed so the share fits a request");
    assert!(serde_json::to_vec(&share).unwrap().len() <= LONE_SHARE_MAX_BYTES);
    assert_eq!(content_count(&o).await, 1);
}

#[tokio::test]
async fn only_a_requests_first_share_may_pass_the_budget() {
    let o = outbox().await;
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    o.enqueue_content(a, &[with(event(a, 1))], Content::default()).await.unwrap();
    o.enqueue_content(b, &[with(event(b, 1))], Content::default()).await.unwrap();
    let one = serde_json::to_vec(&event(a, 1)).unwrap().len();
    // Room for about one record: the first tenant's goes, the second waits.
    let shares = o.assemble_with(one + one / 2, usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].share.tenant, a);
}

#[tokio::test]
async fn an_oversized_blob_travels_alone_first_and_is_then_named_not_carried() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[turn_naming(t, 1, vec![blob_ref("big"), ContentRef::Message("m".into())])], Content {
        messages: vec![message("m")],
        blobs: vec![blob("big", 4096)],
        ..Default::default()
    })
    .await
    .unwrap();
    let budget = 2048;
    let first = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert!(first.share.records.is_empty(), "content-only share");
    assert_eq!(content_key_set(&first.share)["blob"], BTreeSet::from(["big".to_string()]));
    // Until it commits, it is offered again as is.
    let retried = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert!(retried.share.records.is_empty());
    assert_eq!(o.apply(&first, &ShareOutcome::Committed).await.unwrap(), Applied::Shipped);
    assert_eq!(o.pending().await.unwrap(), 1, "the record is still buffered");
    let records = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(records.share.records.len(), 1);
    assert!(records.share.content.blobs.is_empty(), "a shipped blob is not carried again");
    assert_eq!(left_out(&records), vec![ContentKey::Blob { content_hash: "big".into(), blob_type: BlobType::ChatImage }]);
    assert_eq!(content_key_set(&records.share)["message"], BTreeSet::from(["m".to_string()]));
    // admin-api lost it: the next assembly ships it again.
    let missing = vec![ContentKey::Blob { content_hash: "big".into(), blob_type: BlobType::ChatImage }];
    o.apply(&records, &ShareOutcome::Retry { missing }).await.unwrap();
    let reship = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert!(reship.share.records.is_empty());
    assert_eq!(content_key_set(&reship.share)["blob"], BTreeSet::from(["big".to_string()]));
    // Once the records commit, the blob goes with them.
    o.apply(&reship, &ShareOutcome::Committed).await.unwrap();
    let last = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&last, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 0);
    assert_eq!(content_count(&o).await, 0);
}

/// An LLM turn of `tenant` naming `hashes` as its history.
fn turn(tenant: uuid::Uuid, request: u128, hashes: &[&str]) -> Record {
    Record::LlmAudit(Box::new(streamscope_core::audit::AuditRecord {
        request_id: uuid::Uuid::from_u128(request),
        tenant_id: tenant,
        message_hashes: Some(hashes.iter().map(|h| h.to_string()).collect()),
        ..Default::default()
    }))
}

#[tokio::test]
async fn a_body_a_turn_names_that_the_outbox_does_not_hold_is_named_unavailable() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // "kept" was buffered with the turn; "lost" never was (refused when
    // buffered, say): the record still names both.
    o.enqueue_content(t, &[with(turn(t, 1, &["kept", "lost"]))], Content {
        messages: vec![message("kept")],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(content_key_set(&share.share)["message"], BTreeSet::from(["kept".to_string()]), "what it holds is carried");
    assert_eq!(share.share.unavailable, vec![ContentKey::Message { hash: "lost".into() }]);
    assert!(left_out(&share).is_empty());
    // A body named twice in a share is accounted for once.
    o.enqueue_content(t, &[with(turn(t, 2, &["lost"]))], Content::default()).await.unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.records.len(), 2);
    assert_eq!(share.share.unavailable, vec![ContentKey::Message { hash: "lost".into() }]);
    // Content buffered beside a turn that does not name it is not kept,
    // and the share carries only what its turns name.
    o.enqueue_content(t, &[with(turn(t, 3, &[]))], Content {
        messages: vec![message("unnamed")],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.records.len(), 3);
    assert_eq!(content_key_set(&share.share)["message"], BTreeSet::from(["kept".to_string()]), "only what a turn names");
}

#[tokio::test]
async fn an_sse_event_needs_no_content_and_content_buffered_with_it_is_not_kept() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(event(t, 1))], Content { messages: vec![message("beside")], ..Default::default() })
        .await
        .unwrap();
    assert_eq!(content_count(&o).await, 0, "an event names nothing, so nothing is kept");
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.records.len(), 1);
    assert!(share.share.content.is_empty() && left_out(&share).is_empty() && share.share.unavailable.is_empty());
    // Positive control: a turn naming the same body keeps it.
    o.enqueue_content(t, &[turn_naming(t, 2, vec![ContentRef::Message("beside".into())])], Content {
        messages: vec![message("beside")],
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(content_count(&o).await, 1);
}

#[tokio::test]
async fn a_turn_stripped_past_its_blob_ships_while_another_blob_goes_up_and_its_blob_is_not_kept() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // Bulk no string replacement can remove: stripped to its identity,
    // it no longer names its blob.
    let alert = |n: usize| streamscope_core::audit::AuditBadge::AgentAlert {
        axis: format!("x{n}"),
        level: streamscope_core::audit::badge::AlertLevel::Minor,
    };
    let big = BlobRef { content_hash: "big".into(), blob_type: BlobType::ChatImage };
    let record = Record::LlmAudit(Box::new(streamscope_core::audit::AuditRecord {
        request_id: uuid::Uuid::from_u128(9),
        tenant_id: t,
        badges: (0..streamscope_edge_api::ingest::CONTENT_MAX_BYTES / 32).map(alert).collect(),
        buffered_blobs: vec![big.clone()],
        ..Default::default()
    }));
    assert_eq!(record.content_keys(), vec![ContentKey::from(big)], "named before it is stripped");
    o.enqueue_content(t, &[with(record)], Content { blobs: vec![blob("big", 4096)], ..Default::default() })
        .await
        .unwrap();
    assert_eq!(content_count(&o).await, 0, "a blob the stored turn does not name is not kept");
    // Another blob is on its way up: nothing may start, and the turn
    // needs nothing that waits.
    let busy = Uploads { held: vec![(t, "blob:chat_image".into(), "other".into())], may_start: false };
    let shares = o.assemble_with(usize::MAX, 2048, &busy).await.unwrap();
    let [share] = shares.as_slice() else { panic!("{} shares", shares.len()) };
    assert!(share.upload().is_none());
    assert_eq!(share.share.records.len(), 1, "read and shipped");
    assert!(share.share.content.is_empty() && left_out(share).is_empty() && share.share.unavailable.is_empty());
}

#[tokio::test]
async fn each_build_opens_only_its_own_store_and_leaves_every_other() {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let o = OutboxV2::open(path).await.unwrap();
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(event(t, 1))], Content::default()).await.unwrap();
    let first = o.instance().await.unwrap();
    o.close().await;
    // Positive control: this build's store reopens with what it held.
    let o = OutboxV2::open(path).await.unwrap();
    assert_eq!((o.pending().await.unwrap(), o.instance().await.unwrap()), (1, first));
    o.close().await;
    // The same store under other builds' names (an older one's, a later
    // one's) and a copy beside it: none is read, none is touched.
    let others = ["outbox_v2.s1.db", "outbox_v2.s99.db", "outbox_v2.s1.bak.db"];
    for other in others {
        std::fs::copy(dir.join(store_file()), dir.join(other)).unwrap();
    }
    std::fs::remove_file(dir.join(store_file())).unwrap();
    let o = OutboxV2::open(path).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 0, "another build's records are never read");
    assert_ne!(o.instance().await.unwrap(), first, "and a store created here is a new instance");
    let second = o.instance().await.unwrap();
    for other in others {
        assert!(dir.join(other).exists(), "{other} is left");
    }
    o.close().await;
    // Beside them, this build's store is kept whole; another build's
    // store that holds nothing is removed, having nothing to deliver.
    std::fs::copy(dir.join(store_file()), dir.join("outbox_v2.s97.db")).unwrap();
    let o = OutboxV2::open(path).await.unwrap();
    assert_eq!(o.instance().await.unwrap(), second);
    assert!(!dir.join("outbox_v2.s97.db").exists(), "an empty store of another build is removed");
    for other in others {
        assert!(dir.join(other).exists(), "{other}, holding a record, is still left");
    }
}

#[test]
fn a_store_file_names_its_version_and_nothing_else_is_a_store() {
    for (name, v) in [("outbox_v2.s0.db", 0), ("outbox_v2.s1.db", 1), ("outbox_v2.s12.db", 12)] {
        assert_eq!(store_version(name), Some(v), "{name}");
    }
    assert_eq!(store_version(&store_file()), Some(STORE_VERSION));
    for name in [
        "outbox_v2.db",
        "outbox_v2.db.lock",
        "outbox_v2.s1.db-wal",
        "outbox_v2.s1.bak.db",
        "outbox_v2.old.db",
        "outbox_v2.s.db",
        "outbox_v2.sx.db",
        "outbox_v3.s1.db",
    ] {
        assert_eq!(store_version(name), None, "{name}");
    }
}

#[test]
fn a_turn_whose_keys_would_not_fit_beside_it_is_stored_stripped() {
    let max = streamscope_edge_api::ingest::CONTENT_MAX_BYTES;
    let turn_of = |n: usize| {
        Record::LlmAudit(Box::new(streamscope_core::audit::AuditRecord {
            message_hashes: Some((0..n).map(|i| format!("{i:064x}")).collect()),
            ..Default::default()
        }))
    };
    // Each hash costs about 67 bytes in the body and 93 as a key.
    let past = turn_of(max / 120);
    assert!(serde_json::to_vec(&past).unwrap().len() < max, "the body alone fits");
    let Fitted { body, whole } = fit_record(&past).unwrap().expect("kept");
    assert!(!whole, "but not beside its keys");
    let stored: Record = serde_json::from_slice(&body).unwrap();
    assert!(body.len() + key_cost(&stored) <= max, "stored, it fits a request with every key it names");
    // Positive control: one that fits beside its keys is kept whole.
    let within = turn_of(max / 200);
    let Fitted { body, whole } = fit_record(&within).unwrap().expect("kept");
    assert!(whole && body.len() + key_cost(&within) <= max);
}

#[test]
fn key_bytes_is_the_keys_length_on_the_wire() {
    let hash = "0123456789abcdef".repeat(4);
    let mut refs = vec![
        ContentRef::Message(hash.clone()),
        ContentRef::ToolDefinition(hash.clone()),
        ContentRef::SystemPrompt(hash.clone()),
    ];
    refs.extend(BlobType::ALL.iter().map(|t| ContentRef::Blob(BlobRef { content_hash: hash.clone(), blob_type: *t })));
    for r in refs {
        let (kind, h) = r.key();
        assert_eq!(key_bytes(&kind, &h), serde_json::to_vec(&r.content_key()).unwrap().len() + 1, "{kind}");
    }
}

#[tokio::test]
async fn the_keys_a_share_names_count_toward_its_budget() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let hashes = |r: u128| (0..200).map(|i| format!("{r}-{i:062x}")).collect::<Vec<String>>();
    for r in 1..=2u128 {
        let named = hashes(r);
        let refs: Vec<&str> = named.iter().map(String::as_str).collect();
        // None of its bodies is held: each is named unavailable.
        o.enqueue_content(t, &[with(turn(t, r, &refs))], Content::default()).await.unwrap();
    }
    let first = hashes(1);
    let body = serde_json::to_vec(&turn(t, 1, &first.iter().map(String::as_str).collect::<Vec<_>>())).unwrap().len();
    // Room for two bodies, not for two bodies and their keys.
    let budget = body * 5 / 2;
    let share = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.unavailable.len(), 200);
    assert_eq!(share.share.records.len(), 1, "the second turn's keys do not fit beside the first's");
    assert!(share_size(&share.share) <= budget, "{} > {budget}", share_size(&share.share));
}

#[tokio::test]
async fn a_body_shed_because_no_request_could_carry_it_is_named_unavailable() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // Each fits what a request carries; together they do not.
    let big = |h: &str| MessageContent {
        hash: h.into(),
        message: serde_json::json!({"role": "user", "content": "x".repeat(10 * 1024 * 1024)}),
        content_size: 1,
    };
    o.enqueue_content(t, &[with(turn(t, 1, &["a", "b", "c"]))], Content {
        messages: vec![big("a"), big("b"), big("c")],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    let carried = content_key_set(&share.share)["message"].clone();
    assert_eq!(carried.len() + share.share.unavailable.len(), 3, "every body it names is carried or named lost");
    assert!(!carried.is_empty(), "what fits is still carried");
    for key in &share.share.unavailable {
        let ContentKey::Message { hash } = key else { panic!("{key:?}") };
        assert!(!carried.contains(hash));
    }
}

#[tokio::test]
async fn a_turn_carries_its_system_prompt_as_content() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let hash = streamscope_core::audit::system_prompt_hash("be brief");
    let Record::LlmAudit(mut r) = turn(t, 1, &[]) else { unreachable!() };
    r.system_prompt_hash = Some(hash.clone());
    let prompt = streamscope_edge_api::ingest::SystemPromptContent { hash: hash.clone(), prompt: "be brief".into(), content_size: 8 };
    o.enqueue_content(t, &[with(Record::LlmAudit(r))], Content {
        system_prompts: vec![prompt],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.content.system_prompts.len(), 1);
    assert_eq!(share.share.content.system_prompts[0].prompt, "be brief");
    assert!(share.share.unavailable.is_empty());
    o.apply(&share, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(content_count(&o).await, 0, "collected with its last record");
    // The next turn names it: admin-api acked it.
    let Record::LlmAudit(mut r) = turn(t, 2, &[]) else { unreachable!() };
    r.system_prompt_hash = Some(hash.clone());
    o.enqueue_content(t, &[with(Record::LlmAudit(r))], Content::default()).await.unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert!(share.share.content.system_prompts.is_empty());
    assert_eq!(left_out(&share), vec![ContentKey::SystemPrompt { hash }]);
}

#[tokio::test]
async fn a_body_admin_asks_for_is_carried_again() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(turn(t, 1, &["m"]))], Content {
        messages: vec![message("m")],
        ..Default::default()
    })
    .await
    .unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    let missing = vec![ContentKey::Message { hash: "m".into() }];
    assert_eq!(o.apply(&share, &ShareOutcome::Retry { missing }).await.unwrap(), Applied::Kept);
    let again = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(content_key_set(&again.share)["message"], BTreeSet::from(["m".to_string()]));
    assert!(left_out(&again).is_empty() && again.share.unavailable.is_empty());
}

#[tokio::test]
async fn a_record_whose_blobs_no_request_could_carry_together_sends_them_up_one_by_one() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let mb = 1024 * 1024;
    o.enqueue_content(t, &[turn_naming(t, 1, vec![blob_ref("a"), blob_ref("b"), blob_ref("c")])], Content {
        blobs: vec![blob("a", 13 * mb), blob("b", 12 * mb), blob("c", 11 * mb)],
        ..Default::default()
    })
    .await
    .unwrap();
    // Each fits a share; together they pass what a request carries.
    let first = o.assemble_with(usize::MAX, usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(first.upload().map(|b| b.content_hash.as_str()), Some("a"), "the largest goes up first");
    o.apply(&first, &ShareOutcome::Committed).await.unwrap();
    let records = o.assemble_with(usize::MAX, usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert!(records.upload().is_none(), "the rest now fit with their record");
    assert_eq!(records.share.records.len(), 1);
    let carried: BTreeSet<String> = records.share.content.blobs.iter().map(|b| b.content_hash.clone()).collect();
    assert_eq!(carried, BTreeSet::from(["b".to_string(), "c".to_string()]), "nothing is dropped");
    assert_eq!(left_out(&records), vec![ContentKey::Blob { content_hash: "a".into(), blob_type: BlobType::ChatImage }]);
}

#[tokio::test]
async fn a_record_waits_for_its_blob_on_its_way_up_and_the_rest_still_go() {
    let o = outbox().await;
    let (a, b, c) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let big = |t: uuid::Uuid, h: &str, seq| (vec![turn_naming(t, seq, vec![blob_ref(h)])], Content { blobs: vec![blob(h, 4096)], ..Default::default() });
    let (records, content) = big(a, "big-a", 1);
    o.enqueue_content(a, &records, content.clone()).await.unwrap();
    o.enqueue_content(b, &[with(event(b, 1))], Content::default()).await.unwrap();
    let (records, content) = big(c, "big-c", 1);
    o.enqueue_content(c, &records, content.clone()).await.unwrap();
    o.enqueue_content(a, &[with(event(a, 2))], Content::default()).await.unwrap();
    let budget = 2048;
    let shares = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap();
    let key = shares[0].upload_key().expect("a's blob goes up first");
    assert_eq!(key.0, a);
    // b's record is the request's first share of records, so it may pass the budget.
    assert_eq!(shares.iter().map(|s| s.share.tenant).collect::<Vec<_>>(), [a, b], "c's blob waits its turn");
    assert_eq!(shares.iter().filter(|s| s.upload().is_some()).count(), 1, "one blob is read to go up per request");
    // While it is on its way: a's record waits and a's next one goes, b's
    // goes, and no other blob starts.
    let held = Uploads { held: vec![key.clone()], may_start: false };
    let shares = o.assemble_with(usize::MAX, budget, &held).await.unwrap();
    assert_eq!(shares.iter().map(|s| s.share.tenant).collect::<Vec<_>>(), [a, b]);
    assert!(shares.iter().all(|s| s.upload().is_none()));
    assert!(matches!(&shares[0].share.records[..], [Record::McpSseEvent(e)] if e.sequence == 2));
    // Positive control: without it on its way, it is offered again.
    assert_eq!(o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap()[0].upload_key(), Some(key));
}

#[tokio::test]
async fn records_past_a_thousand_waiting_for_a_blob_are_still_reached() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let waiting: Vec<Enqueued> = (1..=1001).map(|i| turn_naming(t, i, vec![blob_ref("big")])).collect();
    o.enqueue_content(t, &waiting, Content { blobs: vec![blob("big", 4096)], ..Default::default() }).await.unwrap();
    o.enqueue_content(t, &[with(event(t, 2000))], Content::default()).await.unwrap();
    let key = o.assemble_with(usize::MAX, 2048, &Uploads::idle()).await.unwrap()[0].upload_key().expect("the blob goes up");
    let held = Uploads { held: vec![key], may_start: false };
    let shares = o.assemble_with(usize::MAX, 2048, &held).await.unwrap();
    assert!(
        matches!(&shares[..], [s] if matches!(&s.share.records[..], [Record::McpSseEvent(e)] if e.sequence == 2000)),
        "the record after the waiting ones goes"
    );
    // With no blob on its way but none allowed to start, a record whose blob
    // is too large for a share is left out the same way (the first read
    // above is the control: there, it went up).
    let blocked = Uploads { held: vec![], may_start: false };
    let shares = o.assemble_with(usize::MAX, 2048, &blocked).await.unwrap();
    assert!(shares.iter().all(|s| s.upload().is_none() && s.share.records.len() == 1));
}

#[tokio::test]
async fn a_blob_waiting_to_be_sent_again_holds_back_no_other_tenants_blob() {
    let o = outbox().await;
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    o.enqueue_content(a, &[turn_naming(a, 1, vec![blob_ref("big-a")])], Content { blobs: vec![blob("big-a", 4096)], ..Default::default() })
        .await
        .unwrap();
    o.enqueue_content(a, &[with(event(a, 2))], Content::default()).await.unwrap();
    o.enqueue_content(b, &[turn_naming(b, 1, vec![blob_ref("big-b")])], Content { blobs: vec![blob("big-b", 4096)], ..Default::default() })
        .await
        .unwrap();
    let a_key = o.assemble_with(usize::MAX, 2048, &Uploads::idle()).await.unwrap()[0].upload_key().unwrap();
    // a's blob waits out its backoff; a still sorts first and ships its
    // next record, and b's blob may go up.
    let waiting = Uploads { held: vec![a_key], may_start: true };
    let shares = o.assemble_with(usize::MAX, 2048, &waiting).await.unwrap();
    assert!(shares.iter().any(|s| s.share.tenant == a && s.share.records.len() == 1));
    assert_eq!(shares.iter().filter_map(|s| s.upload_key()).map(|k| k.0).collect::<Vec<_>>(), [b]);
}

#[tokio::test]
async fn one_request_reads_one_blob_to_go_up() {
    let o = outbox().await;
    let (a, c) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for (t, h) in [(a, "big-a"), (c, "big-c")] {
        o.enqueue_content(t, &[turn_naming(t, 1, vec![blob_ref(h)])], Content { blobs: vec![blob(h, 4096)], ..Default::default() })
            .await
            .unwrap();
    }
    let shares = o.assemble_with(usize::MAX, 2048, &Uploads::idle()).await.unwrap();
    assert_eq!(shares.len(), 1, "c's blob is not read while a's is the one going up");
    assert_eq!(shares[0].upload_key().map(|k| k.0), Some(a));
    o.apply(&shares[0], &ShareOutcome::Committed).await.unwrap();
    // Positive control: once a's record has gone too, c's blob goes up.
    let shares = o.assemble_with(usize::MAX, 2048, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].share.records.len(), 1, "a's record, naming its blob");
    o.apply(&shares[0], &ShareOutcome::Committed).await.unwrap();
    let shares = o.assemble_with(usize::MAX, 2048, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].upload_key().map(|k| k.0), Some(c));
}

#[tokio::test]
async fn a_refused_blob_is_dropped_and_its_record_ships_without_it() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[turn_naming(t, 1, vec![blob_ref("big")])], Content {
        blobs: vec![blob("big", 4096)],
        ..Default::default()
    })
    .await
    .unwrap();
    let budget = 2048;
    let first = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert!(first.share.records.is_empty(), "content-only share");
    let refused = ShareOutcome::Rejected { rows: vec![], reason: "refused".into() };
    assert_eq!(o.apply(&first, &refused).await.unwrap(), Applied::Deleted);
    assert_eq!(content_count(&o).await, 0, "the refused blob is gone");
    let records = o.assemble_with(usize::MAX, budget, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(records.share.records.len(), 1, "the record still ships");
    assert!(records.share.content.blobs.is_empty() && left_out(&records).is_empty(), "without the blob");
    o.apply(&records, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 0);
}

#[tokio::test]
async fn a_second_process_cannot_open_a_store_in_use() {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let first = OutboxV2::open(path).await.unwrap();
    let second = OutboxV2::open(path).await;
    assert!(second.is_err_and(|e| e.to_string().contains("another proxy process")), "one process per data directory");
    drop(first);
    assert!(OutboxV2::open(path).await.is_ok(), "released with the store");
}

#[tokio::test]
async fn the_instance_id_is_created_once_with_the_store() {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let o = OutboxV2::open(path).await.unwrap();
    let id = o.instance().await.unwrap();
    assert_eq!(o.instance().await.unwrap(), id);
    drop(o);
    assert_eq!(OutboxV2::open(path).await.unwrap().instance().await.unwrap(), id, "kept across a reopen");
    assert_ne!(outbox().await.instance().await.unwrap(), id, "another store is another instance");
}

#[tokio::test]
async fn a_share_stops_at_the_budget_and_the_request_at_its_own() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let records: Vec<Enqueued> = (1..=10).map(|i| with(event(t, i))).collect();
    o.enqueue_content(t, &records, Content::default()).await.unwrap();
    let one = serde_json::to_vec(&event(t, 1)).unwrap().len();
    let shares = o.assemble_with(usize::MAX, one * 3, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].share.records.len(), 3);
    // Oldest first.
    let seqs: Vec<i64> = shares[0]
        .share
        .records
        .iter()
        .map(|r| match r {
            Record::McpSseEvent(e) => e.sequence,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);
    // A record larger than the budget still travels, alone.
    assert_eq!(o.assemble_with(usize::MAX, 1, &Uploads::idle()).await.unwrap()[0].share.records.len(), 1);
    // No budget left in the request: nothing assembled.
    assert!(o.assemble_with(0, one * 3, &Uploads::idle()).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_newer_rotation_survives_the_commit_of_an_older_one_in_flight() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(rotation(t, "old", Some("2030-01-01T00:00:00Z")))], Content::default())
        .await
        .unwrap();
    let in_flight = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.enqueue_content(t, &[with(rotation(t, "new", Some("2031-01-01T00:00:00Z")))], Content::default())
        .await
        .unwrap();
    o.apply(&in_flight, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 1, "the newer rotation is still buffered");
    let next = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert!(serde_json::to_string(&next.share.records).unwrap().contains("new"));
}

#[tokio::test]
async fn a_buffered_rotation_is_replaced_only_by_a_later_expiry() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let token_of = |o: &OutboxV2| {
        let pool = o.reads.clone();
        async move {
            let (b,): (Vec<u8>,) = sqlx::query_as("SELECT body FROM records").fetch_one(&pool).await.unwrap();
            match serde_json::from_slice::<Record>(&b).unwrap() {
                Record::CredentialRotation(c) => c.encrypted_access_token,
                _ => unreachable!(),
            }
        }
    };
    o.enqueue_content(t, &[with(rotation(t, "first", Some("2026-10-03T10:00:00Z")))], Content::default()).await.unwrap();
    o.enqueue_content(t, &[with(rotation(t, "older", Some("2026-10-03T09:00:00Z")))], Content::default()).await.unwrap();
    assert_eq!(token_of(&o).await, "first");
    o.enqueue_content(t, &[with(rotation(t, "newer", Some("2026-10-03T11:00:00Z")))], Content::default()).await.unwrap();
    assert_eq!(token_of(&o).await, "newer");
    assert_eq!(o.pending().await.unwrap(), 1);
}

#[tokio::test]
async fn the_cap_evicts_the_oldest_records_and_only_their_content() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    for i in 1..=200 {
        let hash = format!("m{i}");
        let mut m = message(&hash);
        m.message = serde_json::json!({"content": "x".repeat(2000)});
        o.enqueue_content(t, &[turn_naming(t, i, vec![ContentRef::Message(hash)])], Content { messages: vec![m], ..Default::default() })
            .await
            .unwrap();
    }
    let full = o.logical_size().await.unwrap();
    assert_eq!(o.size_bytes().await.unwrap(), full, "the size the metrics read is the one the cap measures");
    assert_eq!(o.enforce_cap(full).await.unwrap(), 0, "at the cap nothing is evicted");
    assert_eq!(o.evicted_total(), 0);
    let evicted = o.enforce_cap(full / 2).await.unwrap();
    assert!(evicted > 0);
    assert_eq!(o.evicted_total(), evicted, "every evicted record is counted");
    let left = o.pending().await.unwrap();
    assert_eq!(left + evicted, 200);
    // Every remaining record still has its content, and no orphan is kept.
    assert_eq!(content_count(&o).await, left as i64);
    let oldest: (i64,) = sqlx::query_as("SELECT MIN(id) FROM records").fetch_one(&o.reads).await.unwrap();
    assert_eq!(oldest.0, evicted as i64 + 1, "the oldest went first");
}

async fn ack_count(o: &OutboxV2) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM acked").fetch_one(&o.reads).await.unwrap().0
}

/// One turn of a session whose history is `1..=n`, with the bodies it
/// names, as the proxy enqueues it.
async fn enqueue_history(o: &OutboxV2, t: uuid::Uuid, n: usize) {
    let hashes: Vec<String> = (1..=n).map(|i| format!("m{i}")).collect();
    let refs = hashes.iter().map(|h| h.as_str()).collect::<Vec<_>>();
    let content = Content { messages: hashes.iter().map(|h| message(h)).collect(), ..Default::default() };
    o.enqueue_content(t, &[with(turn(t, n as u128, &refs))], content.clone()).await.unwrap();
}

/// A stored key as the capture computes one: 64 hex digits.
fn hex_key(n: u32) -> String {
    format!("{n:064x}")
}

#[tokio::test]
async fn a_body_is_known_once_committed_with_a_record_that_names_it() {
    use streamscope_core::proxy::known_bodies::Kind;
    let holds = |t, key: &str| streamscope_core::proxy::known_bodies::holds(TenantId::from_config(t), Kind::Message, key);
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let (named, unnamed, late) = (hex_key(1), hex_key(2), hex_key(3));
    let content = Content { messages: vec![message(&named), message(&unnamed)], ..Default::default() };
    let first = turn(t, 1, &[named.as_str()]);
    o.enqueue_content(t, &[with(first.clone())], content.clone()).await.unwrap();
    assert!(holds(t, &named), "committed with the record naming it");
    assert!(!holds(t, &unnamed), "a body no record of the call names is not kept");
    // The same record again (held under its natural key, kept as it was)
    // with a body it did not bring the first time: not kept either.
    let again = Content { messages: vec![message(&late)], ..Default::default() };
    let Record::LlmAudit(mut same) = first else { unreachable!() };
    same.message_hashes = Some(vec![named.clone(), late.clone()]);
    o.enqueue_content(t, &[with(Record::LlmAudit(same))], again.clone()).await.unwrap();
    assert!(!holds(t, &late), "a record already held brings no body");
    assert!(!holds(uuid::Uuid::new_v4(), &named), "known to its own tenant alone");
    // A tool set is known the same way, in its own store.
    let tools = hex_key(4);
    let Record::LlmAudit(mut with_tools) = turn(t, 5, &[]) else { unreachable!() };
    with_tools.tools_available_hash = Some(tools.clone());
    let set = streamscope_edge_api::ingest::ToolDefinitionContent { hash: tools.clone(), definition: serde_json::json!([]), content_size: 2 };
    o.enqueue_content(t, &[with(Record::LlmAudit(with_tools))], Content { tool_definitions: vec![set], ..Default::default() })
        .await
        .unwrap();
    assert!(streamscope_core::proxy::known_bodies::holds(TenantId::from_config(t), Kind::ToolDefinition, &tools));
    assert!(!holds(t, &tools), "not as a message");
}

#[tokio::test]
async fn a_known_body_held_nowhere_is_forgotten() {
    use streamscope_core::proxy::known_bodies::{Kind, add};
    let holds = |t, key: &str| streamscope_core::proxy::known_bodies::holds(TenantId::from_config(t), Kind::Message, key);
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // Named unavailable in a share: the edge holds neither a row nor an ack.
    let lost = hex_key(10);
    add(TenantId::from_config(t), [(Kind::Message, lost.as_str())]);
    o.enqueue_content(t, &[with(turn(t, 1, &[lost.as_str()]))], Content::default()).await.unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.unavailable, vec![ContentKey::Message { hash: lost.clone() }]);
    assert!(!holds(t, &lost));
    o.apply(&share, &ShareOutcome::Committed).await.unwrap();
    // Admin-api asks for one again: it holds it no longer.
    let purged = hex_key(11);
    o.enqueue_content(t, &[with(turn(t, 2, &[purged.as_str()]))], Content { messages: vec![message(&purged)], ..Default::default() })
        .await
        .unwrap();
    assert!(holds(t, &purged), "positive control: committed, so known");
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    let missing = vec![ContentKey::Message { hash: purged.clone() }];
    o.apply(&share, &ShareOutcome::Retry { missing }).await.unwrap();
    assert!(!holds(t, &purged));
    // The tenant is deleted: none of its bodies is held.
    let gone = hex_key(12);
    o.enqueue_content(t, &[with(turn(t, 3, &[gone.as_str()]))], Content { messages: vec![message(&gone)], ..Default::default() })
        .await
        .unwrap();
    assert!(holds(t, &gone));
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&share, &ShareOutcome::TenantDeleted).await.unwrap();
    assert!(!holds(t, &gone));
}

/// A body evicted at the outbox's cap with the records that brought it is
/// held nowhere (admin-api never had it): it is known no longer.
#[tokio::test]
async fn a_body_evicted_at_the_cap_is_forgotten() {
    use streamscope_core::proxy::known_bodies::Kind;
    let holds = |t, key: &str| streamscope_core::proxy::known_bodies::holds(TenantId::from_config(t), Kind::Message, key);
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let evicted = hex_key(20);
    o.enqueue_content(t, &[with(turn(t, 1, &[evicted.as_str()]))], Content { messages: vec![message(&evicted)], ..Default::default() })
        .await
        .unwrap();
    assert!(holds(t, &evicted), "known once buffered");
    assert!(o.enforce_cap(1).await.unwrap() > 0, "the record is evicted");
    assert!(!holds(t, &evicted));
}

#[tokio::test]
async fn a_session_carries_each_body_once_and_names_the_rest() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let (mut carried, mut left) = (0usize, 0usize);
    for n in 1..=30 {
        enqueue_history(&o, t, n).await;
        let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
        assert_eq!(share.share.content.messages.len(), 1, "turn {n} carries only the body it added");
        assert_eq!(share.share.content.messages[0].hash, format!("m{n}"));
        carried += share.share.content.messages.len();
        left += left_out(&share).len();
        assert_eq!(o.apply(&share, &ShareOutcome::Committed).await.unwrap(), Applied::Deleted);
    }
    // Linear, where carrying the whole history would be 30·31/2 = 465.
    assert_eq!(carried, 30);
    assert_eq!(left, 29 * 30 / 2, "every earlier body is named by the turn and left out");
    assert_eq!(content_count(&o).await, 0, "a body acked and needed by no record is not kept");
    assert_eq!(ack_count(&o).await, 30);
}

#[tokio::test]
async fn only_a_committed_share_is_an_ack() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    enqueue_history(&o, t, 1).await;
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&share, &ShareOutcome::Retry { missing: vec![] }).await.unwrap();
    assert_eq!(ack_count(&o).await, 0, "nothing was written");
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    let rejected = ShareOutcome::Rejected { rows: vec![], reason: "22021".into() };
    o.apply(&share, &rejected).await.unwrap();
    assert_eq!(ack_count(&o).await, 0, "a share admin-api refused part of may not hold what it carried");
    // So the next turn carries it again; and a commit acks it.
    enqueue_history(&o, t, 2).await;
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(share.share.content.messages.len(), 2);
    o.apply(&share, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(ack_count(&o).await, 2);
}

#[tokio::test]
async fn a_body_admin_names_missing_after_its_ack_is_carried_again() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    enqueue_history(&o, t, 1).await;
    let first = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&first, &ShareOutcome::Committed).await.unwrap();
    // The next turn is buffered with its whole history, acked or not.
    enqueue_history(&o, t, 2).await;
    let second = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(left_out(&second), vec![ContentKey::Message { hash: "m1".into() }]);
    // Admin-api purged its copy.
    let missing = vec![ContentKey::Message { hash: "m1".into() }];
    assert_eq!(o.apply(&second, &ShareOutcome::Retry { missing }).await.unwrap(), Applied::Asked);
    let again = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(content_key_set(&again.share)["message"], BTreeSet::from(["m1".to_string(), "m2".to_string()]));
    assert!(left_out(&again).is_empty() && again.share.unavailable.is_empty());
}

#[tokio::test]
async fn an_acked_body_admin_lost_and_the_edge_no_longer_holds_is_named_unavailable() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    enqueue_history(&o, t, 1).await;
    let first = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&first, &ShareOutcome::Committed).await.unwrap();
    // A later turn names the body without it: the outbox holds no row.
    o.enqueue_content(t, &[with(turn(t, 2, &["m1"]))], Content::default()).await.unwrap();
    let second = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert_eq!(left_out(&second), vec![ContentKey::Message { hash: "m1".into() }], "acked: named, though no row holds it");
    let missing = vec![ContentKey::Message { hash: "m1".into() }];
    o.apply(&second, &ShareOutcome::Retry { missing }).await.unwrap();
    let again = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    assert!(left_out(&again).is_empty());
    assert_eq!(again.share.unavailable, vec![ContentKey::Message { hash: "m1".into() }]);
    o.apply(&again, &ShareOutcome::Committed).await.unwrap();
    assert_eq!(ack_count(&o).await, 0, "a body named unavailable is no ack");
}

#[tokio::test]
async fn a_deleted_tenant_forgets_its_acks_only() {
    let o = outbox().await;
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for t in [a, b] {
        enqueue_history(&o, t, 1).await;
        let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
        o.apply(&share, &ShareOutcome::Committed).await.unwrap();
    }
    enqueue_history(&o, a, 2).await;
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    o.apply(&share, &ShareOutcome::TenantDeleted).await.unwrap();
    let left: Vec<(String,)> = sqlx::query_as("SELECT tenant_id FROM acked").fetch_all(&o.reads).await.unwrap();
    assert_eq!(left, vec![(b.to_string(),)]);
}

#[tokio::test]
async fn the_cap_forgets_every_ack_before_it_evicts_a_record() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let keys: Vec<(String, String)> =
        (0..20_000).map(|_| ("message".to_string(), format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple()))).collect();
    o.ack(&t.to_string(), &keys).await.unwrap();
    for seq in 0..10 {
        o.enqueue_content(t, &[with(event(t, seq))], Content::default()).await.unwrap();
    }
    let full = o.logical_size().await.unwrap();
    assert_eq!(o.enforce_cap(full).await.unwrap(), 0, "at the cap nothing is forgotten");
    assert_eq!(ack_count(&o).await, 20_000);
    assert_eq!(o.enforce_cap(full / 2).await.unwrap(), 0, "the acks alone made the room: no record evicted");
    assert_eq!(o.pending().await.unwrap(), 10);
    assert_eq!(ack_count(&o).await, 0);
    // With no ack left to forget, records go.
    assert!(o.enforce_cap(o.page_size).await.unwrap() > 0);
}

#[tokio::test]
async fn an_ack_no_share_named_for_a_day_is_forgotten_and_one_named_lives_on() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let keys = [("message".to_string(), "old".to_string()), ("message".to_string(), "named".to_string())];
    o.ack(&t.to_string(), &keys).await.unwrap();
    let stale = chrono::Utc::now().timestamp_millis() - ACK_TTL_MS - 1;
    sqlx::query("UPDATE acked SET acked_at = ?").bind(stale).execute(&mut *o.writer.acquire().await.unwrap()).await.unwrap();
    // Named again by a committed share: renewed, past the renewal interval.
    o.ack(&t.to_string(), &keys[1..]).await.unwrap();
    assert_eq!(o.forget_stale_acks().await.unwrap(), 1);
    let left: Vec<(String,)> = sqlx::query_as("SELECT hash FROM acked").fetch_all(&o.reads).await.unwrap();
    assert_eq!(left, vec![("named".to_string(),)]);
    // Renewed at most once per interval: a fresh ack is not rewritten.
    let before: (i64,) = sqlx::query_as("SELECT acked_at FROM acked").fetch_one(&o.reads).await.unwrap();
    sqlx::query("UPDATE acked SET acked_at = acked_at - 1").execute(&mut *o.writer.acquire().await.unwrap()).await.unwrap();
    o.ack(&t.to_string(), &keys[1..]).await.unwrap();
    let after: (i64,) = sqlx::query_as("SELECT acked_at FROM acked").fetch_one(&o.reads).await.unwrap();
    assert_eq!(after.0, before.0 - 1);
}

/// WAL: a read in progress (a share being assembled) does not hold back a
/// write, and a write in progress does not hold back a read.
#[tokio::test]
async fn a_long_read_neither_holds_back_a_write_nor_waits_for_one() {
    use sqlx::Connection;
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(event(t, 1))], Content::default()).await.unwrap();
    let quick = std::time::Duration::from_secs(2);
    // A read transaction left open on a reader.
    let mut reader = o.reads.acquire().await.unwrap();
    let mut read = reader.begin().await.unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM records").fetch_one(&mut *read).await.unwrap();
    assert_eq!(n, 1);
    tokio::time::timeout(quick, o.enqueue_content(t, &[with(event(t, 2))], Content::default()))
        .await
        .expect("a write is not held back by an open read")
        .unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM records").fetch_one(&mut *read).await.unwrap();
    assert_eq!(n, 1, "the open read keeps the snapshot it started with");
    drop(read);
    drop(reader);
    // A write transaction left open on the writer.
    let mut w = o.writer.acquire().await.unwrap();
    let mut write = w.begin().await.unwrap();
    sqlx::query("DELETE FROM records").execute(&mut *write).await.unwrap();
    let pending = tokio::time::timeout(quick, o.pending()).await.expect("a read is not held back by an open write").unwrap();
    assert_eq!(pending, 2, "a read sees what is committed, and only that");
    write.rollback().await.unwrap();
}

/// Every write goes through the one writer: a write that comes while a
/// long write transaction holds it waits its turn, past SQLite's busy
/// timeout (5 s), which a write on a connection of its own would hit.
#[tokio::test]
async fn a_write_waits_its_turn_behind_a_long_one_and_is_not_lost() {
    use sqlx::Connection;
    let o = std::sync::Arc::new(outbox().await);
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[with(event(t, 1))], Content::default()).await.unwrap();
    let share = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap().remove(0);
    let (holding, held) = tokio::sync::oneshot::channel();
    let long = {
        let o = o.clone();
        tokio::spawn(async move {
            let mut w = o.writer.acquire().await.unwrap();
            let mut tx = w.begin().await.unwrap();
            sqlx::query("INSERT INTO meta (key, value) VALUES ('long', 1)").execute(&mut *tx).await.unwrap();
            holding.send(()).unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            tx.commit().await.unwrap();
        })
    };
    held.await.unwrap();
    let (next, none) = ([with(event(t, 2))], Content::default());
    let (enqueued, applied, swept, epoch) = tokio::join!(
        o.enqueue_content(t, &next, none.clone()),
        o.apply(&share, &ShareOutcome::Committed),
        o.forget_stale_acks(),
        o.start_process(),
    );
    enqueued.expect("the enqueue waited its turn");
    assert_eq!(applied.expect("the outcome waited its turn"), Applied::Deleted);
    swept.expect("the sweep waited its turn");
    epoch.expect("the epoch waited its turn");
    long.await.unwrap();
    assert_eq!(o.pending().await.unwrap(), 1, "the shipped record went, the new one is held");
}

/// A share decides on each record's size and reads a body only once its
/// record goes in: a record left behind by the budget is not read — here
/// one that would not read back, which a read would have dropped.
#[tokio::test]
async fn a_share_reads_no_body_of_a_record_it_leaves_behind() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    for seq in 1..=5 {
        o.enqueue_content(t, &[with(event(t, seq))], Content::default()).await.unwrap();
    }
    let (len,): (i64,) = sqlx::query_as("SELECT length(body) FROM records WHERE id = 1").fetch_one(&o.reads).await.unwrap();
    sqlx::query("UPDATE records SET body = zeroblob(length(body)) WHERE id > 2")
        .execute(&mut *o.writer.acquire().await.unwrap())
        .await
        .unwrap();
    let shares = o.assemble_with(usize::MAX, 2 * len as usize, &Uploads::idle()).await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].share.records.len(), 2, "the budget holds two records");
    assert_eq!(o.pending().await.unwrap(), 5, "the three left behind were never read, so none was found unreadable");
    // Positive control: once reached, an unreadable record is dropped.
    let shares = o.assemble_with(usize::MAX, usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].share.records.len(), 2);
    assert_eq!(o.pending().await.unwrap(), 2);
}

/// A record deleted for any reason takes with it the content only it
/// named, in the same transaction: a record dropped unread leaves no body
/// behind that no share would ever name again, and a body another record
/// names stays.
#[tokio::test]
async fn a_record_dropped_unread_takes_the_content_only_it_named() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    let content = Content { messages: vec![message("only"), message("shared")], ..Default::default() };
    let records = [
        turn_naming(t, 1, vec![ContentRef::Message("only".into()), ContentRef::Message("shared".into())]),
        turn_naming(t, 2, vec![ContentRef::Message("shared".into())]),
    ];
    o.enqueue_content(t, &records, content.clone()).await.unwrap();
    sqlx::query("UPDATE records SET body = zeroblob(length(body)) WHERE id = 1")
        .execute(&mut *o.writer.acquire().await.unwrap())
        .await
        .unwrap();
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert_eq!(shares[0].share.records.len(), 1, "the readable turn ships");
    assert_eq!(o.pending().await.unwrap(), 1, "the unreadable one is dropped");
    let left: Vec<(String,)> = sqlx::query_as("SELECT hash FROM content ORDER BY hash").fetch_all(&o.reads).await.unwrap();
    assert_eq!(left, vec![("shared".to_string(),)], "its own body went with it; the shared one stays");
}

/// A batch past one transaction is written in several, each its records
/// with the bodies they bring: one that fails loses its own records only,
/// and the error names the ones the others hold.
#[tokio::test]
async fn a_batch_past_one_transaction_loses_only_the_records_of_the_one_that_fails() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    // Each record between half a transaction and a whole one: one each.
    let sized = |seq: i64, data: usize| {
        let mut r = event(t, seq);
        if let Record::McpSseEvent(e) = &mut r {
            e.event_data = vec![b'x'; data];
        }
        r
    };
    let size = |data: usize| serde_json::to_vec(&sized(1, data)).unwrap().len();
    let per_byte = (size(1000) - size(0)) as f64 / 1000.0;
    let data = ((TX_MAX_BYTES as f64 * 0.75 - size(0) as f64) / per_byte) as usize;
    assert!(size(data) > TX_MAX_BYTES / 2 && size(data) < TX_MAX_BYTES);
    let records: Vec<Enqueued> = (1..=4).map(|seq| with(sized(seq, data))).collect();
    let refused = records[1].record.natural_key().replace('\'', "''");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON records WHEN NEW.natural_key = '{refused}' \
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )))
    .execute(&mut *o.writer.acquire().await.unwrap())
    .await
    .unwrap();
    let e = o.enqueue_content(t, &records, Content::default()).await.expect_err("one transaction is refused");
    assert_eq!((e.held, e.lost), (vec![0, 2, 3], 1), "the refused record alone is lost");
    assert_eq!(o.pending().await.unwrap(), 3);
}

/// A store not yet swept has every body no record names removed when it
/// opens; a body a record names stays.
#[tokio::test]
async fn a_body_no_record_names_is_swept_when_the_store_opens() {
    let dir = std::env::temp_dir().join(format!("streamscope_outbox_v2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let o = OutboxV2::open(path).await.unwrap();
    let t = uuid::Uuid::new_v4();
    let content = Content { messages: vec![message("named"), message("orphan")], ..Default::default() };
    let records = [
        turn_naming(t, 1, vec![ContentRef::Message("named".into())]),
        turn_naming(t, 2, vec![ContentRef::Message("orphan".into())]),
    ];
    o.enqueue_content(t, &records, content.clone()).await.unwrap();
    // The record alone deleted: its body is left with no record naming it.
    sqlx::query("DELETE FROM records WHERE id = 2").execute(&o.writer).await.unwrap();
    // A store not yet swept.
    sqlx::query("DELETE FROM meta WHERE key = 'orphans_swept'").execute(&o.writer).await.unwrap();
    o.close().await;
    let o = OutboxV2::open(path).await.unwrap();
    let left: Vec<(String,)> = sqlx::query_as("SELECT hash FROM content").fetch_all(&o.reads).await.unwrap();
    assert_eq!(left, vec![("named".to_string(),)]);
    o.close().await;
}

/// A body one transaction of an enqueue wrote and took back (the record
/// that brought it was already buffered, naming none) is written again by
/// the later transaction whose record names it.
#[tokio::test]
async fn a_body_an_earlier_transaction_took_back_is_written_for_the_record_that_names_it() {
    let o = outbox().await;
    let t = uuid::Uuid::new_v4();
    o.enqueue_content(t, &[turn_naming(t, 1, vec![])], Content::default()).await.unwrap();
    // Two records past one transaction together: each its own.
    let big = |seq: i64| {
        let mut e = turn_naming(t, seq, vec![ContentRef::Message("x".into())]);
        if let Record::LlmAudit(r) = &mut e.record {
            r.user_agent = Some("u".repeat(TX_MAX_BYTES * 2 / 3));
        }
        e
    };
    let content = Content { messages: vec![message("x")], ..Default::default() };
    o.enqueue_content(t, &[big(1), big(2)], content.clone()).await.unwrap();
    let left: Vec<(String,)> = sqlx::query_as("SELECT hash FROM content").fetch_all(&o.reads).await.unwrap();
    assert_eq!(left, vec![("x".to_string(),)], "the second record's body is held");
    let shares = o.assemble(usize::MAX, &Uploads::idle()).await.unwrap();
    assert!(shares.iter().all(|s| s.share.unavailable.is_empty()), "no body is named unavailable");
}
