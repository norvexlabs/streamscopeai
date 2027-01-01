use super::*;
use std::assert_matches;

#[test]
fn empty_builder_finishes_empty() {
    assert!(BadgeBuilder::new().finish().is_empty());
}

/// What one finished builder says of the emulated server tools: each
/// type once, with its keys.
fn substituted_servers(badges: Vec<AuditBadge>) -> std::collections::BTreeMap<String, Vec<String>> {
    badges
        .into_iter()
        .filter_map(|b| match b {
            AuditBadge::WebSubstitutedServer { server_type, not_honoured } => Some((server_type, not_honoured)),
            _ => None,
        })
        .collect()
}

proptest::proptest! {
    /// However the `WebSubstitutedServer` badges of a request reach the
    /// row — added in any order, split between builders merged in any
    /// order — it carries ONE badge per server type, whose keys are the
    /// sorted union of every badge's for that type: no path drops a key
    /// or repeats one.
    #[test]
    fn substituted_server_keys_are_the_union_in_any_order(
        badges in proptest::collection::vec(
            (0usize..2, proptest::collection::vec(0usize..4, 0..4)),
            1..8,
        ),
        split in 0usize..8,
        merge_first in proptest::bool::ANY,
    ) {
        const TYPES: [&str; 2] = ["web_search_20250305", "web_fetch_20260209"];
        const KEYS: [&str; 4] = ["max_uses", "allowed_domains", "user_location", "other"];
        let badges: Vec<AuditBadge> = badges
            .into_iter()
            .map(|(t, keys)| AuditBadge::WebSubstitutedServer {
                server_type: TYPES[t].to_string(),
                not_honoured: keys.into_iter().map(|k| KEYS[k].to_string()).collect(),
            })
            .collect();
        let mut expected: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            Default::default();
        for b in &badges {
            if let AuditBadge::WebSubstitutedServer { server_type, not_honoured } = b {
                expected.entry(server_type.clone()).or_default().extend(not_honoured.iter().cloned());
            }
        }
        let expected: std::collections::BTreeMap<String, Vec<String>> =
            expected.into_iter().map(|(t, k)| (t, k.into_iter().collect())).collect();

        let mut forward = BadgeBuilder::new();
        for b in badges.iter().cloned() {
            forward.add(b);
        }
        let mut backward = BadgeBuilder::new();
        for b in badges.iter().rev().cloned() {
            backward.add(b);
        }
        let split = split.min(badges.len());
        let (head, tail) = badges.split_at(split);
        let mut first = BadgeBuilder::new();
        head.iter().cloned().for_each(|b| first.add(b));
        let mut second = BadgeBuilder::new();
        tail.iter().cloned().for_each(|b| second.add(b));
        let merged = if merge_first {
            first.extend(second);
            first
        } else {
            second.extend(first);
            second
        };
        for (path, builder) in [("forward", forward), ("backward", backward), ("merged", merged)] {
            let finished = builder.finish();
            let count = finished.iter().filter(|b| matches!(b, AuditBadge::WebSubstitutedServer { .. })).count();
            proptest::prop_assert_eq!(count, expected.len(), "{}", path);
            proptest::prop_assert_eq!(&substituted_servers(finished), &expected, "{}", path);
        }
    }
}

/// A row written before the badge named its keys decodes to none, and a
/// badge with none is written without the field — the code
/// `web_substituted_server` is unchanged.
#[test]
fn a_substituted_server_badge_without_keys_reads_and_writes_as_before() {
    let old: AuditBadge =
        serde_json::from_str(r#"{"code":"web_substituted_server","server_type":"web_search_20250305"}"#).unwrap();
    assert_eq!(
        old,
        AuditBadge::WebSubstitutedServer { server_type: "web_search_20250305".into(), not_honoured: vec![] }
    );
    assert_eq!(
        serde_json::to_value(&old).unwrap(),
        serde_json::json!({"code": "web_substituted_server", "server_type": "web_search_20250305"})
    );
    let with_keys = AuditBadge::WebSubstitutedServer {
        server_type: "web_search_20250305".into(),
        not_honoured: vec!["max_uses".into()],
    };
    assert_eq!(
        serde_json::to_value(&with_keys).unwrap(),
        serde_json::json!({"code": "web_substituted_server", "server_type": "web_search_20250305", "not_honoured": ["max_uses"]})
    );
}

#[test]
fn modified_only_emits_once_when_added_twice() {
    let mut b = BadgeBuilder::new();
    b.add_modified();
    b.add_modified();
    let out = b.finish();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].code(), "modified");
}

#[test]
fn tool_blocked_aggregates_across_calls() {
    let mut b = BadgeBuilder::new();
    b.add_tool_blocked(Phase::Response, "Read");
    b.add_tool_blocked(Phase::Response, "Write");
    b.add_tool_blocked(Phase::Response, "Read");
    let out = b.finish();
    assert_eq!(out.len(), 1);
    match &out[0] {
        AuditBadge::ToolBlocked { phase, count, names } => {
            assert_eq!(*phase, Phase::Response);
            assert_eq!(*count, 2);
            assert_eq!(names, &vec!["Read".to_string(), "Write".to_string()]);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn request_and_response_phases_emit_separate_badges() {
    let mut b = BadgeBuilder::new();
    b.add_tool_blocked(Phase::Request, "DeleteFile");
    b.add_tool_blocked(Phase::Response, "Bash");
    let out = b.finish();
    assert_eq!(out.len(), 2);
    let phases: Vec<_> = out
        .iter()
        .filter_map(|b| match b {
            AuditBadge::ToolBlocked { phase, .. } => Some(*phase),
            _ => None,
        })
        .collect();
    assert!(phases.contains(&Phase::Request));
    assert!(phases.contains(&Phase::Response));
}

#[test]
fn extend_merges_state() {
    let mut a = BadgeBuilder::new();
    a.add_modified();
    a.add_tool_blocked(Phase::Response, "Read");
    let mut b = BadgeBuilder::new();
    b.add_compressed();
    b.add_tool_blocked(Phase::Response, "Write");
    a.extend(b);
    let out = a.finish();
    let codes: Vec<_> = out.iter().map(|b| b.code()).collect();
    assert!(codes.contains(&"modified"));
    assert!(codes.contains(&"compressed"));
    assert!(codes.contains(&"tool_blocked"));
    match out.iter().find(|b| matches!(b, AuditBadge::ToolBlocked { .. })).unwrap() {
        AuditBadge::ToolBlocked { count, .. } => assert_eq!(*count, 2),
        _ => unreachable!(),
    }
}

#[test]
fn serialization_round_trip() {
    let badges = vec![
        AuditBadge::Modified,
        AuditBadge::ToolBlocked {
            phase: Phase::Response,
            count: 2,
            names: vec!["Read".into(), "Write".into()],
        },
        AuditBadge::ProtocolTranslated {
            from: ApiVersion::AnthropicMessages,
            to: ApiVersion::ChatCompletions,
            not_carried: vec!["hosted tool web_search".into()],
        },
    ];
    let s = serde_json::to_string(&badges).unwrap();
    assert!(s.contains(r#""code":"modified""#));
    assert!(s.contains(r#""code":"tool_blocked""#));
    assert!(s.contains(r#""phase":"response""#));
    assert!(s.contains(r#""from":"anthropic_messages""#));
    let round: Vec<AuditBadge> = serde_json::from_str(&s).unwrap();
    assert_eq!(round, badges);
}

#[test]
fn json_healed_emits_once() {
    let mut b = BadgeBuilder::new();
    b.add_json_healed();
    b.add_json_healed();
    let out = b.finish();
    assert_eq!(out.len(), 1);
    assert_matches!(out[0], AuditBadge::JsonHealed);
}

#[test]
fn sanitized_tool_names_zero_drops() {
    let mut b = BadgeBuilder::new();
    b.add_sanitized_tool_names(0);
    assert!(b.finish().is_empty());
}

#[test]
fn agent_alert_emits_one_badge_per_axis_level() {
    let mut b = BadgeBuilder::new();
    b.add_agent_alert("tool_policy", AlertLevel::Major);
    b.add_agent_alert("security", AlertLevel::Minor);
    b.add_agent_alert("tool_policy", AlertLevel::Major); // duplicate, dropped
    let out = b.finish();
    let alerts: Vec<_> = out
        .iter()
        .filter_map(|b| match b {
            AuditBadge::AgentAlert { axis, level } => Some((axis.clone(), *level)),
            _ => None,
        })
        .collect();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.contains(&("tool_policy".to_string(), AlertLevel::Major)));
    assert!(alerts.contains(&("security".to_string(), AlertLevel::Minor)));
}

#[test]
fn mcp_rpc_error_emits_once() {
    let mut b = BadgeBuilder::new();
    b.add_mcp_rpc_error(-32429);
    b.add_mcp_rpc_error(-32506); // last code wins
    let out = b.finish();
    assert_eq!(out.len(), 1);
    match &out[0] {
        AuditBadge::McpRpcError { rpc_code } => assert_eq!(*rpc_code, -32506),
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn mcp_legacy_sse_emits_once() {
    let mut b = BadgeBuilder::new();
    b.add_mcp_legacy_sse();
    b.add_mcp_legacy_sse();
    let out = b.finish();
    assert_eq!(out.len(), 1);
    assert_matches!(out[0], AuditBadge::McpLegacySse);
}

#[test]
fn mcp_badges_round_trip_serialization() {
    let badges = vec![
        AuditBadge::McpRpcError { rpc_code: -32506 },
        AuditBadge::McpLegacySse,
    ];
    let s = serde_json::to_string(&badges).unwrap();
    assert!(s.contains(r#""code":"mcp_rpc_error""#));
    assert!(s.contains(r#""rpc_code":-32506"#));
    assert!(s.contains(r#""code":"mcp_legacy_sse""#));
    let round: Vec<AuditBadge> = serde_json::from_str(&s).unwrap();
    assert_eq!(round, badges);
}

/// Exhaustive `match` on `AuditBadge` produces one example of every
/// variant — adding a new variant fails to compile here, forcing the
/// author to also touch this test.
fn one_of_every_audit_badge_variant() -> Vec<AuditBadge> {
    // The match arms are deliberately exhaustive (no `_ => ...` wildcard)
    // so the compiler errors if a new `AuditBadge` variant is added
    // without extending this list.
    let _exhaustive: fn(AuditBadge) = |b| match b {
        AuditBadge::Modified => {}
        AuditBadge::ModifiedNotApplied => {}
        AuditBadge::Compressed => {}
        AuditBadge::JsonHealed => {}
        AuditBadge::Refusal => {}
        AuditBadge::ToolBlocked { .. } => {}
        AuditBadge::ToolBlockedOverflow { .. } => {}
        AuditBadge::ToolBlockNotApplied { .. } => {}
        AuditBadge::BlockOverflow { .. } => {}
        AuditBadge::ScriptError { .. } => {}
        AuditBadge::ProtocolTranslated { .. } => {}
        AuditBadge::CapabilityRerouted { .. } => {}
        AuditBadge::Catchall => {}
        AuditBadge::SanitizedToolNames { .. } => {}
        AuditBadge::ResponseSanitizedToolNames { .. } => {}
        AuditBadge::AgentAlert { .. } => {}
        AuditBadge::SessionAlert { .. } => {}
        AuditBadge::McpRpcError { .. } => {}
        AuditBadge::McpLegacySse => {}
        AuditBadge::McpSamplingIntercepted => {}
        AuditBadge::McpToolSearch => {}
        AuditBadge::ToolAsked { .. } => {}
        AuditBadge::Queued { .. } => {}
        AuditBadge::Spilled => {}
        AuditBadge::OverLimitAdmitted { .. } => {}
        AuditBadge::Unpriced => {}
        AuditBadge::CostEstimated => {}
        AuditBadge::Unattested => {}
        AuditBadge::ToolLoop { .. } => {}
        AuditBadge::UpstreamAdapted { .. } => {}
        AuditBadge::LlmSyntheticSampling => {}
        AuditBadge::WebBlocked => {}
        AuditBadge::WebUrlFiltered { .. } => {}
        AuditBadge::WebAllResultsFiltered => {}
        AuditBadge::WebRateLimited => {}
        AuditBadge::WebContentStripped { .. } => {}
        AuditBadge::RecordStripped { .. } => {}
        AuditBadge::ContentUnavailable => {}
        AuditBadge::WebSsrfRefused => {}
        AuditBadge::WebSchemeRefused => {}
        AuditBadge::WebSubstitutedServer { .. } => {}
        AuditBadge::WebSubstitutedClient { .. } => {}
        AuditBadge::WebSubstitutionMaxIter => {}
        AuditBadge::WebSubstitutionToolError => {}
        AuditBadge::WebSubstitutionTruncatedStream => {}
        AuditBadge::WebSubstitutionMixedPending => {}
        AuditBadge::WebSubstitutionForwardFailed => {}
        AuditBadge::WebSubstitutionSerializeFailed => {}
        AuditBadge::WebSubstitutionNonStreaming => {}
        AuditBadge::WebSubstitutionHistoryCap => {}
        AuditBadge::WebSubstitutionCancelled => {}
        AuditBadge::WebSubstitutionMixedPendingSpliced { .. } => {}
        AuditBadge::WebSubstitutionMixedPendingSpliceFailed { .. } => {}
        AuditBadge::WebReplayFolded { .. } => {}
        AuditBadge::WebSubstitutionWithheld => {}
        AuditBadge::Guardrail { .. } => {}
        AuditBadge::GuardrailRepeat { .. } => {}
        AuditBadge::GuardrailError { .. } => {}
        AuditBadge::CacheHit { .. } => {}
        AuditBadge::CacheObserveHit { .. } => {}
        AuditBadge::CacheStoreSkipped { .. } => {}
        AuditBadge::CacheSemanticSkipped { .. } => {}
    };
    vec![
        AuditBadge::Modified,
        AuditBadge::ModifiedNotApplied,
        AuditBadge::Compressed,
        AuditBadge::JsonHealed,
        AuditBadge::Refusal,
        AuditBadge::ToolBlocked {
            phase: Phase::Request,
            count: 1,
            names: vec!["t".into()],
        },
        AuditBadge::ToolBlockedOverflow {
            phase: Phase::Response,
            count: 1,
            names: vec!["t".into()],
        },
        AuditBadge::ToolBlockNotApplied {
            phase: Phase::Response,
            count: 1,
            names: vec!["t".into()],
        },
        AuditBadge::BlockOverflow {
            kind: BlockKind::Text,
            count: 1,
        },
        AuditBadge::ScriptError {
            phase: Phase::Request,
            count: 1,
            programs: vec!["p".into()],
        },
        AuditBadge::ProtocolTranslated {
            from: ApiVersion::AnthropicMessages,
            to: ApiVersion::ChatCompletions,
            not_carried: vec!["hosted tool web_search".into()],
        },
        AuditBadge::CapabilityRerouted {
            from: "text-only-primary".into(),
            reason: "Model does not support vision/image input.".into(),
        },
        AuditBadge::Catchall,
        AuditBadge::SanitizedToolNames { count: 1 },
        AuditBadge::ResponseSanitizedToolNames { count: 1 },
        AuditBadge::AgentAlert {
            axis: "x".into(),
            level: AlertLevel::Minor,
        },
        AuditBadge::SessionAlert {
            experts: vec!["x".into()],
            level: AlertLevel::Major,
        },
        AuditBadge::McpRpcError { rpc_code: -32429 },
        AuditBadge::McpLegacySse,
        AuditBadge::McpSamplingIntercepted,
        AuditBadge::McpToolSearch,
        AuditBadge::ToolAsked { outcome: AskOutcome::Pending },
        AuditBadge::LlmSyntheticSampling,
        AuditBadge::WebBlocked,
        AuditBadge::WebUrlFiltered { count: 1 },
        AuditBadge::WebAllResultsFiltered,
        AuditBadge::WebRateLimited,
        AuditBadge::WebContentStripped { reason: "size".into() },
        AuditBadge::RecordStripped { reason: "oversized".into() },
        AuditBadge::ContentUnavailable,
        AuditBadge::WebSsrfRefused,
        AuditBadge::WebSchemeRefused,
        AuditBadge::WebSubstitutedServer {
            server_type: "web_search_20250305".into(),
            not_honoured: vec!["max_uses".into()],
        },
        AuditBadge::WebSubstitutedClient {
            client_label: "claude-code:WebSearch".into(),
        },
        AuditBadge::WebSubstitutionMaxIter,
        AuditBadge::WebSubstitutionToolError,
        AuditBadge::WebSubstitutionTruncatedStream,
        AuditBadge::WebSubstitutionMixedPending,
        AuditBadge::WebSubstitutionForwardFailed,
        AuditBadge::WebSubstitutionSerializeFailed,
        AuditBadge::WebSubstitutionNonStreaming,
        AuditBadge::WebSubstitutionHistoryCap,
        AuditBadge::WebSubstitutionCancelled,
        AuditBadge::WebSubstitutionMixedPendingSpliced { count: 1 },
        AuditBadge::WebSubstitutionMixedPendingSpliceFailed { count: 1 },
        AuditBadge::WebReplayFolded { count: 1 },
        AuditBadge::WebSubstitutionWithheld,
        AuditBadge::Guardrail {
            categories: vec![crate::guardrail::GuardrailCategory::PromptInjection],
            max_confidence: 0.95,
            action: GuardrailAction::Flag,
            level: None,
        },
        AuditBadge::GuardrailError {
            reason: "timeout".into(),
            withheld: false,
        },
        AuditBadge::GuardrailRepeat {
            categories: vec![crate::guardrail::GuardrailCategory::PromptInjection],
            max_confidence: 0.95,
            described: false,
            level: Some(crate::audit::FindingLevel::Major),
        },
        AuditBadge::CacheHit {
            avoided_cost: 0.0012,
            age_seconds: 42,
            similarity: None,
        },
        AuditBadge::CacheObserveHit {
            age_seconds: 42,
            similarity: Some(0.93),
        },
        AuditBadge::CacheStoreSkipped {
            reason: "tool_calls".into(),
        },
        AuditBadge::CacheSemanticSkipped {
            reason: "embedding_timeout".into(),
        },
        AuditBadge::Queued { wait_ms: 1_500 },
        AuditBadge::Spilled,
        AuditBadge::OverLimitAdmitted { bucket: LimitBucket::Workspace },
        AuditBadge::Unpriced,
        AuditBadge::CostEstimated,
        AuditBadge::Unattested,
        AuditBadge::ToolLoop {
            streak: 3,
            call_streak: 3,
            cycle_len: 1,
            tools: vec!["bash".into()],
            action: ToolLoopAction::Detected,
            would: Some(ToolLoopAction::Nudged),
            capped: false,
        },
        AuditBadge::UpstreamAdapted {
            dialect: "mistral".into(),
            adapted: vec!["seed sent as random_seed".into()],
            not_carried: vec!["parameter user".into()],
        },
    ]
}

/// Variants the LLM/MCP `BadgeBuilder` intentionally **drops** on
/// `add()` rather than aggregating: the web ones belong on
/// `WebAuditRecord.badges` (the executor's own audit row) and would
/// clutter the orchestrating LLM/MCP row if surfaced there;
/// `record_stripped` is set on the record itself by the edge outbox, and
/// `content_unavailable` by admin-api's ingest. Kept
/// as a separate list so the completeness tests below assert these
/// are the *only* drop-on-add variants — a future variant added to
/// the LLM/MCP `add()` drop arm without being added here will fail
/// `extend_preserves_every_aggregated_audit_badge_variant`.
fn intentionally_dropped_on_llm_mcp_builder() -> &'static [&'static str] {
    &[
        "web_blocked",
        "web_url_filtered",
        "web_all_results_filtered",
        "web_rate_limited",
        "web_content_stripped",
        "web_ssrf_refused",
        "web_scheme_refused",
        // Set by the MCP handler, beside the outcome its row records.
        "tool_asked",
        "record_stripped",
        "content_unavailable",
        // Stamped by admin-api's ingest, from the record's provenance.
        "unattested",
        // Derived by the audit list from the session at read time.
        "session_alert",
    ]
}

/// Round-trip every aggregated `AuditBadge` variant through
/// `add → extend → finish` and verify the same set of badge codes
/// survives. Catches the `BadgeBuilder::extend` drift bug class —
/// when a new builder field is added but `extend` isn't taught to
/// merge it, the post-extend `finish()` produces fewer badges than
/// the direct path. The exhaustive match in
/// `one_of_every_audit_badge_variant` ensures callers can't drift
/// this list quietly.
#[test]
fn extend_preserves_every_aggregated_audit_badge_variant() {
    let dropped: std::collections::HashSet<&str> =
        intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
    let aggregated: Vec<AuditBadge> = one_of_every_audit_badge_variant()
        .into_iter()
        .filter(|b| !dropped.contains(b.code()))
        .collect();

    // Direct path: add all aggregated badges to a single builder, finish.
    let mut direct = BadgeBuilder::new();
    for b in &aggregated {
        direct.add(b.clone());
    }
    let direct_codes: std::collections::HashSet<&str> =
        direct.finish().iter().map(|b| b.code()).collect();

    // Extend path: add to a "source" builder, then extend an empty
    // builder with it. extend() must merge every field.
    let mut source = BadgeBuilder::new();
    for b in &aggregated {
        source.add(b.clone());
    }
    let mut sink = BadgeBuilder::new();
    sink.extend(source);
    let extended_codes: std::collections::HashSet<&str> =
        sink.finish().iter().map(|b| b.code()).collect();

    let missing: Vec<&str> =
        direct_codes.difference(&extended_codes).copied().collect();
    assert!(
        missing.is_empty(),
        "BadgeBuilder::extend lost these badge codes — check that every \
             field on BadgeBuilder is merged in extend(): {missing:?}"
    );
    let extra: Vec<&str> =
        extended_codes.difference(&direct_codes).copied().collect();
    assert!(extra.is_empty(), "extend produced spurious codes: {extra:?}");
}

/// Per-variant `is_empty()` regression for *aggregated* variants:
/// `add(badge)` must make `is_empty()` return false — otherwise
/// `finish()` may end up dropping the entire badge set when paired
/// with the conditional emission paths in the audit pipeline. The
/// intentionally-dropped variants are excluded.
#[test]
fn add_makes_builder_non_empty_for_every_aggregated_variant() {
    let dropped: std::collections::HashSet<&str> =
        intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
    for badge in one_of_every_audit_badge_variant() {
        if dropped.contains(badge.code()) {
            continue;
        }
        let mut b = BadgeBuilder::new();
        b.add(badge.clone());
        assert!(
            !b.is_empty(),
            "add({badge:?}) left BadgeBuilder::is_empty() == true \
                 — a new variant was added without an is_empty() check"
        );
    }
}

/// Per-variant `finish()` regression: `add(badge).finish()` must
/// produce a `Vec<AuditBadge>` containing at least one badge with
/// `b.code()`. Catches the case where a field is added to `add()` /
/// `extend()` / `is_empty()` but `finish()` doesn't emit it — both
/// direct and extended paths route through `finish()`, so the other
/// extend/is_empty tests would not catch this drift on their own.
#[test]
fn finish_emits_a_badge_for_every_aggregated_variant() {
    let dropped: std::collections::HashSet<&str> =
        intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
    for badge in one_of_every_audit_badge_variant() {
        if dropped.contains(badge.code()) {
            continue;
        }
        let expected = badge.code();
        let mut b = BadgeBuilder::new();
        b.add(badge.clone());
        let out = b.finish();
        assert!(
            out.iter().any(|x| x.code() == expected),
            "add({badge:?}).finish() did not emit a badge with code \
                 `{expected}` — finish() is missing the emit clause"
        );
    }
}

/// `code()` strings are append-only and must be unique — a collision
/// would silently mask a variant in any `HashSet<&str>` aggregation
/// (including the drift tests above). Locks the constraint at
/// compile-test time rather than relying on the docs convention alone.
#[test]
fn audit_badge_codes_are_unique() {
    let codes: Vec<&str> = one_of_every_audit_badge_variant()
        .iter()
        .map(|b| b.code())
        .collect();
    let unique: std::collections::HashSet<&str> = codes.iter().copied().collect();
    assert_eq!(
        codes.len(),
        unique.len(),
        "duplicate AuditBadge `code()` strings found — codes must be \
             append-only and unique. Got: {codes:?}"
    );
}


/// A badge filter names a code, and the store matches it against the
/// stored `code` tag: the two spellings must be one. Every variant's tag is
/// its `AuditBadgeCode`, which reads back from its own spelling, and the
/// code list names every variant once.
#[test]
fn a_badge_code_spells_the_stored_tag_of_every_variant() {
    let every = one_of_every_audit_badge_variant();
    for badge in &every {
        let tag = serde_json::to_value(badge).expect("a badge serializes")["code"].clone();
        let code = badge.badge_code();
        assert_eq!(tag, serde_json::Value::from(code.as_str()), "{badge:?}");
        assert_eq!(serde_json::to_value(code).expect("a code serializes"), tag);
        assert_eq!(code.as_str().parse::<AuditBadgeCode>(), Ok(code));
    }
    let covered: std::collections::HashSet<AuditBadgeCode> = every.iter().map(AuditBadge::badge_code).collect();
    assert_eq!(covered.len(), AuditBadgeCode::ALL.len(), "the code list and the variants disagree");
    assert!("no_such_badge".parse::<AuditBadgeCode>().is_err(), "an unknown code is refused, never read as no filter");
}

/// Lock the intentionally-dropped contract: these specific variants
/// must NOT make the LLM/MCP builder non-empty when added (they're
/// routed to `WebAuditRecord.badges` instead). If a future
/// change rewires one of them onto the LLM/MCP builder, this test
/// fails and forces the author to also remove it from the
/// `intentionally_dropped_on_llm_mcp_builder` list.
#[test]
fn intentionally_dropped_variants_remain_no_op_on_add() {
    let dropped: std::collections::HashSet<&str> =
        intentionally_dropped_on_llm_mcp_builder().iter().copied().collect();
    for badge in one_of_every_audit_badge_variant() {
        if !dropped.contains(badge.code()) {
            continue;
        }
        let mut b = BadgeBuilder::new();
        b.add(badge.clone());
        assert!(
            b.is_empty(),
            "add({badge:?}) is supposed to be a no-op on the LLM/MCP \
                 builder (web-direct badges go to \
                 WebAuditRecord), but it set state. If this is \
                 intentional, remove the code from \
                 `intentionally_dropped_on_llm_mcp_builder`."
        );
    }
}

#[test]
fn what_was_stopped_and_what_was_only_recorded_are_two_badges() {
    use crate::guardrail::GuardrailCategory::{Jailbreak, Pii, PromptInjection};
    let badge = |categories, max_confidence, action, level| AuditBadge::Guardrail { categories, max_confidence, action, level };
    let held = |categories: &[_], max_confidence, level| HeldFinding { categories: categories.to_vec(), max_confidence, level };
    let (minor, major) = (Some(crate::audit::FindingLevel::Minor), Some(crate::audit::FindingLevel::Major));
    let mut b = BadgeBuilder::new();
    b.add_guardrail(held(&[PromptInjection], 0.91, major), GuardrailAction::Flag);
    b.add_guardrail(held(&[Pii], 0.97, minor), GuardrailAction::Block);
    // The same again, less sure of it.
    b.add_guardrail(held(&[PromptInjection, Jailbreak], 0.50, minor), GuardrailAction::Flag);
    // Stopped in one text and let through in another: both are said.
    b.add_guardrail(held(&[PromptInjection], 0.99, None), GuardrailAction::Block);
    let both = vec![
        badge(vec![Pii, PromptInjection], 0.99, GuardrailAction::Block, minor),
        badge(vec![PromptInjection, Jailbreak], 0.91, GuardrailAction::Flag, major),
    ];
    let out = b.finish();
    assert_eq!(out, both);
    // Read back into a builder, or folded into another, they stay two.
    let mut again = BadgeBuilder::new();
    out.into_iter().for_each(|badge| again.add(badge));
    let mut folded = BadgeBuilder::new();
    folded.extend(again);
    assert_eq!(folded.finish(), both);
}

#[test]
fn the_reason_of_a_withheld_text_is_the_one_kept() {
    let mut b = BadgeBuilder::new();
    for (reason, withheld) in [("timeout", false), ("refused", true), ("transport", true), ("timeout", false)] {
        b.add_guardrail_error(reason, withheld);
    }
    assert_eq!(b.finish(), [AuditBadge::GuardrailError { reason: "refused".into(), withheld: true }]);
}

#[test]
fn guardrail_error_keeps_first_reason_and_emits() {
    let mut b = BadgeBuilder::new();
    b.add_guardrail_error("timeout", false);
    b.add_guardrail_error("transport", false); // first wins
    let out = b.finish();
    match out.iter().find(|x| matches!(x, AuditBadge::GuardrailError { .. })) {
        Some(AuditBadge::GuardrailError { reason, .. }) => assert_eq!(reason, "timeout"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn a_description_that_comes_back_is_a_badge_apart() {
    use crate::guardrail::GuardrailCategory::PromptInjection;
    let repeat = |max_confidence, described| AuditBadge::GuardrailRepeat { categories: vec![PromptInjection], max_confidence, described, level: None };
    let mut b = BadgeBuilder::new();
    for badge in [repeat(0.91, true), repeat(0.92, false), repeat(0.97, true)] {
        b.add(badge);
    }
    assert_eq!(b.finish(), [repeat(0.92, false), repeat(0.97, true)]);
    // A row written before the field has none: a tool's result.
    let stored = serde_json::to_value(repeat(0.5, false)).unwrap();
    assert!(stored.get("described").is_none());
    assert_eq!(serde_json::from_value::<AuditBadge>(stored).unwrap(), repeat(0.5, false));
    assert_eq!(serde_json::to_value(repeat(0.5, true)).unwrap()["described"], true);
}

#[test]
fn an_alert_level_reads_back_what_it_spells() {
    for level in [AlertLevel::Info, AlertLevel::Minor, AlertLevel::Major] {
        assert_eq!(serde_json::to_value(level).unwrap(), serde_json::json!(level.as_str()));
        assert_eq!(AlertLevel::parse(level.as_str()), Some(level));
    }
    assert_eq!(AlertLevel::parse("critical"), None);
}

#[test]
fn agent_alert_round_trip_serialization() {
    let badge = AuditBadge::AgentAlert {
        axis: "tool_policy".to_string(),
        level: AlertLevel::Major,
    };
    let s = serde_json::to_string(&badge).unwrap();
    assert!(s.contains(r#""code":"agent_alert""#));
    assert!(s.contains(r#""axis":"tool_policy""#));
    assert!(s.contains(r#""level":"major""#));
    let round: AuditBadge = serde_json::from_str(&s).unwrap();
    assert_eq!(round, badge);
}

/// Every field of the builder must survive [`BadgeBuilder::extend`].
///
/// `extend` names every field by hand, so a field added without touching it
/// is silently dropped when the response-side builder merges into the
/// request-side one — the badge is set, and then discarded on its way to the
/// audit row. That failure is invisible to any test that only exercises the
/// setter.
///
/// This does NOT prove [`BadgeBuilder::is_empty`] accounts for every field:
/// with the whole struct populated, any one remaining field keeps the answer
/// false. Catching an omission there needs a builder per field.
///
/// The struct literal below is the guard: it names every field with **no**
/// `..` rest pattern, so adding a field to `BadgeBuilder` fails to compile
/// until it is named here, and naming it forces it through the merge.
#[test]
fn every_builder_field_survives_a_merge() {
    let filled = BadgeBuilder {
        modified: true,
        modified_not_applied: true,
        compressed: true,
        json_healed: true,
        refusal: true,
        catchall: true,
        sanitized_tool_names: 3,
        response_sanitized_tool_names: 4,
        tool_blocked_request: vec!["a".into()],
        tool_blocked_response: vec!["b".into()],
        tool_blocked_overflow_request: vec!["c".into()],
        tool_blocked_overflow_response: vec!["d".into()],
        tool_block_not_applied_request: vec!["e".into()],
        tool_block_not_applied_response: vec!["f".into()],
        block_overflow_text: 5,
        block_overflow_thinking: 6,
        script_errors_request: vec!["e".into()],
        script_errors_response: vec!["f".into()],
        protocol_translated: Some((ApiVersion::ChatCompletions, ApiVersion::AnthropicMessages)),
        not_carried: vec!["reasoning".into()],
        capability_rerouted: Some(("primary".into(), "vision".into())),
        agent_alerts: vec![("security".into(), AlertLevel::Major)],
        mcp_rpc_error: Some(-32601),
        mcp_legacy_sse: true,
        mcp_sampling_intercepted: true,
        mcp_tool_search: true,
        llm_synthetic_sampling: true,
        web_search_substituted_servers: vec![("srv".into(), vec!["max_uses".into()])],
        web_search_substituted_clients: vec!["cli".into()],
        web_search_substitution_max_iter: true,
        web_search_substitution_tool_error: true,
        web_search_substitution_truncated_stream: true,
        web_search_substitution_mixed_pending: true,
        web_search_substitution_forward_failed: true,
        web_search_substitution_serialize_failed: true,
        web_search_substitution_non_streaming: true,
        web_search_substitution_history_cap: true,
        web_search_substitution_cancelled: true,
        web_search_substitution_mixed_pending_spliced_count: 7,
        web_search_substitution_mixed_pending_splice_failed_count: 8,
        web_replay_folded_count: 9,
        web_search_substitution_withheld: true,
        guardrail_blocked: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.9, level: None }),
        guardrail_flagged: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::Pii], max_confidence: 0.7, level: None }),
        guardrail_error: Some("detector down".into()),
        guardrail_error_withheld: true,
        guardrail_repeat: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.9, level: None }),
        guardrail_repeat_described: Some(HeldFinding { categories: vec![crate::guardrail::GuardrailCategory::PromptInjection], max_confidence: 0.8, level: None }),
        cache_serve: Some(AuditBadge::CacheHit {
            age_seconds: 12,
            avoided_cost: 0.5,
            similarity: None,
        }),
        cache_store_skipped: Some("tool_calls".into()),
        cache_semantic_skipped: Some("embedding_failed".into()),
        queued_wait_ms: Some(1_234),
        spilled: true,
        over_limit_admitted: Some(LimitBucket::Member),
        unpriced: true,
        cost_estimated: true,
        tool_loop: Some(AuditBadge::ToolLoop {
            streak: 3,
            call_streak: 3,
            cycle_len: 1,
            tools: vec!["bash".into()],
            action: ToolLoopAction::Nudged,
            would: None,
            capped: true,
        }),
        upstream_adapted: Some("mistral".into()),
        upstream_adapted_changes: vec!["seed sent as random_seed".into()],
        upstream_not_carried: vec!["parameter user".into()],
    };

    assert!(
        !filled.is_empty(),
        "a builder with every field set reports empty — is_empty is missing a field"
    );

    let mut merged = BadgeBuilder::new();
    merged.extend(filled.clone());

    let mut expected = filled.finish();
    let mut actual = merged.finish();
    expected.sort_by_key(|b| format!("{b:?}"));
    actual.sort_by_key(|b| format!("{b:?}"));
    assert_eq!(
        actual, expected,
        "a badge was lost merging one builder into another — extend is missing a field"
    );
}
