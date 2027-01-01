use super::*;

/// An endpoint whose engine is read is quiet until a reading of it is
/// applied, once whatever lists it; one not read is never quiet.
#[test]
fn an_endpoint_read_with_no_applied_reading_is_quiet_once() {
    let endpoint = |id: Uuid, engine_metrics: bool| crate::config::endpoints::EndpointConfig {
        id,
        url: format!("http://engine-{id}"),
        weight: 1,
        max_in_flight: None,
        waiting_threshold: None,
        engine_metrics,
        adaptive_concurrency: false,
        adaptive_itl_target: Default::default(),
        engine_since: None,
    };
    let (fresh, quiet, unread) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let mut cfg = crate::config::TenantConfig::default();
    cfg.endpoints.servers.insert(Uuid::new_v4(), vec![endpoint(fresh, true), endpoint(quiet, true), endpoint(unread, false)]);
    cfg.endpoints.servers.insert(Uuid::new_v4(), vec![endpoint(quiet, true)]);
    let registry = Registry::new(std::collections::HashMap::from([(
        crate::config::TenantId::from_config(Uuid::new_v4()),
        Arc::new(cfg),
    )]));
    let applied = std::collections::HashMap::from([(fresh, ())]);
    assert_eq!(quiet_endpoints(&applied, &registry), 1);
    assert_eq!(quiet_endpoints(&std::collections::HashMap::<Uuid, ()>::new(), &registry), 2, "both read ones");
}

#[test]
fn the_three_gauges_are_read_from_an_exposition() {
    let text = "\
# HELP vllm:num_requests_running Number of requests currently running on GPU.
# TYPE vllm:num_requests_running gauge
vllm:num_requests_running{model_name=\"m\"} 4.0
vllm:num_requests_waiting{model_name=\"m\"} 7.0
vllm:kv_cache_usage_perc{model_name=\"m\"} 0.42
";
    assert_eq!(
        parse_engine_metrics(text),
        Some(EngineReading { waiting: 7, running: Some(4), kv_usage: Some(0.42), counters: Default::default(), info: Default::default(), ranks: 1 })
    );
}

#[test]
fn the_kv_gauge_is_read_under_its_older_name_and_ranks_are_counted() {
    let text = "\
vllm:num_requests_running{engine=\"0\"} 4
vllm:num_requests_running{engine=\"1\"} 6
vllm:num_requests_waiting{engine=\"0\"} 1
vllm:gpu_cache_usage_perc{engine=\"0\"} 0.3
vllm:gpu_cache_usage_perc{engine=\"1\"} 0.5
vllm:gpu_prefix_cache_queries_total 100
vllm:gpu_prefix_cache_hits_total 40
";
    let reading = parse_engine_metrics(text).expect("a reading");
    assert_eq!((reading.running, reading.kv_usage, reading.ranks), (Some(10), Some(0.5), 2));
    assert_eq!((reading.counters.prefix_queries, reading.counters.prefix_hits), (Some(100.0), Some(40.0)));
}

#[test]
fn the_busiest_series_is_the_reading() {
    // One engine, several models, one queue: the highest is the honest one.
    let text = "\
vllm:num_requests_waiting{model_name=\"a\"} 2
vllm:num_requests_waiting{model_name=\"b\"} 9
";
    assert_eq!(parse_engine_metrics(text).expect("read").waiting, 9);
}

#[test]
fn a_sample_with_a_timestamp_reads_the_value_not_the_timestamp() {
    // The exposition format allows `value [timestamp_ms]`. Reading from the
    // right takes the timestamp — a number that exceeds every threshold and
    // reads as an engine that will never be free again.
    let text = "vllm:num_requests_waiting{model_name=\"m\"} 7 1699999999000\n";
    assert_eq!(parse_engine_metrics(text).expect("read").waiting, 7);
}

#[test]
fn a_label_containing_a_space_does_not_confuse_the_value() {
    let text = "vllm:num_requests_running{model_name=\"a b\"} 3\n";
    assert_eq!(parse_engine_metrics(text).expect("read").running, Some(3));
}

#[test]
fn a_document_carrying_none_of_them_reports_nothing() {
    // Not a zero — claiming headroom nobody measured is how a saturated pool
    // gets flooded.
    let text = "http_requests_total{code=\"200\"} 12\n# TYPE foo gauge\nfoo 1\n";
    assert_eq!(parse_engine_metrics(text), None);
}

#[test]
fn a_missing_gauge_beside_a_present_one_is_absent_not_zero() {
    // The two reported gauges are absent — a dashboard must not draw a
    // zero for a gauge the engine never published.
    let text = "vllm:num_requests_waiting 3\n";
    assert_eq!(
        parse_engine_metrics(text),
        Some(EngineReading { waiting: 3, running: None, kv_usage: None, counters: Default::default(), info: Default::default(), ranks: 1 })
    );
    // The waiting count the gate acts on still reads as zero when it alone
    // is missing: the gate needs a number, and no queue is the reading.
    let text = "vllm:num_requests_running 2\n";
    assert_eq!(parse_engine_metrics(text).expect("read").waiting, 0);
}

#[test]
fn values_that_are_not_numbers_are_skipped() {
    let text = "vllm:num_requests_waiting{model_name=\"m\"} NaN\nvllm:num_requests_running 2\n";
    let reading = parse_engine_metrics(text).expect("read");
    assert_eq!(reading.waiting, 0);
    assert_eq!(reading.running, Some(2));
}

#[test]
fn kv_usage_stays_a_fraction() {
    let text = "vllm:kv_cache_usage_perc 42\n";
    assert_eq!(parse_engine_metrics(text).expect("read").kv_usage, Some(1.0));
}

#[test]
fn the_engines_counters_are_read_and_summed_across_its_series() {
    let text = "\
vllm:num_requests_waiting{model_name=\"m\",engine=\"0\"} 0
vllm:num_preemptions_total{model_name=\"m\",engine=\"0\"} 3
vllm:num_preemptions_total{model_name=\"m\",engine=\"1\"} 4
vllm:num_preemptions_created{model_name=\"m\",engine=\"0\"} 1.7e9
vllm:prompt_tokens_total{model_name=\"m\"} 1000
vllm:generation_tokens_total{model_name=\"m\"} 250
vllm:prefix_cache_queries_total{model_name=\"m\"} 800
vllm:prefix_cache_hits_total{model_name=\"m\"} 600
vllm:request_queue_time_seconds_sum{model_name=\"m\"} 1.5
vllm:request_queue_time_seconds_count{model_name=\"m\"} 10
vllm:request_queue_time_seconds_bucket{model_name=\"m\",le=\"0.3\"} 9
vllm:time_to_first_token_seconds_sum{model_name=\"m\"} 2.0
vllm:time_to_first_token_seconds_count{model_name=\"m\"} 8
vllm:inter_token_latency_seconds_sum{model_name=\"m\"} 3.0
vllm:inter_token_latency_seconds_count{model_name=\"m\"} 100
";
    let c = parse_engine_metrics(text).expect("read").counters;
    // Two data-parallel ranks: their work adds up. A `_created` timestamp
    // and a histogram bucket are other series, never folded into a count.
    assert_eq!(c.preemptions, Some(7.0));
    assert_eq!((c.prompt_tokens, c.generation_tokens), (Some(1000.0), Some(250.0)));
    assert_eq!((c.prefix_queries, c.prefix_hits), (Some(800.0), Some(600.0)));
    assert_eq!((c.queue_time_sum, c.queue_time_count), (Some(1.5), Some(10.0)));
    assert_eq!((c.ttft_sum, c.ttft_count), (Some(2.0), Some(8.0)));
    assert_eq!((c.itl_sum, c.itl_count), (Some(3.0), Some(100.0)));
}

#[test]
fn finished_requests_tokens_are_their_histograms_sums_across_ranks() {
    // One series per data-parallel rank: the sums add up. The flow
    // counters are not the finished requests' tokens, and the buckets and
    // counts are not their sums.
    let text = "vllm:num_requests_waiting 0\n\
vllm:request_prompt_tokens_sum{engine=\"0\"} 3000\n\
vllm:request_prompt_tokens_sum{engine=\"1\"} 1000\n\
vllm:request_prompt_tokens_count{engine=\"0\"} 3\n\
vllm:request_prompt_tokens_bucket{engine=\"0\",le=\"+Inf\"} 3\n\
vllm:request_generation_tokens_sum{engine=\"0\"} 500\n\
vllm:request_generation_tokens_sum{engine=\"1\"} 250\n\
vllm:prompt_tokens_total 90000\n\
vllm:generation_tokens_total 9000\n";
    let c = parse_engine_metrics(text).expect("read").counters;
    assert_eq!((c.finished_prompt_tokens, c.finished_generation_tokens), (Some(4000.0), Some(750.0)));
    assert_eq!((c.prompt_tokens, c.generation_tokens), (Some(90000.0), Some(9000.0)));
    let c = parse_engine_metrics("vllm:num_requests_waiting 0\n").expect("read").counters;
    assert_eq!((c.finished_prompt_tokens, c.finished_generation_tokens), (None, None), "not published");
}

#[test]
fn prompt_tokens_loaded_back_from_the_cpu_tier_are_hits() {
    // 1 000 prompt tokens looked up on the GPU, 300 found there; of the
    // 700 it did not hold the CPU tier was asked and loaded back 500. Hits
    // are 800 of 1 000: only 200 are recomputed.
    let gpu = "vllm:num_requests_waiting 0\n\
vllm:prefix_cache_queries_total 1000\n\
vllm:prefix_cache_hits_total 300\n";
    let offload = format!("{gpu}vllm:external_prefix_cache_queries_total 700\nvllm:external_prefix_cache_hits_total 500\n");
    let c = parse_engine_metrics(&offload).expect("read").counters;
    assert_eq!((c.prefix_queries, c.prefix_hits), (Some(1000.0), Some(800.0)));
    // No CPU tier: the GPU's hits alone.
    let c = parse_engine_metrics(gpu).expect("read").counters;
    assert_eq!((c.prefix_queries, c.prefix_hits), (Some(1000.0), Some(300.0)));
    // CPU hits with no GPU lookups to read them against make no rate.
    let c = parse_engine_metrics("vllm:num_requests_waiting 0\nvllm:external_prefix_cache_hits_total 500\n")
        .expect("read")
        .counters;
    assert_eq!((c.prefix_queries, c.prefix_hits), (None, None));
}

#[test]
fn the_inter_token_histogram_is_read_bucket_by_bucket_and_summed_across_ranks() {
    let text = "\
vllm:num_requests_waiting 0
vllm:inter_token_latency_seconds_bucket{engine=\"0\",le=\"0.05\"} 6
vllm:inter_token_latency_seconds_bucket{engine=\"0\",le=\"0.1\"} 8
vllm:inter_token_latency_seconds_bucket{engine=\"0\",le=\"+Inf\"} 10
vllm:inter_token_latency_seconds_bucket{engine=\"1\",le=\"0.05\"} 4
vllm:inter_token_latency_seconds_bucket{engine=\"1\",le=\"0.1\"} 8
vllm:inter_token_latency_seconds_bucket{engine=\"1\",le=\"+Inf\"} 10
";
    let gaps = parse_engine_metrics(text).expect("read").counters.itl_gaps.expect("a histogram");
    let mut none = gaps;
    none.counts = [0.0; GAP_BUCKETS_MAX];
    // 20 gaps: 10 at or under 50 ms, 16 under 100 ms. The median is the
    // tenth: the last of the first bucket.
    assert_eq!(gaps.since(&none), Some(GapInterval { gaps: 20.0, median: Some(0.05) }));
    // Under the older name where the new one is absent; never mixed.
    let old = text.replace("inter_token_latency_seconds_bucket", "time_per_output_token_seconds_bucket");
    assert_eq!(parse_engine_metrics(&old).expect("read").counters.itl_gaps, Some(gaps));
    let both = format!("{text}vllm:time_per_output_token_seconds_bucket{{le=\"0.01\"}} 1\n");
    assert_eq!(parse_engine_metrics(&both).expect("read").counters.itl_gaps, Some(gaps));
    // The overflow bound in any case, with or without its sign.
    for inf in ["Inf", "+inf", "INF"] {
        let spelled = text.replace("le=\"+Inf\"", &format!("le=\"{inf}\""));
        assert_eq!(parse_engine_metrics(&spelled).expect("read").counters.itl_gaps, Some(gaps), "{inf}");
    }
    // A bucket that does not read, or no `+Inf`, or counts that fall from
    // one bound to the next: no histogram, while the rest reads.
    for broken in [
        format!("{text}vllm:inter_token_latency_seconds_bucket{{le=\"soon\"}} 1\n"),
        format!("{text}vllm:inter_token_latency_seconds_bucket 1\n"),
        text.replace("le=\"+Inf\"", "le=\"5\""),
        text.replace("} 8", "} 30"),
    ] {
        let r = parse_engine_metrics(&broken).expect("read");
        assert_eq!(r.counters.itl_gaps, None, "{broken}");
    }
    // More bounds than are kept: none rather than some.
    let many: String = (1..=GAP_BUCKETS_MAX)
        .map(|i| format!("vllm:inter_token_latency_seconds_bucket{{le=\"{i}\"}} 1\n"))
        .collect();
    let r = parse_engine_metrics(&format!("vllm:num_requests_waiting 0\n{many}vllm:inter_token_latency_seconds_bucket{{le=\"+Inf\"}} 1\n"));
    assert_eq!(r.expect("read").counters.itl_gaps, None);
}

#[test]
fn an_interval_median_is_interpolated_within_its_bucket_and_needs_two_readings_that_difference() {
    let histogram = |counts: [f64; 3]| {
        let mut h = GapHistogram::default();
        for (bound, count) in [0.1, 0.2, f64::INFINITY].into_iter().zip(counts) {
            h.add(bound, count);
        }
        h
    };
    let before = histogram([10.0, 10.0, 10.0]);
    // 40 gaps since: 10 under 100 ms, 30 from 100 to 200 ms. The 20th is
    // a third of the way through the second bucket.
    let median = histogram([20.0, 50.0, 50.0]).since(&before).and_then(|i| i.median).expect("a median");
    assert!((median - (0.1 + 0.1 / 3.0)).abs() < 1e-12, "{median}");
    // Most gaps above every bound: the last finite bound.
    assert_eq!(histogram([10.0, 11.0, 50.0]).since(&before).and_then(|i| i.median), Some(0.2));
    // No gap: an interval with no median.
    assert_eq!(before.since(&before), Some(GapInterval { gaps: 0.0, median: None }));
    // A count that fell (a restart), or other bounds: no interval.
    assert_eq!(histogram([5.0, 60.0, 60.0]).since(&before), None);
    let mut other = before;
    other.add(0.3, 10.0);
    assert_eq!(other.since(&before), None);
    let mut moved = GapHistogram::default();
    for (bound, count) in [(0.1, 20.0), (0.25, 50.0), (f64::INFINITY, 50.0)] {
        moved.add(bound, count);
    }
    assert_eq!(moved.since(&before), None, "as many bounds, not the same");
    // A bound that rose more than the next: not a histogram's interval.
    assert_eq!(histogram([30.0, 20.0, 50.0]).since(&before), None);
}

#[test]
fn the_inter_token_latency_is_read_under_its_older_name_too() {
    let text = "vllm:num_requests_waiting 0\n\
vllm:time_per_output_token_seconds_sum 1.5\n\
vllm:time_per_output_token_seconds_count 30\n";
    let c = parse_engine_metrics(text).expect("read").counters;
    assert_eq!((c.itl_sum, c.itl_count), (Some(1.5), Some(30.0)));
    // Both names, as in vLLM's deprecation window: the new one, alone.
    let both = format!("{text}vllm:inter_token_latency_seconds_sum 1.5\nvllm:inter_token_latency_seconds_count 30\n");
    let c2 = parse_engine_metrics(&both).expect("read").counters;
    assert_eq!((c2.itl_sum, c2.itl_count), (Some(1.5), Some(30.0)));
}

#[test]
fn data_parallel_ranks_add_up_and_the_fullest_rank_sets_the_kv_use() {
    let text = "\
vllm:num_requests_waiting{model_name=\"m\",engine=\"0\"} 3
vllm:num_requests_waiting{model_name=\"m\",engine=\"1\"} 4
vllm:num_requests_running{model_name=\"m\",engine=\"0\"} 16
vllm:num_requests_running{model_name=\"m\",engine=\"1\"} 16
vllm:kv_cache_usage_perc{model_name=\"m\",engine=\"0\"} 0.2
vllm:kv_cache_usage_perc{model_name=\"m\",engine=\"1\"} 0.9
";
    let r = parse_engine_metrics(text).expect("read");
    assert_eq!((r.waiting, r.running, r.kv_usage), (7, Some(32), Some(0.9)));
}

#[test]
fn a_counter_whose_series_overflow_together_is_not_a_reading() {
    let text = "vllm:num_requests_waiting 0\n\
vllm:prompt_tokens_total{engine=\"0\"} 1.7e308\n\
vllm:prompt_tokens_total{engine=\"1\"} 1.7e308\n";
    assert_eq!(parse_engine_metrics(text).expect("read").counters.prompt_tokens, None);
}

#[test]
fn a_counter_the_engine_does_not_publish_is_absent_not_zero() {
    let c = parse_engine_metrics("vllm:num_requests_waiting 0\n").expect("read").counters;
    assert_eq!(c, EngineCounters::default());
    assert_eq!(c.prompt_tokens, None);
}

#[test]
fn counters_alone_are_not_an_engine_reading() {
    // The gauges decide whether this is an engine's document at all.
    assert!(parse_engine_metrics("vllm:prompt_tokens_total 5\n").is_none());
}

#[test]
fn the_kv_capacity_comes_from_the_cache_config() {
    let text = "vllm:num_requests_waiting 0\n\
vllm:cache_config_info{block_size=\"16\",cache_dtype=\"auto\",num_gpu_blocks=\"2048\"} 1.0\n";
    let info = parse_engine_metrics(text).expect("read").info;
    assert_eq!((info.block_size, info.num_gpu_blocks), (Some(16), Some(2048)));
    assert_eq!(info.kv_capacity_tokens(), Some(32_768));
    let partial = EngineInfo { num_gpu_blocks: Some(10), block_size: None };
    assert_eq!(partial.kv_capacity_tokens(), None, "half a product is no capacity");
}

#[test]
fn metrics_are_read_at_the_server_root_whatever_path_the_api_is_under() {
    // vLLM serves `/metrics` beside `/v1`, never under it: an endpoint given
    // as an OpenAI-style base ending in `/v1` is read at its root, or the
    // read 404s and a queue bound on it silently never applies.
    assert_eq!(engine_metrics_url("http://vllm:8000/v1"), "http://vllm:8000/metrics");
    assert_eq!(engine_metrics_url("http://vllm:8000/v1/"), "http://vllm:8000/metrics");
    assert_eq!(engine_metrics_url("http://vllm:8000"), "http://vllm:8000/metrics");
    assert_eq!(engine_metrics_url("http://vllm:8000/"), "http://vllm:8000/metrics");
    // A path that merely ends in the letters is not the version segment.
    assert_eq!(engine_metrics_url("http://host/mockv1"), "http://host/mockv1/metrics");
    assert_eq!(engine_metrics_url("http://mock/disco/tok"), "http://mock/disco/tok/metrics");
}

#[test]
fn a_label_value_holding_a_comma_or_an_equals_does_not_become_another_label() {
    let series = r#"vllm:cache_config_info{x="a,num_gpu_blocks=999999",block_size="16",num_gpu_blocks="2048"}"#;
    assert_eq!(label_value(series, "num_gpu_blocks"), Some("2048"));
    assert_eq!(label_value(series, "block_size"), Some("16"));
    assert_eq!(label_value(series, "x"), Some("a,num_gpu_blocks=999999"));
    let escaped = r#"m{x="say \"num_gpu_blocks=1\"",num_gpu_blocks="7"}"#;
    assert_eq!(label_value(escaped, "num_gpu_blocks"), Some("7"));
    assert_eq!(label_value("m{unterminated=\"1}", "unterminated"), None);
    assert_eq!(label_value("no_labels 1", "x"), None);
}

proptest::proptest! {
    /// The claim: whatever an endpoint sends, the reader never panics, and
    /// what it keeps is a reading — KV a fraction, every counter a finite
    /// non-negative sum. NOT claimed: that the reading is the engine's truth
    /// (a hostile document can state any numbers it likes).
    #[test]
    fn any_document_reads_as_a_reading_or_nothing(text in "(?s).{0,400}") {
        if let Some(r) = parse_engine_metrics(&text) {
            proptest::prop_assert!(r.kv_usage.is_none_or(|kv| (0.0..=1.0).contains(&kv)));
            let c = r.counters;
            for v in [c.preemptions, c.prompt_tokens, c.generation_tokens, c.prefix_queries,
                      c.prefix_hits, c.queue_time_sum, c.queue_time_count, c.ttft_sum, c.ttft_count,
                      c.itl_sum, c.itl_count]
                .into_iter()
                .flatten()
            {
                proptest::prop_assert!(v.is_finite() && v >= 0.0, "counter {v}");
            }
        }
    }

    /// Built from lines the reader recognises, with any labels: a counter
    /// is the sum of its series; a gauge is the busiest series WITHIN a
    /// data-parallel rank (several models, one queue) and the SUM across
    /// ranks (each rank its own queue).
    #[test]
    fn counters_sum_and_gauges_fold_by_rank(
        tokens in proptest::collection::vec(0u32..1_000_000, 1..6),
        per_rank in proptest::collection::vec(proptest::collection::vec(0u32..1000, 1..4), 1..4),
    ) {
        let mut text = String::new();
        for (i, t) in tokens.iter().enumerate() {
            text.push_str(&format!("vllm:generation_tokens_total{{engine=\"{i}\",x=\"a,b\"}} {t}\n"));
        }
        for (rank, models) in per_rank.iter().enumerate() {
            for (m, w) in models.iter().enumerate() {
                text.push_str(&format!(
                    "vllm:num_requests_waiting{{model_name=\"m{m}\",engine=\"{rank}\"}} {w} 1700000000000\n"
                ));
            }
        }
        let r = parse_engine_metrics(&text).expect("a gauge is present");
        proptest::prop_assert_eq!(r.counters.generation_tokens, Some(tokens.iter().map(|t| f64::from(*t)).sum::<f64>()));
        let expected: u32 = per_rank.iter().map(|models| *models.iter().max().expect("non-empty")).sum();
        proptest::prop_assert_eq!(r.waiting, expected);
    }

    /// A label's value is returned whatever other labels contain — commas,
    /// equals signs, escaped quotes, braces.
    #[test]
    fn a_label_is_found_whatever_its_neighbours_hold(
        noise in "[a-z,={} \"\\\\]{0,20}",
        value in "[0-9]{1,6}",
    ) {
        let escaped = noise.replace('\\', "\\\\").replace('"', "\\\"");
        let series = format!("m{{a=\"{escaped}\",target=\"{value}\",b=\"{escaped}\"}}");
        proptest::prop_assert_eq!(label_value(&series, "target"), Some(value.as_str()));
    }
}

/// The threshold a default deployment runs with: the gate holds a reading
/// for three polling intervals, so it reports on the fourth silent pass.
const PASSES: u32 = 4;

fn outcome(asked: &[(Uuid, &str)], answered: &[Uuid]) -> PollOutcome {
    let answered: std::collections::HashSet<Uuid> = answered.iter().copied().collect();
    PollOutcome {
        failures: asked
            .iter()
            .filter(|(id, _)| !answered.contains(id))
            .map(|(id, _)| {
                (
                    *id,
                    ReadFailure {
                        kind: FailureKind::Unreachable,
                        credential: CredentialState::None,
                    },
                )
            })
            .collect(),
        asked: asked.iter().map(|(id, url)| (*id, (*url).to_string())).collect(),
        answered,
        overtaken: Default::default(),
    }
}

/// Ask `n` times in a row, answering or not, and collect what was reported.
fn passes(
    asked: &[(Uuid, &str)],
    answered: &[Uuid],
    n: u32,
    misses: &mut std::collections::HashMap<Uuid, u32>,
) -> (Vec<Uuid>, Vec<Uuid>) {
    let (mut quiet, mut back) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let (q, b) = reading_transitions(&outcome(asked, answered), PASSES, misses);
        quiet.extend(q);
        back.extend(b);
    }
    (quiet, back)
}

#[test]
fn an_engine_that_stops_answering_is_named_once_and_again_when_it_returns() {
    // The whole point of reporting the edge rather than the count: an
    // operator hears about it when it happens, and is not told again every
    // few seconds for as long as it lasts.
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let mut misses = std::collections::HashMap::new();
    let both = [(a, "http://a"), (b, "http://b")];

    let (quiet, back) = passes(&both, &[a, b], 2, &mut misses);
    assert!(quiet.is_empty() && back.is_empty(), "nothing happened yet");

    let (quiet, back) = passes(&both, &[a], PASSES, &mut misses);
    assert_eq!(quiet, vec![b], "the one that went quiet is named, once");
    assert!(back.is_empty());

    let (quiet, back) = passes(&both, &[a], 5, &mut misses);
    assert!(quiet.is_empty(), "and not named again while it stays quiet");
    assert!(back.is_empty());

    let (quiet, back) = passes(&both, &[a, b], 1, &mut misses);
    assert!(quiet.is_empty());
    assert_eq!(back, vec![b], "coming back is an event too");
}

#[test]
fn a_pass_that_finds_an_endpoint_moved_neither_ends_nor_restarts_its_silence() {
    let id = Uuid::new_v4();
    let mut misses = std::collections::HashMap::new();
    reading_transitions(&outcome(&[(id, "http://a")], &[]), 2, &mut misses);
    let moved = PollOutcome {
        asked: Default::default(),
        answered: Default::default(),
        failures: Default::default(),
        overtaken: [id].into(),
    };
    reading_transitions(&moved, 2, &mut misses);
    let (quiet, _) = reading_transitions(&outcome(&[(id, "http://b")], &[]), 2, &mut misses);
    assert_eq!(quiet, vec![id], "two silent passes around the move are one outage, reported once");
}

#[test]
fn a_single_missed_read_is_not_an_outage() {
    // One pass can miss for reasons that have changed nothing: a slow
    // engine, a dropped packet, or the moment a configuration refresh
    // repopulates the credential this read carries. The gate keeps the
    // last reading across it, so nothing has stopped applying — and an
    // alarm that fires here is one an operator learns to ignore.
    let ep = Uuid::new_v4();
    let asked = [(ep, "http://e")];
    let mut misses = std::collections::HashMap::new();
    passes(&asked, &[ep], 1, &mut misses);

    for blip in 1..PASSES {
        let (quiet, back) = passes(&asked, &[], 1, &mut misses);
        assert!(quiet.is_empty(), "reported after only {blip} missed pass(es)");
        assert!(back.is_empty());
        // It answers again, so the count starts over rather than
        // accumulating across unrelated blips.
        let (quiet, back) = passes(&asked, &[ep], 1, &mut misses);
        assert!(quiet.is_empty() && back.is_empty(), "a blip is not worth a word either way");
    }

    // An answer does not just interrupt the run, it clears it: otherwise
    // blips accumulate over an uptime and eventually report an outage that
    // never happened, which is the same false alarm by a slower route.
    let (quiet, back) = passes(&asked, &[], PASSES - 1, &mut misses);
    assert!(
        quiet.is_empty() && back.is_empty(),
        "earlier blips were still being counted against this one"
    );

    // Sustained, it is reported — the positive control on all of the above.
    let (quiet, _) = passes(&asked, &[ep], 1, &mut misses);
    assert!(quiet.is_empty());
    let (quiet, _) = passes(&asked, &[], PASSES, &mut misses);
    assert_eq!(quiet, vec![ep], "an engine that really stopped is still named");
}

#[test]
fn an_engine_that_has_never_answered_is_named_like_any_other() {
    // A threshold set against an engine the gateway cannot read has never
    // done anything. That is the case this exists for, and it has no
    // earlier reading to lose.
    let ep = Uuid::new_v4();
    let mut misses = std::collections::HashMap::new();
    let (quiet, _) = passes(&[(ep, "http://e")], &[], PASSES, &mut misses);
    assert_eq!(quiet, vec![ep]);
}

#[test]
fn an_endpoint_no_longer_asked_is_forgotten_rather_than_left_silent() {
    // An operator who clears the threshold, or deletes the endpoint, has
    // not got a broken engine — and if the same endpoint comes back later
    // and still does not answer, that is worth saying again.
    let ep = Uuid::new_v4();
    let asked = [(ep, "http://e")];
    let mut misses = std::collections::HashMap::new();
    passes(&asked, &[], PASSES, &mut misses);
    assert!(misses.contains_key(&ep));

    let (quiet, back) = passes(&[], &[], 1, &mut misses);
    assert!(quiet.is_empty() && back.is_empty(), "it is not an event, it is a removal");
    assert!(misses.is_empty(), "and nothing is remembered about it");

    let (quiet, _) = passes(&asked, &[], PASSES, &mut misses);
    assert_eq!(quiet, vec![ep], "so it is reported again if it returns still silent");
}

#[test]
fn the_report_waits_for_the_gate_to_stop_applying_the_reading() {
    // The threshold is not a number someone picked, it is a consequence of
    // how long the gate keeps a reading. Raise that and the report must
    // wait longer, because until it expires nothing has stopped for anyone.
    let interval = Duration::from_secs(2);
    assert_eq!(silent_passes_before_reporting(Duration::from_secs(6), interval), 4);
    assert_eq!(
        silent_passes_before_reporting(Duration::from_secs(12), interval),
        7,
        "a gate told to hold readings longer is not contradicted by an earlier alarm"
    );
    assert_eq!(
        silent_passes_before_reporting(Duration::from_secs(30), interval),
        16,
        "including the gate's own default, which is not three intervals"
    );

    // Never on the first miss, whatever the arithmetic says: one lost read
    // is a blip, and the gate still has the reading before it.
    assert_eq!(silent_passes_before_reporting(Duration::ZERO, interval), 2);
    assert_eq!(silent_passes_before_reporting(interval, interval), 2);
    // And never a division by zero on a degenerate interval: it answers
    // something large and finite instead, which reports nothing rather
    // than reporting everything.
    assert!(silent_passes_before_reporting(Duration::from_secs(6), Duration::ZERO) >= 2);
}

#[test]
fn a_read_that_failed_says_which_way_it_failed() {
    // "This endpoint is not answering" is not something anyone can act on.
    // A refusal, an unreachable host and an endpoint that is not an engine
    // need three different things done, and the refusal needs to say
    // whether a credential was even presented.
    let rendered = |kind, credential| ReadFailure { kind, credential }.to_string();

    let refused = rendered(FailureKind::Refused(401), CredentialState::Presented);
    assert!(refused.contains("401"), "{refused}");
    assert!(refused.contains("credential was presented"), "{refused}");

    let bare = rendered(
        FailureKind::Refused(401),
        CredentialState::Unresolved(crate::config::credentials::CredentialMiss::Absent),
    );
    assert!(bare.contains("no credential was presented"), "{bare}");
    assert!(bare.contains("not in this replica's configuration"), "{bare}");
    assert_ne!(refused, bare, "the same status with and without a credential reads the same");

    // A server with nothing to present says nothing about credentials: that
    // is the ordinary case and mentioning it would be noise.
    let open = rendered(FailureKind::Unreachable, CredentialState::None);
    assert!(!open.contains("credential"), "{open}");

    // Each kind is its own sentence.
    let all = [
        rendered(FailureKind::Refused(503), CredentialState::None),
        open.clone(),
        rendered(FailureKind::NoGauges, CredentialState::None),
        rendered(FailureKind::Unreadable, CredentialState::None),
    ];
    let distinct: std::collections::HashSet<&String> = all.iter().collect();
    assert_eq!(distinct.len(), all.len(), "two failure kinds read the same: {all:?}");
}

/// A server with a stored credential, as the snapshot ships it and config
/// sync opens it. None of its models is routed: the endpoint table alone
/// carries the credential. Returns the credential.
fn server_with_credential(cfg: &mut crate::config::TenantConfig, server: Uuid) -> String {
    const KEY: crate::crypto::Ring = crate::crypto::Ring::for_test([9; 32]);
    let plaintext = format!("key-{server}");
    cfg.endpoints.read_credentials.insert(
        server,
        crate::config::endpoints::ReadCredential {
            encrypted: KEY.seal(&plaintext).unwrap(),
            transport: crate::config::upstream_transport::UpstreamTransport::Default,
        },
    );
    cfg.credentials = crate::config::credentials::ServerCredentials::open(
        cfg.endpoints.read_credentials.iter().map(|(s, c)| (s.to_string(), c.encrypted.as_str())),
        Some(&KEY),
        &Default::default(),
    );
    plaintext
}

#[tokio::test]
async fn a_limit_the_configuration_sets_holds_before_the_pollers_next_pass() {
    use super::super::dispatch_gate::{GateEndpoint, GateRequest, GateSettings};
    let id = Uuid::new_v4();
    let server = Uuid::new_v4();
    // One tenant throughout: the change is to ITS endpoint table, the case
    // the hook must not skip as unchanged.
    let tenant = crate::config::TenantId::from_config(Uuid::new_v4());
    let registry_with = |max_in_flight: Option<u32>| {
        let mut cfg = crate::config::TenantConfig::default();
        cfg.endpoints.servers.insert(
            server,
            vec![crate::config::endpoints::EndpointConfig {
                id,
                url: format!("http://engine-{id}"),
                weight: 1,
                max_in_flight,
                waiting_threshold: None,
                engine_metrics: false,
                adaptive_concurrency: false,
                adaptive_itl_target: Default::default(),
                engine_since: None,
            }],
        );
        Registry::new(std::collections::HashMap::from([(tenant, Arc::new(cfg))]))
    };
    // The request's own snapshot already names the limit, as one routed
    // after the change does.
    let request = move || GateRequest {
        endpoints: vec![GateEndpoint { id, max_in_flight: Some(1), waiting_threshold: None, adaptive: false }],
        preferred: None,
        rank: None,
        class_id: None,
        sheddable: false,
        over_limit: false,
        scope: (crate::ids::WorkspaceId::new(Uuid::new_v4()), crate::ids::UserId::new(Uuid::new_v4())),
        weight: 1,
        input_tokens: 0,
        output_weight: 2.0,
        ttl: Duration::from_secs(5),
        resend_key: None,
    };
    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let registry: crate::config::TenantRegistry = Arc::new(crate::config::RegistryCell::new(registry_with(None)));
    let shutdown = tokio_util::sync::CancellationToken::new();
    // A pass far longer than the test: only the change signal can apply the
    // new limit in time. The first pass runs at once and adopts "no limit".
    spawn_poller(
        gate.clone(),
        registry.clone(),
        Box::new(|| Ok(reqwest::Client::new())),
        Duration::from_secs(60),
        shutdown.clone(),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    let quick = Duration::from_millis(200);

    // Positive control: under the adopted "no limit", two run at once.
    let a = tokio::time::timeout(quick, gate.acquire(request())).await.expect("dispatched").expect("permit");
    let b = tokio::time::timeout(quick, gate.acquire(request())).await.expect("ungated: not held").expect("permit");
    drop((a, b));

    crate::config::publish(&registry, registry_with(Some(1)));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let _running = tokio::time::timeout(quick, gate.acquire(request())).await.expect("dispatched").expect("permit");
    assert!(
        tokio::time::timeout(quick, gate.acquire(request())).await.is_err(),
        "the limit the new configuration set must hold the second request"
    );
    shutdown.cancel();
}

#[tokio::test]
async fn a_limit_published_while_the_poller_reads_holds_before_the_read_ends() {
    use super::super::dispatch_gate::{GateEndpoint, GateRequest, GateSettings};
    use std::sync::atomic::{AtomicUsize, Ordering};
    // An engine that takes the connection and never answers: the pass that
    // reads it lasts its whole timeout (half the interval, 30 s here).
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let asked = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let asked = asked.clone();
        async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                asked.fetch_add(1, Ordering::SeqCst);
                held.push(socket);
            }
        }
    });
    let (slow, id) = (Uuid::new_v4(), Uuid::new_v4());
    let endpoint = |id: Uuid, url: String, max_in_flight: Option<u32>, engine_metrics: bool| {
        crate::config::endpoints::EndpointConfig {
            id,
            url,
            weight: 1,
            max_in_flight,
            waiting_threshold: None,
            engine_metrics,
            adaptive_concurrency: false,
            adaptive_itl_target: Default::default(),
            engine_since: None,
        }
    };
    let tenant = crate::config::TenantId::from_config(Uuid::new_v4());
    let registry_with = |max_in_flight: Option<u32>| {
        let mut cfg = crate::config::TenantConfig::default();
        cfg.endpoints.servers.insert(Uuid::new_v4(), vec![endpoint(slow, format!("http://{addr}"), Some(4), true)]);
        cfg.endpoints.servers.insert(Uuid::new_v4(), vec![endpoint(id, format!("http://engine-{id}"), max_in_flight, false)]);
        Registry::new(std::collections::HashMap::from([(tenant, Arc::new(cfg))]))
    };
    let request = move || GateRequest {
        endpoints: vec![GateEndpoint { id, max_in_flight: Some(1), waiting_threshold: None, adaptive: false }],
        preferred: None,
        rank: None,
        class_id: None,
        sheddable: false,
        over_limit: false,
        scope: (crate::ids::WorkspaceId::new(Uuid::new_v4()), crate::ids::UserId::new(Uuid::new_v4())),
        weight: 1,
        input_tokens: 0,
        output_weight: 2.0,
        ttl: Duration::from_secs(5),
        resend_key: None,
    };
    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let registry: crate::config::TenantRegistry = Arc::new(crate::config::RegistryCell::new(registry_with(None)));
    let shutdown = tokio_util::sync::CancellationToken::new();
    spawn_poller(
        gate.clone(),
        registry.clone(),
        Box::new(|| Ok(reqwest::Client::new())),
        Duration::from_secs(60),
        shutdown.clone(),
    );
    // The first pass is under way, held by the silent engine.
    for _ in 0..100 {
        if asked.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(asked.load(Ordering::SeqCst) > 0, "the pass never reached the silent engine");
    let quick = Duration::from_millis(200);

    // Positive control: with no limit configured, two run at once.
    let a = tokio::time::timeout(quick, gate.acquire(request())).await.expect("dispatched").expect("permit");
    let b = tokio::time::timeout(quick, gate.acquire(request())).await.expect("ungated: not held").expect("permit");
    drop((a, b));

    crate::config::publish(&registry, registry_with(Some(1)));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let _running = tokio::time::timeout(quick, gate.acquire(request())).await.expect("dispatched").expect("permit");
    assert!(
        tokio::time::timeout(quick, gate.acquire(request())).await.is_err(),
        "a limit published mid-read must hold before that read ends"
    );
    shutdown.cancel();
}

/// An engine serving a minimal vLLM exposition on a loopback port, and how
/// many times it has been read.
async fn counting_engine() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    tokio::spawn({
        let reads = reads.clone();
        async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = "vllm:num_requests_running{model_name=\"m\"} 0\nvllm:num_requests_waiting{model_name=\"m\"} 0\nvllm:kv_cache_usage_perc{model_name=\"m\"} 0\n";
                let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        }
    });
    (url, reads)
}

#[tokio::test]
async fn a_change_reads_only_the_engines_it_left_unread_and_at_once() {
    use std::sync::atomic::Ordering;
    let ((a_url, a_reads), (b_url, b_reads)) = (counting_engine().await, counting_engine().await);
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let endpoint = |id: Uuid, url: &str, waiting_threshold: Option<u32>| crate::config::endpoints::EndpointConfig {
        id,
        url: url.to_string(),
        weight: 1,
        max_in_flight: Some(4),
        waiting_threshold,
        engine_metrics: false,
        adaptive_concurrency: false,
        adaptive_itl_target: Default::default(),
        engine_since: None,
    };
    let tenant = crate::config::TenantId::from_config(Uuid::new_v4());
    let (server_a, server_b) = (Uuid::new_v4(), Uuid::new_v4());
    let registry_with = |b_threshold: Option<u32>| {
        let mut cfg = crate::config::TenantConfig::default();
        cfg.endpoints.servers.insert(server_a, vec![endpoint(a, &a_url, Some(2))]);
        cfg.endpoints.servers.insert(server_b, vec![endpoint(b, &b_url, b_threshold)]);
        Registry::new(std::collections::HashMap::from([(tenant, Arc::new(cfg))]))
    };
    let gate = Arc::new(DispatchGate::new(super::super::dispatch_gate::GateSettings::default()));
    let registry: crate::config::TenantRegistry = Arc::new(crate::config::RegistryCell::new(registry_with(None)));
    let shutdown = tokio_util::sync::CancellationToken::new();
    // A pass far longer than the test: anything read after the first one
    // was read because of the change.
    spawn_poller(
        gate.clone(),
        registry.clone(),
        Box::new(|| Ok(reqwest::Client::new())),
        Duration::from_secs(60),
        shutdown.clone(),
    );
    let wait_for = |reads: &Arc<std::sync::atomic::AtomicUsize>, n: usize| {
        let reads = reads.clone();
        async move {
            for _ in 0..200 {
                if reads.load(Ordering::SeqCst) >= n {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };
    // The first pass reads the one engine anything asks a reading of.
    assert!(wait_for(&a_reads, 1).await, "the first pass reads A");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(b_reads.load(Ordering::SeqCst), 0, "B is not read while nothing needs it");

    // B is given a queue bound: B is read now, A is not read again.
    crate::config::publish(&registry, registry_with(Some(2)));
    assert!(wait_for(&b_reads, 1).await, "the engine the change left unread is read at once");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(a_reads.load(Ordering::SeqCst), 1, "an engine the change did not touch is not read again");
    shutdown.cancel();
}

#[tokio::test]
async fn the_load_report_names_each_gated_endpoint_and_its_servers_held_requests() {
    use super::super::dispatch_gate::{GateEndpoint, GateRequest, GateSettings};
    let endpoint = |id: Uuid, max_in_flight: Option<u32>, waiting_threshold: Option<u32>| {
        crate::config::endpoints::EndpointConfig {
            id,
            url: format!("http://engine-{id}"),
            weight: 1,
            max_in_flight,
            waiting_threshold,
            engine_metrics: false,
            adaptive_concurrency: false,
            adaptive_itl_target: Default::default(),
            engine_since: None,
        }
    };
    let (busy, read, ungated) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (server, other_server) = (Uuid::new_v4(), Uuid::new_v4());
    let mut cfg = crate::config::TenantConfig::default();
    cfg.endpoints.servers.insert(server, vec![endpoint(busy, Some(1), None), endpoint(read, Some(1), Some(0))]);
    cfg.endpoints.servers.insert(other_server, vec![endpoint(ungated, None, None)]);
    let tenant = crate::config::TenantId::from_config(Uuid::new_v4());
    let registry = Registry::new(std::collections::HashMap::from([(tenant, Arc::new(cfg))]));

    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let request = move || GateRequest {
        endpoints: vec![GateEndpoint { id: busy, max_in_flight: Some(1), waiting_threshold: None, adaptive: false }],
        preferred: None,
        rank: None,
        class_id: None,
        sheddable: false,
        over_limit: false,
        scope: (crate::ids::WorkspaceId::new(Uuid::new_v4()), crate::ids::UserId::new(Uuid::new_v4())),
        weight: 1,
        input_tokens: 0,
        output_weight: 2.0,
        ttl: Duration::from_secs(5),
        resend_key: None,
    };
    let _running = gate.acquire(request()).await.expect("dispatched");
    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request()).await.is_ok() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.record_load(
        read,
        EndpointLoad { ranks: 2, kv_capacity_tokens: Some(32_768), waiting: 4, running: Some(2), kv_usage: Some(0.5), read_at: Instant::now(), mark: 0, counters: Default::default() },
    );

    let report = load_report(&gate, &registry);
    let by_id: std::collections::HashMap<Uuid, &EndpointLoadReport> =
        report.iter().map(|r| (r.endpoint_id, r)).collect();
    // An endpoint with no bound is not the gate's, so it is not reported.
    assert_eq!(report.len(), 2, "{report:?}");
    assert!(!by_id.contains_key(&ungated));
    let b = by_id[&busy];
    assert_eq!((b.tenant_id, b.server_id, b.in_flight), (tenant.uuid(), server, 1));
    // The held request waits for the server's pool: every row of the
    // server carries it, which is why a reader takes it once per replica.
    assert_eq!((b.server_held, by_id[&read].server_held), (1, 1));
    assert_eq!(b.server_held_by_class, vec![ClassHeld { class_id: None, held: 1, held_peak: 1 }]);
    assert!(b.gated && by_id[&read].gated);
    // Only the endpoint with a queue bound has its engine read.
    assert!(!b.engine_read && b.engine.is_none());
    let r = by_id[&read];
    assert!(r.engine_read);
    let engine = r.engine.expect("a fresh reading");
    assert_eq!((engine.waiting, engine.running, engine.kv_usage), (4, Some(2), Some(0.5)));
    assert_eq!((engine.waiting_peak, engine.running_peak, engine.kv_usage_peak), (Some(4), Some(2), Some(0.5)));
    assert_eq!((engine.kv_capacity_tokens, engine.ranks), (Some(32_768), Some(2)));
    assert_eq!((b.in_flight_peak, b.server_held_peak), (1, 1));

    // The held request runs and finishes between two beats, then the
    // engine reads idle: the next report's instants say so, its peaks keep
    // what happened — and the class that drained is still listed, holding
    // nothing now, with the peak it reached.
    drop(_running);
    assert!(waiting.await.expect("task"));
    for kv in [0.8, 0.0] {
        gate.record_load(
            read,
            EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 0, running: Some(0), kv_usage: Some(kv), read_at: Instant::now(), mark: 0, counters: Default::default() },
        );
    }
    let report = load_report(&gate, &registry);
    let b = report.iter().find(|r| r.endpoint_id == busy).expect("busy");
    assert_eq!((b.in_flight, b.in_flight_peak), (0, 1));
    assert_eq!((b.server_held, b.server_held_peak), (0, 1));
    assert_eq!(b.server_held_by_class, vec![ClassHeld { class_id: None, held: 0, held_peak: 1 }]);
    let engine = report.iter().find(|r| r.endpoint_id == read).and_then(|r| r.engine).expect("read");
    // The 0.5 was the previous beat's; this interval's highest is 0.8.
    assert_eq!((engine.kv_usage, engine.kv_usage_peak), (Some(0.0), Some(0.8)));
}

#[test]
fn a_poll_carries_the_credential_of_the_server_it_is_reading() {
    // And of no other. Two servers on one gateway are two operators'
    // engines as often as not; sending one's key to the other would be a
    // credential leak dressed as a health check.
    let mut cfg = crate::config::TenantConfig::default();
    let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
    let my_key = server_with_credential(&mut cfg, mine);
    let their_key = server_with_credential(&mut cfg, theirs);

    assert_eq!(server_credential(&cfg, &mine), Some(Ok(my_key.as_str().into())));
    assert_eq!(server_credential(&cfg, &theirs), Some(Ok(their_key.as_str().into())));
    assert_eq!(server_credential(&cfg, &Uuid::new_v4()), None, "and none for a stranger");
}

#[test]
fn each_endpoint_is_asked_with_its_own_servers_credential() {
    // The pairing, not just the lookup: an endpoint belongs to one server,
    // and the credential that goes to it must be that server's. Getting
    // this pair wrong sends one operator's key to another's engine, and
    // both reads would still succeed often enough to look fine.
    let mut cfg = crate::config::TenantConfig::default();
    let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
    let my_key = server_with_credential(&mut cfg, mine);
    let their_key = server_with_credential(&mut cfg, theirs);

    let gated = |id: Uuid| crate::config::endpoints::EndpointConfig {
        id,
        url: format!("http://engine-{id}"),
        weight: 1,
        max_in_flight: None,
        // Only an endpoint whose engine the gateway reads is polled.
        waiting_threshold: Some(0),
        engine_metrics: false,
        adaptive_concurrency: false,
        adaptive_itl_target: Default::default(),
        engine_since: None,
    };
    let (my_ep, their_ep, ungated) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    cfg.endpoints.servers.insert(mine, vec![gated(my_ep)]);
    cfg.endpoints.servers.insert(theirs, vec![gated(their_ep)]);
    // A replica with no engine-queue bound is not read at all.
    cfg.endpoints.servers.insert(
        Uuid::new_v4(),
        vec![crate::config::endpoints::EndpointConfig {
            waiting_threshold: None,
            ..gated(ungated)
        }],
    );

    let registry = Registry::new(std::collections::HashMap::from([(
        crate::config::TenantId::SYSTEM,
        std::sync::Arc::new(cfg),
    )]));
    let targets = read_endpoints(&registry);

    let key_for = |id: Uuid| {
        targets
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.credential.clone())
    };
    assert_eq!(key_for(my_ep), Some(Some(Ok(my_key.as_str().into()))));
    assert_eq!(key_for(their_ep), Some(Some(Ok(their_key.as_str().into()))));
    assert_eq!(key_for(ungated), None, "an unread replica is not asked at all");
    assert_eq!(targets.len(), 2);
}

#[test]
fn a_server_that_asks_for_engine_metrics_is_read_and_reported_without_any_bound() {
    use super::super::dispatch_gate::GateSettings;
    let endpoint = |id: Uuid, engine_metrics: bool| crate::config::endpoints::EndpointConfig {
        id,
        url: format!("http://engine-{id}/v1"),
        weight: 1,
        max_in_flight: None,
        waiting_threshold: None,
        engine_metrics,
        adaptive_concurrency: false,
        adaptive_itl_target: Default::default(),
        engine_since: None,
    };
    let (watched, unwatched) = (Uuid::new_v4(), Uuid::new_v4());
    let server = Uuid::new_v4();
    let mut cfg = crate::config::TenantConfig::default();
    cfg.endpoints.servers.insert(server, vec![endpoint(watched, true), endpoint(unwatched, false)]);
    let registry = Registry::new(std::collections::HashMap::from([(
        crate::config::TenantId::from_config(Uuid::new_v4()),
        Arc::new(cfg),
    )]));

    let targets = read_endpoints(&registry);
    assert_eq!(targets.iter().map(|t| t.id).collect::<Vec<_>>(), vec![watched], "the switch alone makes it read");

    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let counters = EngineCounters { generation_tokens: Some(42.0), ..Default::default() };
    gate.record_load(
        watched,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 0, running: Some(3), kv_usage: Some(0.2), read_at: Instant::now(), mark: 0, counters },
    );
    let report = load_report(&gate, &registry);
    assert_eq!(report.len(), 1, "an endpoint neither gated nor read is not reported: {report:?}");
    let r = &report[0];
    assert!(r.engine_read && r.endpoint_id == watched);
    assert!(!r.gated, "its in-flight 0 is not a count, and says so");
    let engine = r.engine.expect("a fresh reading");
    assert_eq!((engine.running, engine.counters.generation_tokens), (Some(3), Some(42.0)));
    // And reading it bounds nothing: no request is ever held for it.
    assert!(!endpoint_bounds(&registry).values().any(|b| b.gated));

    // The inter-token histogram rides the report as the engine's
    // cumulative counts, for a reader to difference.
    let mut h = GapHistogram::default();
    for (b, c) in [0.02, 0.04, f64::INFINITY].into_iter().zip([2.0, 8.0, 8.0]) {
        assert!(h.add(b, c));
    }
    let counters = EngineCounters { itl_gaps: Some(h), ..Default::default() };
    gate.record_load(watched, EndpointLoad { counters, read_at: Instant::now(), ..gate.snapshot().engine[&watched].0 });
    let engine = load_report(&gate, &registry)[0].engine.expect("a fresh reading");
    assert_eq!(engine.counters.itl_gaps, Some(h));
}

#[test]
fn a_keyless_server_lends_nothing_to_the_poll() {
    let mut cfg = crate::config::TenantConfig::default();
    let server = Uuid::new_v4();
    let mut model = crate::config::model_map::test_upstream_model(
        crate::config::model_map::Provider::Ollama,
        "llama3",
    );
    model.upstream_server_id = Some(server.to_string());
    cfg.model_map.mappings.insert("local".to_string(), vec![model]);
    assert_eq!(server_credential(&cfg, &server), None);
}

#[test]
fn a_cloud_transports_credential_is_never_replayed_onto_a_metrics_read() {
    // Azure, Bedrock and Vertex sign or mint per request from a stored
    // document; a static header built out of one is not that credential,
    // and none of them publishes these gauges anyway. A sign-in backend
    // holds no credential of its own at all. Every non-default transport,
    // so one added later is covered.
    let mut cfg = crate::config::TenantConfig::default();
    let server = Uuid::new_v4();
    server_with_credential(&mut cfg, server);
    for transport in crate::config::upstream_transport::UpstreamTransport::ALL
        .into_iter()
        .filter(|t| *t != crate::config::upstream_transport::UpstreamTransport::Default)
    {
        for c in cfg.endpoints.read_credentials.values_mut() {
            c.transport = transport;
        }
        assert_eq!(server_credential(&cfg, &server), None, "{transport:?}");
    }
}
