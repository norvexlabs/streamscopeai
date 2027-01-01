use super::*;

#[test]
fn the_server_page_is_hourly_up_to_eight_days_and_daily_beyond() {
    let end = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).expect("ts");
    let hours = |h: i64| end - chrono::Duration::hours(h);
    assert_eq!(server_bucket_interval(hours(24), end), "hour");
    assert_eq!(server_bucket_interval(hours(8 * 24), end), "hour", "the boundary is hourly");
    assert_eq!(server_bucket_interval(hours(8 * 24 + 1), end), "day");
    assert_eq!(server_bucket_interval(hours(30 * 24), end), "day");
}

#[test]
fn the_recent_axis_is_epoch_aligned_and_covers_the_window() {
    // `date_bin` buckets from `RECENT_LOAD_ORIGIN`; the axis must start each
    // bucket on the same instants, or every row misses its index. Lengths
    // that do not divide a later origin (7, 11, 600) included.
    let origin = DateTime::parse_from_rfc3339(&RECENT_LOAD_ORIGIN.replace(' ', "T").replace("+00", "+00:00"))
        .expect("origin");
    for secs in [1, 2, 5, 7, 10, 11, 60, 600] {
        assert_eq!(origin.timestamp() % secs, 0, "the SQL origin is on every grid");
        for offset in [0, 1, secs - 1, secs, secs + 1] {
            let end = DateTime::<Utc>::from_timestamp(1_800_000_000 + offset, 0).expect("ts");
            let start = end - chrono::Duration::seconds(RECENT_LOAD_WINDOW_SECS);
            let axis = recent_bucket_axis(start, end, secs);
            assert!(axis.iter().all(|t| t.timestamp() % secs == 0), "{secs}s, offset {offset}");
            let first = axis.first().expect("non-empty");
            assert!(*first <= start && start - *first < chrono::Duration::seconds(secs));
            // Every bucket has ended; the one holding `end` is not drawn.
            let last = axis.last().expect("non-empty");
            assert!(*last + chrono::Duration::seconds(secs) <= end, "{secs}s, offset {offset}: open bucket drawn");
            assert!(end - (*last + chrono::Duration::seconds(secs)) < chrono::Duration::seconds(secs));
            let buckets = (RECENT_LOAD_WINDOW_SECS / secs) as usize;
            assert!(axis.len().abs_diff(buckets) <= 1, "{secs}s, offset {offset}: {}", axis.len());
        }
    }
}

fn row(server: u128, endpoint: u128, replica: u128, secs: i64) -> LoadRow {
    LoadRow {
        server_id: Uuid::from_u128(server),
        endpoint_id: Uuid::from_u128(endpoint),
        edge_instance_id: Uuid::from_u128(replica),
        sampled_at: DateTime::<Utc>::from_timestamp(1_800_000_000 + secs, 0).expect("ts"),
        in_flight: 0,
        server_held: 0,
        engine_read: false,
        engine_waiting: None,
        engine_running: None,
        engine_kv_usage: None,
        engine_age_ms: None,
        engine_kv_capacity_tokens: None,
        engine_ranks: None,
        max_in_flight: Some(1),
        waiting_threshold: None,
        gated: true,
        server_held_by_class: sqlx::types::Json(Vec::new()),
        adaptive_limit: None,
        adaptive_state: None,
        adaptive_low_load_itl_us: None,
    }
}

fn reading(waiting: i32, age_ms: i32, base: LoadRow) -> LoadRow {
    LoadRow {
        engine_read: true,
        engine_waiting: Some(waiting),
        engine_running: Some(1),
        engine_kv_usage: Some(0.5),
        engine_age_ms: Some(age_ms),
        ..base
    }
}

#[test]
fn the_reading_taken_last_stands_whatever_heartbeat_carried_it() {
    // Replica 10's beat at t=9 carries a reading taken 8 s earlier (t=1);
    // replica 11's beat at t=5 carries one taken at t=5. The engine said 2
    // most recently, whichever beat left later.
    let rows = vec![reading(30, 8000, row(1, 100, 10, 9)), reading(2, 0, row(1, 100, 11, 5))];
    let (_, endpoints) = summarize_live(&rows);
    assert_eq!(endpoints[&Uuid::from_u128(100)].engine.clone().expect("read").waiting, 2);
}

#[test]
fn a_replica_that_stopped_hearing_the_engine_is_silent_while_another_still_reads_it() {
    // The silent report is the newest beat, and the other replica's
    // reading is still shown: both facts stand, neither hides the other.
    let rows = vec![
        LoadRow { engine_read: true, waiting_threshold: Some(0), ..row(1, 100, 10, 9) },
        LoadRow { waiting_threshold: Some(0), ..reading(1, 0, row(1, 100, 11, 5)) },
    ];
    let (servers, endpoints) = summarize_live(&rows);
    let e = &endpoints[&Uuid::from_u128(100)];
    assert!(e.engine.is_some(), "the replica that reads it still shows its gauges");
    assert_eq!(e.engine_silent_replicas, 1);
    assert_eq!(servers[&Uuid::from_u128(1)].engines_silent, 1);
}

#[test]
fn held_is_counted_once_per_replica_and_summed_across_replicas() {
    // Replica 10 holds 3 for server 1 and says so on both of its endpoint
    // rows; replica 11 holds 2.
    let rows = vec![
        LoadRow { server_held: 3, ..row(1, 100, 10, 0) },
        LoadRow { server_held: 3, ..row(1, 101, 10, 0) },
        LoadRow { server_held: 2, ..row(1, 100, 11, 0) },
        LoadRow { server_held: 2, ..row(1, 101, 11, 0) },
    ];
    let (servers, _) = summarize_live(&rows);
    let s = &servers[&Uuid::from_u128(1)];
    assert_eq!(s.held, 5);
    assert_eq!(s.replicas, 2);
}

#[test]
fn held_per_class_is_counted_once_per_replica_and_summed_across_replicas() {
    use streamscope_core::proxy::qos_metrics::ClassHeld;
    let (interactive, background) = (Some(Uuid::from_u128(7)), Some(Uuid::from_u128(8)));
    let classes = |i: u32, b: u32| {
        sqlx::types::Json(vec![
            ClassHeld { class_id: interactive, held: i, held_peak: i },
            ClassHeld { class_id: background, held: b, held_peak: b },
        ])
    };
    // Each replica repeats its per-class counts on both endpoint rows.
    let rows = vec![
        LoadRow { server_held: 3, server_held_by_class: classes(1, 2), ..row(1, 100, 10, 0) },
        LoadRow { server_held: 3, server_held_by_class: classes(1, 2), ..row(1, 101, 10, 0) },
        LoadRow { server_held: 4, server_held_by_class: classes(0, 4), ..row(1, 100, 11, 0) },
        LoadRow { server_held: 4, server_held_by_class: classes(0, 4), ..row(1, 101, 11, 0) },
    ];
    let (servers, _) = summarize_live(&rows);
    let s = &servers[&Uuid::from_u128(1)];
    assert_eq!(s.held, 7);
    assert_eq!(
        s.held_by_class,
        vec![
            ClassHeldLive { qos_class_id: background, held: 6 },
            ClassHeldLive { qos_class_id: interactive, held: 1 },
        ],
        "most held first; a class held by one replica only still counts"
    );
}

#[test]
fn in_flight_and_capacity_sum_across_replicas_and_endpoints() {
    let rows = vec![
        LoadRow { in_flight: 1, ..row(1, 100, 10, 0) },
        LoadRow { in_flight: 1, ..row(1, 100, 11, 0) },
        LoadRow { in_flight: 0, ..row(1, 101, 10, 0) },
    ];
    let (servers, endpoints) = summarize_live(&rows);
    assert_eq!(servers[&Uuid::from_u128(1)].in_flight, 2);
    assert_eq!(servers[&Uuid::from_u128(1)].capacity, Some(3));
    let e = &endpoints[&Uuid::from_u128(100)];
    assert_eq!((e.in_flight, e.capacity, e.replicas), (2, Some(2), 2));
}

#[test]
fn one_unbounded_reading_leaves_the_capacity_unstated() {
    let rows = vec![row(1, 100, 10, 0), LoadRow { max_in_flight: None, ..row(1, 101, 10, 0) }];
    let (servers, endpoints) = summarize_live(&rows);
    assert_eq!(servers[&Uuid::from_u128(1)].capacity, None);
    // The bounded endpoint keeps its own.
    assert_eq!(endpoints[&Uuid::from_u128(100)].capacity, Some(1));
    assert_eq!(endpoints[&Uuid::from_u128(101)].capacity, None);
}

#[test]
fn the_engine_is_the_freshest_reading_never_a_sum() {
    let read = |secs, waiting| LoadRow {
        engine_read: true,
        engine_waiting: Some(waiting),
        engine_running: Some(4),
        engine_kv_usage: Some(0.5),
        ..row(1, 100, 10 + secs as u128, secs)
    };
    let (_, endpoints) = summarize_live(&[read(5, 7), read(9, 2), read(1, 30)]);
    let engine = endpoints[&Uuid::from_u128(100)].engine.clone().expect("read");
    assert_eq!((engine.waiting, engine.running), (2, Some(4)));
}

fn summed(endpoint: u128, bucket: i64, bounds: &[f64], counts: &[f64]) -> ItlBucketSum {
    ItlBucketSum {
        bucket: DateTime::<Utc>::from_timestamp(1_800_000_000 + bucket, 0).expect("ts"),
        endpoint_id: Uuid::from_u128(endpoint),
        bounds: bounds.to_vec(),
        counts: counts.to_vec(),
    }
}

fn medians(rows: &[ItlBucketSum]) -> Vec<(u128, i64, f64)> {
    let mut out: Vec<(u128, i64, f64)> = itl_medians(rows)
        .into_iter()
        .map(|((e, b), ms)| (e.as_u128(), b.timestamp() - 1_800_000_000, (ms * 1e6).round() / 1e6))
        .collect();
    out.sort_by_key(|(e, b, _)| (*e, *b));
    out
}

const B: [f64; 3] = [0.01, 0.02, 0.05];

#[test]
fn the_median_is_interpolated_in_the_summed_gaps() {
    // Two replicas' gaps as the query sums them: ten under 10 ms, thirty
    // in 20–50 ms. The 20th of 40 is in the third bucket (10 below it, 30
    // in it): 20 ms + 30 ms × 10/30 — where the medians' mean weighted by
    // their gaps would read 27.5 ms.
    assert_eq!(medians(&[summed(100, 0, &B, &[10.0, 10.0, 40.0, 40.0])]), vec![(100, 0, 30.0)]);
    // Endpoints and buckets are kept apart.
    let rows = [
        summed(100, 0, &B, &[2.0, 2.0, 2.0, 2.0]),
        summed(101, 0, &B, &[0.0, 2.0, 2.0, 2.0]),
        summed(100, 60, &B, &[0.0, 0.0, 0.0, 4.0]),
    ];
    // 5 ms; 15 ms; all past 50 ms: the `+Inf` bucket reads as its last finite bound.
    assert_eq!(medians(&rows), vec![(100, 0, 5.0), (100, 60, 50.0), (101, 0, 15.0)]);
}

#[test]
fn a_bucket_with_no_gap_or_no_readable_histogram_has_no_median() {
    assert_eq!(medians(&[summed(100, 0, &B, &[0.0, 0.0, 0.0, 0.0])]), vec![], "never a 0");
    assert_eq!(medians(&[summed(100, 0, &B, &[3.0, 2.0, 2.0, 2.0])]), vec![], "not a histogram");
    assert_eq!(medians(&[summed(100, 0, &B, &[1.0, 1.0])]), vec![], "the wrong shape");
}

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_800_000_000 + secs, 0).expect("ts")
}

/// One more edge than buckets: the window's start where it falls inside
/// the first bucket, the first bucket's own start where the window starts
/// before it, each later bucket's start, then the window's end.
#[test]
fn a_bucket_opens_at_its_start_clipped_to_the_window_and_the_last_closes_at_its_end() {
    let axis = [at(0), at(3600), at(7200)];
    assert_eq!(bucket_edges(&axis, at(600), at(8000)), vec![at(600), at(3600), at(7200), at(8000)]);
    assert_eq!(bucket_edges(&axis, at(-5), at(8000)), vec![at(0), at(3600), at(7200), at(8000)]);
    assert_eq!(bucket_edges(&[], at(0), at(10)), vec![at(10)], "no bucket, no pair of edges");
}

fn itl_reading(edge: i64, endpoint: u128, replica: u128, bounds: &[f64], counts: &[f64]) -> ItlEdgeReading {
    ItlEdgeReading {
        edge,
        endpoint_id: Uuid::from_u128(endpoint),
        edge_instance_id: Uuid::from_u128(replica),
        bounds: bounds.to_vec(),
        counts: counts.to_vec(),
    }
}

fn edge_sums(axis: &[DateTime<Utc>], readings: &[ItlEdgeReading]) -> Vec<(u128, i64, Vec<f64>, Vec<f64>)> {
    let mut out: Vec<_> = itl_edge_rises(axis, readings)
        .into_iter()
        .map(|r| (r.endpoint_id.as_u128(), r.bucket.timestamp() - 1_800_000_000, r.bounds, r.counts))
        .collect();
    // By endpoint, bucket, then gaps: a bucket's sets over other bounds in a fixed order.
    out.sort_by_key(|r| (r.0, r.1, r.3.last().map_or(0, |gaps| *gaps as i64)));
    out
}

/// A bucket's gaps on a replica are its closing edge's reading less its
/// opening one's, summed across the replicas per endpoint; a replica with
/// no reading at either edge, or whose engine restarted (a count fell),
/// adds nothing to that bucket; a pair over other bounds does not
/// difference; and gaps over other bounds than another replica's are
/// kept apart, for `itl_medians` to keep the set with the most.
#[test]
fn a_long_windows_gaps_are_the_edge_readings_differenced_per_replica_and_summed() {
    let axis = [at(0), at(3600)];
    const C: [f64; 2] = [0.01, 0.05];
    let readings = [
        // Replica 1 of endpoint 100: both buckets.
        itl_reading(0, 100, 1, &C, &[0.0, 0.0, 0.0]),
        itl_reading(1, 100, 1, &C, &[10.0, 10.0, 10.0]),
        itl_reading(2, 100, 1, &C, &[10.0, 40.0, 40.0]),
        // Replica 2: no reading at edge 1 — nothing in either bucket.
        itl_reading(0, 100, 2, &C, &[0.0, 0.0, 0.0]),
        itl_reading(2, 100, 2, &C, &[99.0, 99.0, 99.0]),
        // Replica 3: the first bucket; the engine restarted in the second.
        itl_reading(0, 100, 3, &C, &[5.0, 5.0, 5.0]),
        itl_reading(1, 100, 3, &C, &[6.0, 8.0, 8.0]),
        itl_reading(2, 100, 3, &C, &[0.0, 0.0, 1.0]),
        // Replica 4: the engine's bounds changed over the first bucket;
        // the second is over the new bounds, apart from the others'.
        itl_reading(0, 100, 4, &C, &[0.0, 0.0, 0.0]),
        itl_reading(1, 100, 4, &[0.02], &[1.0, 1.0]),
        itl_reading(2, 100, 4, &[0.02], &[3.0, 4.0]),
        // Endpoint 101 is its own.
        itl_reading(0, 101, 1, &C, &[0.0, 0.0, 0.0]),
        itl_reading(1, 101, 1, &C, &[0.0, 2.0, 2.0]),
        // An edge past the axis closes nothing.
        itl_reading(3, 101, 1, &C, &[0.0, 9.0, 9.0]),
    ];
    assert_eq!(
        edge_sums(&axis, &readings),
        vec![
            (100, 0, C.to_vec(), vec![11.0, 13.0, 13.0]),
            (100, 3600, vec![0.02], vec![2.0, 3.0]),
            (100, 3600, C.to_vec(), vec![0.0, 30.0, 30.0]),
            (101, 0, C.to_vec(), vec![0.0, 2.0, 2.0]),
        ]
    );
    // The first bucket: 13 gaps, the 6.5th of the 11 under 10 ms. The
    // second's median is read from the set with the most gaps: 30 in
    // 10-50 ms, the 15th at 10 + 40 x 15/30 = 30 ms.
    let first = (10.0 * 6.5 / 11.0 * 1e6_f64).round() / 1e6;
    assert_eq!(
        medians(&itl_edge_rises(&axis, &readings)),
        vec![(100, 0, first), (100, 3600, 30.0), (101, 0, 30.0)]
    );
}

#[test]
fn gaps_over_different_bounds_in_one_bucket_give_the_median_of_the_most_counted() {
    let rows = [summed(100, 0, &B, &[2.0, 2.0, 2.0, 2.0]), summed(100, 0, &[0.1], &[0.0, 8.0])];
    // Eight gaps past 100 ms outweigh two under 10 ms, in either order.
    assert_eq!(medians(&rows), vec![(100, 0, 100.0)]);
    assert_eq!(medians(&[rows[1].clone(), rows[0].clone()]), vec![(100, 0, 100.0)]);
}

#[test]
fn the_kv_capacity_and_ranks_are_the_freshest_readings_and_unknown_when_the_freshest_has_none() {
    let read = |secs, capacity: Option<i64>, ranks: Option<i32>| LoadRow {
        engine_kv_capacity_tokens: capacity,
        engine_ranks: ranks,
        ..reading(0, 0, row(1, 100, 10 + secs as u128, secs))
    };
    let engine = |rows: &[LoadRow]| summarize_live(rows).1[&Uuid::from_u128(100)].engine.clone().expect("read");
    let e = engine(&[read(5, Some(1_000), Some(1)), read(9, Some(4_096), Some(2))]);
    assert_eq!((e.kv_capacity_tokens, e.ranks), (Some(4_096), Some(2)), "never a sum, never the older");
    // The freshest reading carries none (its engine stopped publishing
    // them): unknown, not an earlier reading's figure.
    let e = engine(&[read(5, Some(1_000), Some(1)), read(9, None, None)]);
    assert_eq!((e.kv_capacity_tokens, e.ranks), (None, None));
}

#[test]
fn a_read_engine_with_no_gauges_is_silent_and_an_unread_one_is_not() {
    let rows = vec![
        LoadRow { engine_read: true, waiting_threshold: Some(0), ..row(1, 100, 10, 0) },
        LoadRow { engine_read: false, ..row(1, 101, 10, 0) },
        LoadRow {
            engine_read: true,
            waiting_threshold: Some(0),
            engine_waiting: Some(0),
            engine_running: Some(0),
            engine_kv_usage: Some(0.0),
            ..row(1, 102, 10, 0)
        },
    ];
    let (servers, endpoints) = summarize_live(&rows);
    // Silence is counted only where the engine is read at all.
    assert_eq!(endpoints[&Uuid::from_u128(100)].engine_silent_replicas, 1);
    assert_eq!(endpoints[&Uuid::from_u128(101)].engine_silent_replicas, 0);
    let s = &servers[&Uuid::from_u128(1)];
    assert_eq!(s.engines_silent, 1);
}

#[test]
fn an_endpoint_the_gateway_does_not_count_contributes_no_in_flight() {
    // An endpoint read only for its engine metrics takes the ungated fast
    // path: its reported 0 is not a count.
    let rows = vec![
        LoadRow { in_flight: 3, gated: true, ..row(1, 100, 10, 0) },
        LoadRow { in_flight: 0, gated: false, max_in_flight: None, ..row(1, 101, 10, 0) },
        LoadRow { in_flight: 2, gated: true, ..row(1, 100, 11, 0) },
    ];
    let (servers, endpoints) = summarize_live(&rows);
    assert!(!endpoints[&Uuid::from_u128(101)].gated);
    assert!(endpoints[&Uuid::from_u128(100)].gated);
    let s = &servers[&Uuid::from_u128(1)];
    assert!(s.gated);
    assert_eq!(s.in_flight, 5);
    // The uncounted endpoint's missing bound does not erase the capacity
    // of the ones that are counted.
    assert_eq!(s.capacity, Some(2));
    let (servers, _) = summarize_live(&[LoadRow { gated: false, max_in_flight: None, ..row(2, 200, 10, 0) }]);
    let ungated = &servers[&Uuid::from_u128(2)];
    assert!(!ungated.gated, "a server read only for its metrics is not gated");
    assert_eq!((ungated.in_flight, ungated.capacity), (0, None), "and states no slots");
}

#[test]
fn an_engine_read_only_for_its_charts_is_not_counted_silent_for_the_server() {
    // The same silence on two engines: one with a queue bound, which is
    // then not applied, and one read only for the dashboards, whose charts
    // simply have a gap. Only the first is the server's problem.
    let rows = vec![
        LoadRow { engine_read: true, waiting_threshold: Some(2), ..row(1, 100, 10, 0) },
        LoadRow { engine_read: true, waiting_threshold: None, ..row(1, 101, 10, 0) },
    ];
    let (servers, endpoints) = summarize_live(&rows);
    let (bounded, charts) = (&endpoints[&Uuid::from_u128(100)], &endpoints[&Uuid::from_u128(101)]);
    assert!(bounded.queue_bounded && !charts.queue_bounded);
    // Both are unheard, and each endpoint says so.
    assert_eq!((bounded.engine_silent_replicas, charts.engine_silent_replicas), (1, 1));
    let s = &servers[&Uuid::from_u128(1)];
    assert_eq!(s.engines_silent, 1);
}

#[test]
fn a_learned_limit_is_the_capacity_and_the_most_pressing_state_stands() {
    let adaptive = |replica, limit: Option<i32>, state: &str, itl_us: Option<i32>| LoadRow {
        adaptive_limit: limit,
        adaptive_state: Some(state.to_string()),
        adaptive_low_load_itl_us: itl_us,
        max_in_flight: Some(100),
        ..reading(0, 0, row(1, 100, replica, 0))
    };
    let (servers, endpoints) = summarize_live(&[
        adaptive(10, Some(12), "probing", None),
        adaptive(11, Some(8), "engine_queueing", Some(21_000)),
    ]);
    let live = endpoints[&Uuid::from_u128(100)].adaptive.clone().expect("learned");
    assert_eq!(live.limit, Some(20), "the windows, not the ceilings");
    assert_eq!(live.state, AdaptiveState::EngineQueueing);
    assert_eq!(live.low_load_itl_ms, Some(21.0), "the one replica that learned it");
    assert_eq!(servers[&Uuid::from_u128(1)].capacity, Some(20));

    // One replica that applies no limit leaves the total unstated.
    let (_, endpoints) = summarize_live(&[
        adaptive(10, Some(12), "probing", None),
        LoadRow { engine_waiting: None, ..adaptive(11, None, "no_reading", None) },
    ]);
    let live = endpoints[&Uuid::from_u128(100)].adaptive.clone().expect("learned");
    assert_eq!((live.limit, live.state), (None, AdaptiveState::NoReading));
    assert_eq!(endpoints[&Uuid::from_u128(100)].capacity, None);
}

#[test]
fn the_automatic_target_is_three_times_each_engines_slowest_low_load_figure() {
    let learned = |server, endpoint, replica, itl_us: Option<i32>| LoadRow {
        adaptive_limit: Some(8),
        adaptive_state: Some("probing".to_string()),
        adaptive_low_load_itl_us: itl_us,
        ..row(server, endpoint, replica, 0)
    };
    let (servers, endpoints) = summarize_live(&[
        // One engine, two replicas: the slower figure stands for it, in
        // either order.
        learned(1, 100, 10, Some(18_000)),
        learned(1, 100, 11, Some(20_000)),
        learned(1, 101, 11, Some(25_400)),
        learned(1, 101, 10, Some(25_000)),
        // An engine still learning has no target.
        learned(1, 102, 10, None),
        // Nor one any of whose replicas is still learning — slower than
        // every other engine here, so the server's figure shows it left out.
        learned(1, 103, 10, Some(30_000)),
        learned(1, 103, 11, None),
        // A server whose engines taught nothing has none.
        learned(2, 200, 10, None),
    ]);
    let auto = |e: u128| endpoints[&Uuid::from_u128(e)].adaptive.as_ref().and_then(|a| a.auto_itl_target_ms);
    assert_eq!(auto(100), Some(60.0), "3 × 20 ms, its own slowest replica");
    assert_eq!(auto(101), Some(76.2), "3 × 25.4 ms, to a tenth of a millisecond");
    assert_eq!(auto(102), None, "learning");
    assert_eq!(auto(103), None, "one replica learned, the other still learning: no target");
    assert_eq!(
        endpoints[&Uuid::from_u128(103)].adaptive.as_ref().and_then(|a| a.low_load_itl_ms),
        Some(30.0),
        "the figure a replica learned is still shown"
    );
    // The server's is its slowest engine's that has one: not 103's 90 ms.
    assert_eq!(servers[&Uuid::from_u128(1)].auto_itl_target_ms, Some(76.2));
    assert_eq!(servers[&Uuid::from_u128(2)].auto_itl_target_ms, None);
}

#[test]
fn an_unheard_engine_with_a_learned_limit_degrades_its_server() {
    let (servers, _) = summarize_live(&[LoadRow {
        engine_read: true,
        adaptive_state: Some("no_reading".to_string()),
        ..row(1, 100, 10, 0)
    }]);
    assert_eq!(servers[&Uuid::from_u128(1)].engines_silent, 1);
}

#[test]
fn servers_are_kept_apart() {
    let rows = vec![
        LoadRow { in_flight: 4, server_held: 1, ..row(1, 100, 10, 0) },
        LoadRow { in_flight: 6, server_held: 9, ..row(2, 200, 10, 0) },
    ];
    let (servers, _) = summarize_live(&rows);
    assert_eq!((servers[&Uuid::from_u128(1)].in_flight, servers[&Uuid::from_u128(1)].held), (4, 1));
    assert_eq!((servers[&Uuid::from_u128(2)].in_flight, servers[&Uuid::from_u128(2)].held), (6, 9));
}
