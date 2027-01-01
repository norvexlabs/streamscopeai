use super::*;
use proptest::prelude::*;

fn obs(kv: f64, in_flight: u32, limited: bool) -> Observation {
    Observation {
        waiting: 0,
        running: Some(in_flight),
        kv_usage: Some(kv),
        counters: EngineCounters { preemptions: Some(0.0), ..EngineCounters::default() },
        in_flight,
        limited,
        ranks: 1,
        at: Instant::now(),
    }
}

/// The reading with many small requests running at the engine (another
/// consumer's): one more always fits below the KV target, so the memory
/// cap never binds.
fn light(o: Observation) -> Observation {
    Observation { running: Some(10_000), ..o }
}

fn with_preemptions(o: Observation, n: f64) -> Observation {
    Observation { counters: EngineCounters { preemptions: Some(n), ..o.counters }, ..o }
}

/// A window after one baseline reading, so the next one is a control step.
fn primed(ceiling: Option<u32>) -> AdaptiveWindow {
    let mut w = AdaptiveWindow::new(ceiling);
    w.observe(&obs(0.1, 0, false), ceiling);
    assert_eq!(w.state(), AdaptiveState::Starting);
    w
}

#[test]
fn the_first_reading_changes_nothing_it_cannot_compare() {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&obs(0.1, 4, true), None);
    assert_eq!(w.limit(None), 4);
    assert_eq!(w.state(), AdaptiveState::Starting);
}

#[test]
fn a_limited_window_doubles_in_slow_start_then_grows_by_a_step() {
    let mut w = primed(None);
    w.observe(&obs(0.2, 4, true), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::Probing));
    w.observe(&obs(0.3, 8, true), None);
    assert_eq!(w.limit(None), 16);
    // One back-off ends slow start …
    w.observe(&with_preemptions(obs(0.5, 16, true), 1.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::BackingOff));
    // … and growth is additive from there.
    w.observe(&with_preemptions(obs(0.5, 8, true), 1.0), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::Probing));
}

#[test]
fn a_window_nothing_presses_against_does_not_grow() {
    let mut w = primed(None);
    for _ in 0..10 {
        w.observe(&obs(0.1, 1, false), None);
    }
    assert_eq!((w.limit(None), w.state()), (4, AdaptiveState::Steady));
}

#[test]
fn growth_stops_at_the_kv_target_on_both_sides() {
    // Many small requests running (another consumer's), so one more fits
    // anywhere below the target: the target alone decides.
    let mut below = pressed_with(KV_TARGET - 0.01, 400);
    assert_eq!(below.limit(None), 8, "just below the target grows");
    below.observe(&Observation { running: Some(400), ..obs(KV_TARGET, 8, true) }, None);
    assert_eq!((below.limit(None), below.state()), (8, AdaptiveState::MemoryBound), "at the target holds, and says why");
    // An engine that publishes no running count says nothing of what a
    // request holds, so nothing caps a raise: the target alone holds it.
    let mut uncounted = primed(None);
    uncounted.observe(&Observation { running: None, ..obs(KV_TARGET, 4, true) }, None);
    assert_eq!((uncounted.limit(None), uncounted.state()), (4, AdaptiveState::MemoryBound));
    uncounted.observe(&Observation { running: None, ..obs(KV_TARGET - 0.01, 4, true) }, None);
    assert_eq!(uncounted.limit(None), 8, "below it, uncapped");
}

/// A primed KV-fill window pressed at `kv`, with `running` requests at
/// the engine (four of them this replica's).
fn pressed_with(kv: f64, running: u32) -> AdaptiveWindow {
    let mut w = primed(None);
    w.observe(&Observation { running: Some(running), ..obs(kv, 4, true) }, None);
    w
}

#[test]
fn a_raise_admits_only_the_requests_that_fit_below_the_target_on_both_sides() {
    // Twelve requests hold 0.75, 0.0625 each: 0.15 of room is two more, so
    // slow start's doubling to eight stops at six.
    let w = pressed_with(0.75, 12);
    assert_eq!((w.limit(None), w.state()), (6, AdaptiveState::Probing));
    // Thirteen requests: one more needs kv / 13. Just under the room it
    // leaves, one fits; just over, none — the window holds, and says why.
    let w = pressed_with(0.8357, 13);
    assert_eq!((w.limit(None), w.state()), (5, AdaptiveState::Probing), "room for one");
    let w = pressed_with(0.8358, 13);
    assert_eq!((w.limit(None), w.state()), (4, AdaptiveState::MemoryBound), "room for none");
    // Small requests: 0.03 each leaves room for twenty — the doubling is
    // not touched.
    let w = pressed_with(0.27, 9);
    assert_eq!(w.limit(None), 8);
}

#[test]
fn a_raise_counts_what_is_in_flight_not_the_windows_empty_slots() {
    // A window of 20 with only ten in flight at the reading, 0.05 each at
    // 0.5: eight more fit on top of the ten — 18, under the window — so
    // the window holds; counted from the window, it would go to 22 and
    // the next burst would send 22 requests into 1.1 of the cache. Not the
    // memory holding it, though: its open slots already hold what fits.
    let at = |kv: f64, in_flight: u32| {
        let mut w = primed(None);
        w.window = 20.0;
        w.slow_start = false;
        w.observe(&obs(kv, in_flight, true), None);
        (w.limit(None), w.state())
    };
    assert_eq!(at(0.5, 10), (20, AdaptiveState::Steady));
    // Twenty in flight, four of them waiting in the engine's queue: those
    // hold nothing yet but will, so the two that fit at 0.8 are theirs.
    let mut waiting = primed(None);
    waiting.window = 20.0;
    waiting.slow_start = false;
    waiting.observe(&Observation { waiting: 4, running: Some(16), ..obs(0.8, 20, true) }, None);
    assert_eq!((waiting.limit(None), waiting.state()), (20, AdaptiveState::MemoryBound), "the waiting four take the room");
    // The positive control: twenty in flight at 0.03 each leave room for
    // ten more, and the window takes its step.
    assert_eq!(at(0.6, 20), (22, AdaptiveState::Probing));
}

#[test]
fn a_raise_memory_stops_short_keeps_slow_start_and_its_threshold() {
    // Regrowing toward 32: room for six of the doubling's sixteen. The
    // window takes six and stays in slow start, still heading for 32.
    let mut w = primed(None);
    w.window = 16.0;
    w.slow_start_threshold = Some(32.0);
    w.observe(&Observation { running: Some(12), ..obs(0.6, 16, true) }, None);
    assert_eq!((w.limit(None), w.slow_start, w.slow_start_threshold), (22, true, Some(32.0)));
    // Room again: the next doubling reaches 32, and slow start ends there.
    w.observe(&obs(0.44, 22, true), None);
    assert_eq!((w.limit(None), w.slow_start, w.slow_start_threshold), (32, false, None));
}

#[test]
fn a_window_at_its_ceiling_without_room_names_the_memory() {
    // At a ceiling of 12 with no room for one more, a higher ceiling would
    // not let it grow: the memory is what is named. With room, the ceiling.
    let at = |kv: f64| {
        let mut w = primed(Some(12));
        w.window = 12.0;
        w.observe(&obs(kv, 12, true), Some(12));
        w.state()
    };
    assert_eq!(at(0.85), AdaptiveState::MemoryBound);
    assert_eq!(at(0.5), AdaptiveState::AtCeiling);
}

#[test]
fn with_data_parallel_ranks_the_room_is_the_fullest_ranks() {
    // Four running over two ranks, the fuller at 0.5: two a rank, 0.25
    // each, and 0.4 of room on the fuller — one more, since a new request
    // may land there. Read as one rank, the same gauges would admit three.
    let mut w = primed(None);
    w.observe(&Observation { ranks: 2, ..obs(0.5, 4, true) }, None);
    assert_eq!(w.limit(None), 5);
    let mut one = primed(None);
    one.observe(&obs(0.5, 4, true), None);
    assert_eq!(one.limit(None), 7);
}

#[test]
fn what_one_request_holds_is_measured_since_the_window_last_grew() {
    // Light requests before the raise (0.05 each), heavier since (0.1,
    // then 0.0815): the 0.085 of room left fits one more at the mean of
    // every reading (0.0825) and at the last reading alone, none at the
    // mean since the raise (0.0897) — which is what counts.
    let mut w = pressed_with(0.2, 4);
    assert_eq!(w.limit(None), 8);
    w.observe(&obs(0.8, 8, false), None);
    w.observe(&Observation { running: Some(10), ..obs(0.815, 8, true) }, None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::MemoryBound));
}

#[test]
fn what_one_request_holds_is_measured_afresh_after_a_cut() {
    // Heavy requests (0.1 each) until a preemption cuts the window, then
    // light ones (0.02 each): the room is read at the light ones' size,
    // not averaged with the heavy ones the cut answered.
    let mut w = primed(None);
    w.window = 16.0;
    for _ in 0..3 {
        w.observe(&obs(0.8, 8, false), None);
    }
    w.observe(&with_preemptions(obs(0.8, 8, false), 1.0), None);
    assert_eq!(w.state(), AdaptiveState::BackingOff);
    let light = Observation { running: Some(25), ..with_preemptions(obs(0.5, 4, false), 1.0) };
    w.observe(&light, None);
    assert_eq!(w.fit(&light), Some(20.0));
}

#[test]
fn a_shift_to_longer_requests_is_read_before_the_mean_follows() {
    // Since the raise, light requests (0.025 each), then six holding 0.6:
    // 0.1 each now, against a mean of 0.045. The 0.3 of room is three
    // more at what they hold now — not six at the mean.
    let mut w = pressed_with(0.2, 4);
    assert_eq!(w.limit(None), 8);
    w.observe(&obs(0.2, 8, false), None);
    w.observe(&obs(0.2, 8, false), None);
    w.observe(&Observation { running: Some(6), ..obs(0.6, 8, true) }, None);
    assert_eq!(w.limit(None), 11);
}

#[test]
fn a_full_cache_backs_off_on_both_sides_of_the_ceiling() {
    let mut below = primed(None);
    below.observe(&obs(KV_CEILING - 0.01, 4, false), None);
    assert_eq!(below.state(), AdaptiveState::Steady);
    let mut at = primed(None);
    at.observe(&obs(KV_CEILING, 4, false), None);
    assert_eq!((at.limit(None), at.state()), (2, AdaptiveState::BackingOff));
}

#[test]
fn a_back_off_halves_what_is_in_flight_not_an_unused_window() {
    let mut w = wide_open();
    w.observe(&with_preemptions(obs(0.6, 10, false), 3.0), None);
    assert_eq!(w.limit(None), 5);
}

/// A window of 128 with nothing yet learned of the workload, so the next
/// reading's cut is the only thing that moves it.
fn wide_open() -> AdaptiveWindow {
    let mut w = primed(None);
    for _ in 0..5 {
        w.observe(&light(obs(0.1, 4, true)), None);
    }
    assert_eq!(w.limit(None), 128);
    w
}

#[test]
fn a_full_cache_alone_halves_what_is_in_flight() {
    let mut w = wide_open();
    w.observe(&obs(0.99, 20, false), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::BackingOff));
    assert_eq!(w.decisions().cut_kv_full, 1);
}

#[test]
fn a_full_cache_with_one_request_out_keeps_one() {
    let mut w = wide_open();
    w.observe(&obs(0.99, 1, false), None);
    assert_eq!((w.window, w.state()), (MIN_WINDOW, AdaptiveState::BackingOff));
    // A cut that cannot lower the window is no cut: the count stays at the
    // one that did.
    for _ in 0..3 {
        w.observe(&obs(0.99, 1, false), None);
        assert_eq!((w.window, w.state()), (MIN_WINDOW, AdaptiveState::BackingOff));
    }
    assert_eq!(w.decisions().cut_kv_full, 1);
}

#[test]
fn a_full_cache_under_a_window_already_below_half_cuts_nothing() {
    // A window of 9 with 20 in flight: half the flight, 10, is no cut, and
    // a real one is not held behind it once the flight drains.
    let mut w = wide_open();
    w.window = 9.0;
    w.observe(&obs(0.98, 20, false), None);
    assert_eq!((w.limit(None), w.decisions().cut_kv_full), (9, 0));
    w.observe(&obs(0.99, 16, false), None);
    assert_eq!((w.limit(None), w.decisions().cut_kv_full), (8, 1));
}

#[test]
fn a_full_cache_that_preempted_is_cut_by_half() {
    let mut w = wide_open();
    w.observe(&with_preemptions(obs(0.99, 20, false), 1.0), None);
    assert_eq!(w.limit(None), 10);
    assert_eq!(w.decisions().cut_preemption, 1);
}

#[test]
fn a_counter_that_fell_is_a_restart_not_a_preemption() {
    let mut w = primed(None);
    w.observe(&with_preemptions(obs(0.1, 4, true), 50.0), None);
    assert_eq!(w.state(), AdaptiveState::BackingOff);
    let before = w.limit(None);
    w.observe(&with_preemptions(obs(0.1, 2, true), 0.0), None);
    assert_eq!(w.state(), AdaptiveState::Probing);
    assert!(w.limit(None) > before);
}

#[test]
fn an_engine_queue_with_memory_to_spare_holds_the_window() {
    let mut w = primed(None);
    let queued = |running| Observation { waiting: 5, running: Some(running), ..obs(0.3, 40, true) };
    for _ in 0..4 {
        w.observe(&light(obs(0.1, 4, true)), None);
    }
    w.observe(&queued(32), None);
    assert_eq!(w.state(), AdaptiveState::Probing, "one queued reading is an arrival, not a queue held");
    // 4 → 64 on light readings; then forty in flight, five of them waiting
    // in the engine, and room for 64 more at 0.3 over 32 running: 99.
    assert_eq!(w.limit(None), 99);
    w.observe(&queued(32), None);
    assert_eq!(w.state(), AdaptiveState::EngineQueueing);
    assert_eq!(w.limit(None), 99, "neither grown nor cut");
}

#[test]
fn an_engine_queue_is_named_while_the_running_count_moves() {
    let mut w = primed(None);
    w.observe(&Observation { waiting: 5, running: Some(30), ..obs(0.3, 40, true) }, None);
    w.observe(&Observation { waiting: 5, running: Some(32), ..obs(0.3, 40, true) }, None);
    assert_eq!(w.state(), AdaptiveState::EngineQueueing);
}

#[test]
fn an_engine_queue_at_the_kv_target_is_memory_not_a_batch_cap() {
    let mut w = primed(None);
    let full = Observation { waiting: 5, running: Some(32), ..obs(KV_TARGET, 40, true) };
    w.observe(&full, None);
    w.observe(&full, None);
    assert_eq!(w.state(), AdaptiveState::MemoryBound);
}

#[test]
fn the_ceiling_bounds_the_window_and_a_lowered_one_applies_at_once() {
    let mut w = primed(Some(10));
    for _ in 0..6 {
        w.observe(&obs(0.1, 10, true), Some(10));
    }
    assert_eq!(w.limit(Some(10)), 10);
    assert_eq!(w.limit(Some(3)), 3, "the limit reads the ceiling as it is now");
}

#[test]
fn a_first_reading_starts_from_what_is_already_in_flight() {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&obs(0.95, 200, false), None);
    assert_eq!((w.limit(None), w.state()), (200, AdaptiveState::Starting));
    // Within the ceiling all the same.
    let mut capped = AdaptiveWindow::new(Some(50));
    capped.observe(&obs(0.95, 200, false), Some(50));
    assert_eq!(capped.limit(Some(50)), 50);
}

#[test]
fn a_lasting_signal_does_not_compound_the_cut() {
    let mut w = wide_open();
    // The cache stays full for several readings while 60 are still out.
    for _ in 0..6 {
        w.observe(&obs(0.98, 60, false), None);
        assert_eq!((w.limit(None), w.state()), (30, AdaptiveState::BackingOff));
    }
}

#[test]
fn a_cut_waits_for_the_flight_to_drain_before_the_next() {
    let mut w = wide_open();
    w.observe(&obs(0.98, 60, false), None);
    assert_eq!(w.limit(None), 30);
    // The cache stays full while the work above the window finishes.
    for in_flight in [50, 40, 31] {
        w.observe(&obs(0.98, in_flight, false), None);
        assert_eq!((w.limit(None), w.state()), (30, AdaptiveState::BackingOff), "{in_flight} in flight");
    }
    // Drained to the window and still full: the window is too large.
    w.observe(&obs(0.98, 30, false), None);
    assert_eq!(w.limit(None), 15);
}

#[test]
fn a_window_at_its_ceiling_says_so_instead_of_probing() {
    let mut w = primed(Some(8));
    w.observe(&obs(0.1, 4, true), Some(8));
    assert_eq!((w.limit(Some(8)), w.state()), (8, AdaptiveState::Probing));
    w.observe(&obs(0.1, 8, true), Some(8));
    assert_eq!((w.limit(Some(8)), w.state()), (8, AdaptiveState::AtCeiling));
}

#[test]
fn a_reading_without_the_kv_gauge_moves_and_teaches_nothing() {
    let mut w = AdaptiveWindow::new(None);
    let blind = |in_flight, preemptions| Observation {
        kv_usage: None,
        ..with_preemptions(obs(0.0, in_flight, true), preemptions)
    };
    w.observe(&blind(10, 0.0), None);
    w.observe(&blind(10, 5.0), None);
    assert!(!w.steerable() && w.blind());
    assert_eq!((w.limit(None), w.state()), (4, AdaptiveState::NoReading));
    assert_eq!(w.unheard_limit(None), None, "nothing was learned");
    // The gauge comes back with 100 out: a first reading, seeded from it.
    w.observe(&obs(0.5, 100, false), None);
    assert!(w.steerable());
    assert_eq!((w.limit(None), w.state()), (100, AdaptiveState::Starting));
    // A steered window losing the gauge compares nothing across the gap.
    w.observe(&blind(100, 0.0), None);
    w.observe(&with_preemptions(obs(0.5, 100, false), 50.0), None);
    assert_eq!((w.limit(None), w.state()), (100, AdaptiveState::Starting));
}

#[test]
fn a_first_reading_below_the_starting_guess_teaches_nothing() {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&obs(0.1, 3, false), None);
    assert_eq!(w.unheard_limit(None), None);
    let mut w = AdaptiveWindow::new(None);
    w.observe(&obs(0.1, INITIAL_WINDOW as u32, false), None);
    assert_eq!(w.unheard_limit(None), None, "exactly the starting guess teaches nothing either");
    let mut w = AdaptiveWindow::new(None);
    w.observe(&obs(0.1, 5, false), None);
    assert_eq!(w.unheard_limit(None), Some(5));
}

#[test]
fn a_first_reading_on_a_full_cache_only_seeds() {
    let mut w = AdaptiveWindow::new(None);
    assert!(!w.steerable());
    w.observe(&with_preemptions(obs(0.98, 40, false), 3.0), None);
    assert_eq!((w.limit(None), w.state()), (40, AdaptiveState::Starting));
    assert!(w.steerable());
    assert_eq!(w.unheard_limit(None), Some(40), "work found in flight is learned");
    // The next reading acts on it.
    w.observe(&with_preemptions(obs(0.98, 40, false), 3.0), None);
    assert_eq!((w.limit(None), w.state()), (20, AdaptiveState::BackingOff));
}

#[test]
fn a_resumed_window_compares_with_nothing_and_starts_from_its_flight() {
    let mut w = primed(None);
    w.observe(&with_preemptions(obs(0.5, 4, false), 0.0), None);
    w.resume();
    // A counter that rose across the silence is not a preemption now.
    w.observe(&with_preemptions(obs(0.5, 30, false), 99.0), None);
    assert_eq!((w.limit(None), w.state()), (30, AdaptiveState::Starting));
}

#[test]
fn an_unheard_engine_takes_the_ceiling_else_what_was_learned_else_nothing() {
    let mut w = AdaptiveWindow::new(None);
    assert_eq!(w.unheard_limit(Some(9)), Some(9));
    assert_eq!(w.unheard_limit(None), None, "a starting guess is not a limit");
    w.observe(&obs(0.1, 0, false), None);
    assert_eq!(w.unheard_limit(None), None, "an idle first reading teaches nothing");
    w.observe(&obs(0.1, 1, false), None);
    assert_eq!((w.state(), w.unheard_limit(None)), (AdaptiveState::Steady, None), "nor does a step that moved nothing");
    w.observe(&obs(0.1, 4, true), None);
    assert_eq!(w.unheard_limit(None), Some(8));
    assert_eq!(w.unheard_limit(Some(3)), Some(3), "within the ceiling");
    assert_eq!(w.unheard_limit(Some(64)), Some(8), "never the ceiling above what was learned");
}

#[test]
fn a_ceiling_clamp_teaches_nothing() {
    let mut w = primed(None);
    w.observe(&obs(0.1, 1, false), Some(2));
    assert_eq!(w.limit(Some(2)), 2);
    assert_eq!(w.unheard_limit(None), None, "the clamp was the operator's, not the engine's");
}

#[test]
fn a_ceiling_above_the_default_maximum_is_the_operators() {
    let mut w = primed(Some(2000));
    for _ in 0..10 {
        w.observe(&light(obs(0.1, 4, true)), Some(2000));
    }
    assert!(w.limit(Some(2000)) > 1024);
}

#[test]
fn a_replica_with_nothing_in_flight_cuts_nothing_for_someone_elses_pressure() {
    let mut w = primed(None);
    for _ in 0..3 {
        w.observe(&obs(0.1, 4, true), None);
    }
    let before = w.limit(None);
    w.observe(&with_preemptions(obs(0.99, 0, false), 5.0), None);
    assert_eq!((w.limit(None), w.state()), (before, AdaptiveState::Steady));
    let queued = Observation { waiting: 3, running: Some(20), ..obs(0.3, 0, false) };
    w.observe(&queued, None);
    w.observe(&queued, None);
    assert_eq!(w.state(), AdaptiveState::EngineQueueing, "the queue is still named");
    assert_eq!(w.limit(None), before);
    // With something in flight, an engine queue still cuts nothing: it
    // may be someone else's traffic keeping it full.
    w.observe(&Observation { in_flight: 10, ..queued }, None);
    assert_eq!(w.limit(None), before);
}

fn close(a: Option<f64>, b: f64) -> bool {
    a.is_some_and(|a| (a - b).abs() < 1e-9)
}

#[test]
fn a_queue_that_drained_is_not_a_batch_cap() {
    let mut w = primed(None);
    w.observe(&Observation { waiting: 5, running: Some(30), ..obs(0.3, 30, true) }, None);
    w.observe(&Observation { waiting: 0, running: Some(30), ..obs(0.3, 30, true) }, None);
    assert_eq!(w.state(), AdaptiveState::Probing);
}

#[test]
fn every_state_reads_back_as_itself_from_storage() {
    for state in [
        AdaptiveState::Steady,
        AdaptiveState::Starting,
        AdaptiveState::LatencyBound,
        AdaptiveState::Probing,
        AdaptiveState::MemoryBound,
        AdaptiveState::AtCeiling,
        AdaptiveState::EngineQueueing,
        AdaptiveState::BackingOff,
        AdaptiveState::NoReading,
        AdaptiveState::Unknown,
    ] {
        assert_eq!(AdaptiveState::from_stored(state.as_str()), state);
    }
    assert_eq!(AdaptiveState::from_stored("draining"), AdaptiveState::Unknown);
}

#[test]
fn a_memory_bound_replica_outranks_one_at_its_ceiling() {
    // Folded over replicas sharing an engine, the memory is what to show:
    // shown "at ceiling", an operator raises a ceiling that only lets the
    // window overshoot memory.
    assert!(AdaptiveState::MemoryBound.pressure() > AdaptiveState::AtCeiling.pressure());
}

#[test]
fn a_report_missing_a_decision_kind_reads_it_as_none() {
    let read: AdaptiveDecisions = serde_json::from_str(r#"{"grew":3,"cut_kv_full":1}"#).expect("readable");
    assert_eq!(read, AdaptiveDecisions { grew: 3, cut_kv_full: 1, ..AdaptiveDecisions::default() });
    // A gateway that does not count idle restarts reports none.
    assert_eq!(read.idle_restarts, 0);
}

#[test]
fn a_report_carrying_a_decision_kind_this_build_does_not_know_still_reads() {
    // The edge's outbox resends a record as it was stored: one written by
    // an older process must not stall it.
    let read: AdaptiveDecisions = serde_json::from_str(r#"{"grew":3,"cut_prefix":2}"#).expect("readable");
    assert_eq!(read, AdaptiveDecisions { grew: 3, ..AdaptiveDecisions::default() });
}

#[test]
fn a_state_from_a_newer_gateway_reads_as_unknown_not_as_a_failure() {
    let read: AdaptiveState = serde_json::from_str("\"draining\"").expect("readable");
    assert_eq!(read, AdaptiveState::Unknown);
    for state in [AdaptiveState::Steady, AdaptiveState::BackingOff, AdaptiveState::NoReading] {
        let wire = serde_json::to_string(&state).expect("serialises");
        assert_eq!(wire, format!("\"{}\"", state.as_str()));
    }
    assert!(AdaptiveState::NoReading.pressure() > AdaptiveState::BackingOff.pressure());
    assert!(AdaptiveState::Unknown.pressure() < AdaptiveState::Steady.pressure());
}

fn at(o: Observation, at: Instant) -> Observation {
    Observation { at, ..o }
}

fn with_ttft(o: Observation, count: f64, sum: f64) -> Observation {
    Observation { counters: EngineCounters { ttft_count: Some(count), ttft_sum: Some(sum), ..o.counters }, ..o }
}

/// A window grown to 64 by limited readings at `t0`.
fn grown_to_64(t0: Instant) -> AdaptiveWindow {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&at(obs(0.1, 0, false), t0), None);
    for in_flight in [4, 8, 16, 32] {
        w.observe(&at(obs(0.1, in_flight, true), t0), None);
    }
    assert_eq!(w.limit(None), 64);
    w
}

#[test]
fn a_window_nothing_used_for_the_idle_spell_restarts_from_the_starting_guess() {
    let t0 = Instant::now();
    let mut w = grown_to_64(t0);
    let idle = |s: u64, ms: u64| at(obs(0.1, 0, false), t0 + Duration::from_secs(s) + Duration::from_millis(ms));
    w.observe(&idle(1, 0), None);
    w.observe(&idle(1 + IDLE_RESTART.as_secs() - 1, 999), None);
    assert_eq!(w.limit(None), 64, "one millisecond short of the idle spell");
    assert_eq!(w.decisions().idle_restarts, 0, "no restart short of the spell");
    w.observe(&idle(1 + IDLE_RESTART.as_secs(), 0), None);
    assert_eq!((w.limit(None), w.state()), (INITIAL_WINDOW as u32, AdaptiveState::Steady));
    // Counted, and as no cut: an idle window says nothing about the engine.
    let d = w.decisions();
    assert_eq!((d.idle_restarts, d.cut_preemption, d.cut_kv_full, d.stepped_down), (1, 0, 0, 0));
    // Unheard, the restarted window is the limit: a burst whose engine goes
    // quiet must not go out at the size the restart took back.
    assert_eq!(w.unheard_limit(None), Some(INITIAL_WINDOW as u32));
    // The restart is once per spell: a later idle reading of the same spell
    // leaves the window and where slow start ends alone.
    w.observe(&idle(3 + IDLE_RESTART.as_secs(), 0), None);
    assert_eq!(w.limit(None), INITIAL_WINDOW as u32);
    assert_eq!(w.decisions().idle_restarts, 1, "one restart per spell");
    // Slow start again, up to the window it restarted from, then additive.
    let burst = |s: u64, in_flight| at(obs(0.1, in_flight, true), t0 + Duration::from_secs(120 + s));
    for (s, expect) in [(0, 8), (2, 16), (4, 32), (6, 64), (8, 66)] {
        w.observe(&burst(s, expect / 2), None);
        assert_eq!((w.limit(None), w.state()), (expect, AdaptiveState::Probing), "at +{s}s");
    }
}

#[test]
fn a_window_that_never_learned_restarts_into_a_full_slow_start() {
    // Created at the guess, idle from the start (the poller reads it
    // before any request): its restart sets no threshold, so the first
    // burst doubles it as it would a new window's.
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&at(obs(0.1, 0, false), t0), None);
    w.observe(&at(obs(0.1, 0, false), t0 + Duration::from_secs(1)), None);
    w.observe(&at(obs(0.1, 0, false), t0 + Duration::from_secs(1) + IDLE_RESTART), None);
    for expect in [8, 16, 32, 64] {
        w.observe(&at(obs(0.1, expect / 2, true), t0 + Duration::from_secs(60)), None);
        assert_eq!(w.limit(None), expect, "slow start");
    }
}

#[test]
fn a_window_cut_below_the_guess_restarts_where_it_is() {
    // Cut to 3 by an overload, then idle: a restart never RAISES a window,
    // and the cut window is its own threshold, so it grows additively as
    // it did before the spell — not by doubling, which would flood the
    // engine that just showed it cannot take more.
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&at(obs(0.1, 4, false), t0), None);
    w.observe(&at(with_preemptions(obs(0.6, 6, false), 1.0), t0), None);
    assert_eq!(w.limit(None), 3);
    w.observe(&at(obs(0.1, 0, false), t0 + Duration::from_secs(1)), None);
    w.observe(&at(obs(0.1, 0, false), t0 + Duration::from_secs(1) + IDLE_RESTART), None);
    assert_eq!(w.limit(None), 3);
    let mut in_flight = 3;
    for expect in [5, 7, 9, 11] {
        w.observe(&at(obs(0.1, in_flight, true), t0 + Duration::from_secs(60)), None);
        assert_eq!(w.limit(None), expect, "additive from the cut window");
        in_flight = expect;
    }
}

#[test]
fn carried_pressure_ends_with_the_work_that_made_it() {
    // Pressed at a reading whose step still waits for its round trip, then
    // traffic stops: an idle reading carries nothing, so the window does
    // not grow with nothing pressing it — nor double right after a restart.
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.1, 4, true), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.2, 8, true), t0 + Duration::from_secs(2)), 101.0, 510.0), None);
    assert_eq!(w.limit(None), 8, "pressure kept for the round trip");
    w.observe(&with_ttft(at(obs(0.2, 0, false), t0 + Duration::from_secs(10)), 102.0, 520.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::Steady), "paced, but nothing is out any more");
    // Idle through the spell: the restart is not followed by a doubling.
    w.observe(&with_ttft(at(obs(0.2, 0, false), t0 + Duration::from_secs(41)), 102.0, 520.0), None);
    assert_eq!((w.limit(None), w.state()), (INITIAL_WINDOW as u32, AdaptiveState::Steady));
}

#[test]
fn pressure_waits_out_the_round_trip_instead_of_being_lost() {
    // Pressed at a reading whose step still waits for its round trip; by
    // the paced reading the queue has gone (the request spilled elsewhere,
    // or gave up). The pressure counts there all the same.
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.1, 4, true), t0), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 8);
    w.observe(&with_ttft(at(obs(0.2, 8, true), t0 + Duration::from_secs(2)), 101.0, 510.0), None);
    assert_eq!(w.limit(None), 8, "pressed, but 2 s is short of a 10 s round trip");
    w.observe(&with_ttft(at(obs(0.2, 8, false), t0 + Duration::from_secs(10)), 102.0, 520.0), None);
    assert_eq!((w.limit(None), w.state()), (16, AdaptiveState::Probing));
    // Used once: the next unpressed reading grows nothing.
    w.observe(&with_ttft(at(obs(0.2, 8, false), t0 + Duration::from_secs(30)), 104.0, 540.0), None);
    assert_eq!((w.limit(None), w.state()), (16, AdaptiveState::Steady));
}

#[test]
fn work_in_flight_keeps_the_window_however_long_it_lasts() {
    let t0 = Instant::now();
    let mut w = grown_to_64(t0);
    for minute in 1..=10 {
        w.observe(&at(obs(0.1, 1, false), t0 + Duration::from_secs(60 * minute)), None);
    }
    assert_eq!(w.limit(None), 64);
    // One busy reading starts the idle spell over.
    let t1 = t0 + Duration::from_secs(700);
    w.observe(&at(obs(0.1, 0, false), t1), None);
    w.observe(&at(obs(0.1, 1, false), t1 + Duration::from_secs(20)), None);
    w.observe(&at(obs(0.1, 0, false), t1 + Duration::from_secs(21)), None);
    w.observe(&at(obs(0.1, 0, false), t1 + Duration::from_secs(21) + IDLE_RESTART - Duration::from_millis(1)), None);
    assert_eq!(w.limit(None), 64, "the spell counts from the last busy reading");
    w.observe(&at(obs(0.1, 0, false), t1 + Duration::from_secs(21) + IDLE_RESTART), None);
    assert_eq!(w.limit(None), INITIAL_WINDOW as u32);
}

#[test]
fn growth_waits_for_the_engines_round_trip() {
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t0), 100.0, 500.0), None);
    // The first growth of a busy period is not held back.
    w.observe(&with_ttft(at(obs(0.1, 4, true), t0), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 8);
    // Five first tokens since, averaging 10 s: no growth before 10 s.
    let after = |ms: u64| t0 + Duration::from_millis(ms);
    w.observe(&with_ttft(at(obs(0.2, 8, true), after(9_999)), 105.0, 550.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::Probing), "a millisecond short of the round trip");
    w.observe(&with_ttft(at(obs(0.2, 8, true), after(10_000)), 105.0, 550.0), None);
    assert_eq!(w.limit(None), 16, "one round trip on");
}

#[test]
fn growth_waits_for_a_first_token_at_most_the_longest_pace() {
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.1, 4, true), t0), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 8);
    // Nothing has reached its first token since that growth.
    w.observe(&with_ttft(at(obs(0.2, 8, true), t0 + PACE_MAX - Duration::from_millis(1)), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 8, "nothing admitted has shown up yet");
    w.observe(&with_ttft(at(obs(0.2, 8, true), t0 + PACE_MAX), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 16, "the longest pace ends the wait");
}

#[test]
fn a_restarted_first_token_counter_paces_nothing() {
    let t0 = Instant::now();
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.1, 4, true), t0), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.2, 8, true), t0 + Duration::from_secs(1)), 3.0, 1.0), None);
    assert_eq!(w.limit(None), 16);
}

#[test]
fn a_burst_after_idle_restarts_paces_and_cuts_without_compounding() {
    let t0 = Instant::now();
    let mut w = grown_to_64(t0);
    let t = |s: u64| t0 + Duration::from_secs(s);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t(1)), 100.0, 500.0), None);
    w.observe(&with_ttft(at(obs(0.1, 0, false), t(31)), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 4, "restarted");
    // The burst: 4 out, pressed. The first growth goes at once.
    w.observe(&with_ttft(at(obs(0.2, 4, true), t(60)), 100.0, 500.0), None);
    assert_eq!(w.limit(None), 8);
    // Two first tokens at 5 s each: 2 s is too soon, 6 s is not.
    w.observe(&with_ttft(at(light(obs(0.4, 8, true)), t(62)), 102.0, 510.0), None);
    assert_eq!(w.limit(None), 8);
    w.observe(&with_ttft(at(light(obs(0.5, 8, true)), t(66)), 104.0, 520.0), None);
    assert_eq!(w.limit(None), 16);
    // The cache fills as the answers grow: one cut, then none until the
    // flight has drained to it.
    w.observe(&with_ttft(at(obs(0.98, 16, false), t(68)), 110.0, 550.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::BackingOff));
    w.observe(&with_ttft(at(obs(0.98, 12, false), t(70)), 112.0, 560.0), None);
    assert_eq!(w.limit(None), 8, "the cut has not taken effect yet");
    w.observe(&with_ttft(at(obs(0.98, 8, false), t(72)), 114.0, 570.0), None);
    assert_eq!(w.limit(None), 4, "drained to the window and still full");
}


fn arbitrary_observation() -> impl Strategy<Value = Observation> {
    (
        0u32..64,
        proptest::option::of(0u32..512),
        proptest::option::of(0.0f64..=1.0),
        proptest::option::of(0.0f64..1e6),
        0u32..2048,
        any::<bool>(),
        proptest::option::of((0.0f64..1e7, 0.0f64..1e7)),
        proptest::option::of((0.0f64..1e5, 0.0f64..1e6)),
        proptest::option::of((0.0f64..1e3, 0.0f64..1e6, proptest::collection::vec((0.0f64..0.3, 0.0f64..1e4), 0..4))),
        proptest::option::of((0.0f64..1e7, 0.0f64..1e7)),
    )
        .prop_map(|(waiting, running, kv_usage, preemptions, in_flight, limited, prefix, ttft, itl, tokens)| Observation {
            waiting,
            running,
            kv_usage,
            counters: EngineCounters {
                preemptions,
                prefix_queries: prefix.map(|(q, _)| q),
                prefix_hits: prefix.map(|(_, h)| h),
                ttft_count: ttft.map(|(c, _)| c),
                ttft_sum: ttft.map(|(_, s)| s),
                itl_sum: itl.as_ref().map(|(s, _, _)| *s),
                itl_count: itl.as_ref().map(|(_, c, _)| *c),
                itl_gaps: itl.as_ref().map(|(_, _, batches)| {
                    let mut h = test_gaps();
                    for (seconds, n) in batches {
                        h.record(*seconds, *n);
                    }
                    h
                }),
                finished_prompt_tokens: tokens.map(|(p, _)| p),
                finished_generation_tokens: tokens.map(|(_, a)| a),
                ..EngineCounters::default()
            },
            in_flight,
            limited,
            ranks: 1,
            at: Instant::now(),
        })
}

fn arbitrary_target() -> impl Strategy<Value = ItlTarget> {
    prop_oneof![Just(ItlTarget::Auto), Just(ItlTarget::Off), (0u32..500).prop_map(|ms| ItlTarget::Fixed { ms })]
}

/// Readings an arbitrary gap apart (up to a minute, so idle restarts and
/// paced growth both happen), in order.
fn timed_readings(len: std::ops::Range<usize>) -> impl Strategy<Value = Vec<Observation>> {
    proptest::collection::vec((arbitrary_observation(), 0u64..60_000), len).prop_map(|readings| {
        let mut t = Instant::now();
        readings
            .into_iter()
            .map(|(o, gap_ms)| {
                t += Duration::from_millis(gap_ms);
                Observation { at: t, ..o }
            })
            .collect()
    })
}

// ── A synthetic engine ─────────────────────────────────────────────

/// A synthetic engine read every two seconds: it generates `g(in flight)`
/// tokens per second, each `itl(in flight)` seconds after the one before,
/// and gives one first token per second, each taking `t(in flight)`
/// seconds. Whatever the window admits is in flight, each request holding
/// `per_request` of the KV cache.
struct Engine {
    at: Instant,
    generation: f64,
    ttft_sum: f64,
    ttft_count: f64,
    itl_sum: f64,
    gaps: GapHistogram,
    per_request: f64,
    itl: fn(u32) -> f64,
    /// Each reading one request of this many prompt and answer tokens
    /// finishes; `None` publishes no per-request counts.
    finishing: Option<(f64, f64)>,
    finished: (f64, f64),
}

impl Engine {
    fn new() -> Self {
        Self {
            at: Instant::now(),
            generation: 0.0,
            ttft_sum: 0.0,
            ttft_count: 0.0,
            itl_sum: 0.0,
            gaps: test_gaps(),
            per_request: 0.02,
            itl: |_| 0.03,
            finishing: None,
            finished: (0.0, 0.0),
        }
    }

    fn reading(&mut self, in_flight: u32, limited: bool, g: &dyn Fn(u32) -> f64, t: &dyn Fn(u32) -> f64) -> Observation {
        self.at += Duration::from_secs(2);
        let generated = g(in_flight) * 2.0;
        self.generation += generated;
        self.itl_sum += generated * (self.itl)(in_flight);
        record_gaps(&mut self.gaps, (self.itl)(in_flight), generated);
        self.ttft_count += 2.0;
        self.ttft_sum += t(in_flight) * 2.0;
        if let Some((prompt, answer)) = self.finishing {
            self.finished = (self.finished.0 + prompt, self.finished.1 + answer);
        }
        Observation {
            waiting: 0,
            running: Some(in_flight),
            kv_usage: Some((self.per_request * f64::from(in_flight)).min(1.0)),
            counters: EngineCounters {
                preemptions: Some(0.0),
                generation_tokens: Some(self.generation),
                finished_prompt_tokens: self.finishing.map(|_| self.finished.0),
                finished_generation_tokens: self.finishing.map(|_| self.finished.1),
                ttft_sum: Some(self.ttft_sum),
                ttft_count: Some(self.ttft_count),
                itl_sum: Some(self.itl_sum),
                itl_count: Some(self.generation),
                itl_gaps: Some(self.gaps),
                ..EngineCounters::default()
            },
            in_flight,
            limited,
            ranks: 1,
            at: self.at,
        }
    }
}

#[test]
fn the_window_counts_its_growth_and_its_back_offs_by_cause() {
    let mut w = primed(None);
    w.observe(&obs(0.2, 4, true), None);
    assert_eq!(w.decisions().grew, 1);
    w.observe(&with_preemptions(obs(0.5, 8, true), 1.0), None);
    w.observe(&obs(0.98, 2, true), None);
    let d = w.decisions();
    assert_eq!((d.grew, d.cut_preemption, d.cut_kv_full), (1, 1, 1), "{d:?}");
}

// ── End size ──────────────────────────────────────────────────────────

/// The reading with the engine's finished requests having counted
/// `prompt` and `answer` tokens so far.
fn with_tokens(o: Observation, prompt: f64, answer: f64) -> Observation {
    Observation {
        counters: EngineCounters {
            finished_prompt_tokens: Some(prompt),
            finished_generation_tokens: Some(answer),
            ..o.counters
        },
        ..o
    }
}

/// A primed window whose engine finished requests of `prompt` and `answer`
/// tokens between two readings, then four running requests holding 0.1 each by
/// the gauge (0.4 in all): the limit and state after that pressed reading.
fn pressed_with_mix(prompt: f64, answer: f64) -> (u32, AdaptiveState) {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_tokens(obs(0.1, 0, false), 0.0, 0.0), None);
    w.observe(&with_tokens(obs(0.4, 4, true), prompt, answer), None);
    (w.limit(None), w.state())
}

#[test]
fn a_raise_counts_each_request_at_its_end_size_on_both_sides() {
    // By the gauge alone five more fit, and slow start doubles to 8; an
    // engine that counted only prompt tokens says the same — a request
    // holding its whole prompt grows no further.
    assert_eq!(pressed_with_mix(0.0, 0.0), (8, AdaptiveState::Probing), "no token counted");
    assert_eq!(pressed_with_mix(1_000.0, 0.0), (8, AdaptiveState::Probing), "all prompt");
    // As many answer as prompt tokens: a request ends at 4/3 of the
    // average, 0.133 each; the four commit 0.533, and the rest fits two.
    assert_eq!(pressed_with_mix(1_000.0, 1_000.0), (6, AdaptiveState::Probing), "half and half");
    // The edge is a growth of 1.8 — eight answer tokens to one prompt:
    // just under it one more fits, just over it none.
    assert_eq!(pressed_with_mix(1_000.0, 7_900.0), (5, AdaptiveState::Probing), "room for one");
    assert_eq!(pressed_with_mix(1_000.0, 8_100.0), (4, AdaptiveState::MemoryBound), "room for none");
    // All answer: twice the average, 0.2 each, 0.8 committed.
    assert_eq!(pressed_with_mix(0.0, 1_000.0), (4, AdaptiveState::MemoryBound), "all answer");
}

#[test]
fn the_end_size_is_not_diluted_by_requests_still_in_their_prefill() {
    // Nine running at 0.093 each over the run, on prompts alone (a growth
    // of one). A preemption cuts the window, and the next reading is
    // taken just after admissions: eight running at 0.624, 0.078 each —
    // requests still filling their prompts. The end size is the run's
    // 0.093: eight commit 0.744, and one more fits. Without finished requests
    // (the positive control) there is no end size, and the gauge as it
    // stands fits three.
    for (counted, expected) in [(true, 1.0), (false, 3.0)] {
        let mut w = AdaptiveWindow::new(None);
        let mut prompt = 0.0;
        let mut reading = |o: Observation| {
            prompt += 10_000.0;
            if counted { with_tokens(o, prompt, 0.0) } else { o }
        };
        for _ in 0..10 {
            w.observe(&reading(obs(0.837, 9, false)), None);
        }
        w.observe(&reading(with_preemptions(obs(0.837, 9, false), 1.0)), None);
        assert_eq!(w.state(), AdaptiveState::BackingOff);
        assert!(close(w.workload.held(), 0.093), "{:?}", w.workload.held());
        let diluted = reading(Observation { running: Some(8), ..with_preemptions(obs(0.624, 8, true), 1.0) });
        assert_eq!(w.fit(&diluted), Some(expected), "token counters: {counted}");
    }
}

#[test]
fn the_growth_is_learned_from_finished_requests_only_where_their_counters_rose() {
    let mut w = AdaptiveWindow::new(None);
    // A first reading compares nothing: no interval, no mix.
    w.observe(&with_tokens(obs(0.1, 0, false), 1_000.0, 1_000.0), None);
    assert_eq!(w.growth(), None);
    // An interval in which nothing finished, or a counter missing, says
    // nothing.
    w.observe(&with_tokens(obs(0.1, 0, false), 1_000.0, 1_000.0), None);
    assert_eq!((w.growth(), w.workload.intervals), (None, 0), "nothing finished");
    w.observe(&obs(0.1, 0, false), None);
    assert_eq!(w.growth(), None, "no counters");
    w.observe(&with_tokens(obs(0.1, 0, false), 5_000.0, 5_000.0), None);
    assert_eq!(w.growth(), None, "nothing to compare with");
    // The positive control: 1 000 of each finished, a growth of 4/3.
    w.observe(&with_tokens(obs(0.1, 0, false), 6_000.0, 6_000.0), None);
    assert!(close(w.growth(), 4.0 / 3.0), "{:?}", w.growth());
    assert_eq!(w.workload.intervals, 1);
    // Readings that went stale: the rise across them is minutes of traffic
    // in one interval, and teaches nothing.
    w.resume();
    w.observe(&with_tokens(obs(0.1, 0, false), 1_006_000.0, 26_000.0), None);
    assert!(close(w.growth(), 4.0 / 3.0), "{:?}", w.growth());
    // The flow of tokens is not the mix: an engine counting prompts and
    // answer tokens as it makes them, with nothing finished, teaches
    // nothing.
    let flowing = |p: f64, a: f64| Observation {
        counters: EngineCounters { prompt_tokens: Some(p), generation_tokens: Some(a), ..with_tokens(obs(0.1, 0, false), 1_006_000.0, 26_000.0).counters },
        ..obs(0.1, 0, false)
    };
    w.observe(&flowing(0.0, 0.0), None);
    w.observe(&flowing(50_000.0, 100.0), None);
    assert!(close(w.growth(), 4.0 / 3.0), "{:?}", w.growth());
}

#[test]
fn an_engine_restart_forgets_what_the_workload_taught() {
    // Requests holding 0.08 each, half prompt and half answer; then the
    // engine's counters fall — another model behind the endpoint, perhaps.
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_tokens(obs(0.4, 5, false), 0.0, 0.0), None);
    w.observe(&with_tokens(obs(0.4, 5, false), 1_000.0, 1_000.0), None);
    assert!(w.growth().is_some() && w.workload.held().is_some());
    // The restart's reading teaches its own figure, and nothing of the mix.
    w.observe(&with_tokens(obs(0.1, 10, false), 10.0, 10.0), None);
    assert_eq!(w.growth(), None, "the mix forgotten");
    assert!(close(w.workload.held(), 0.01), "{:?}", w.workload.held());
    // A restart that outlasts the readings' freshness: the window resumes
    // as on a first reading, and the fall is still seen.
    let mut stale = AdaptiveWindow::new(None);
    stale.observe(&with_tokens(obs(0.4, 5, false), 0.0, 0.0), None);
    stale.observe(&with_tokens(obs(0.4, 5, false), 1_000.0, 1_000.0), None);
    stale.resume();
    stale.observe(&with_tokens(obs(0.1, 10, false), 10.0, 10.0), None);
    assert_eq!(stale.growth(), None, "forgotten across a stale gap");
    assert!(close(stale.workload.held(), 0.01), "{:?}", stale.workload.held());
    // An engine publishing only its answer counter: that one falling is
    // a restart too.
    let answers_only = |kv: f64, running: u32, answer: f64| Observation {
        counters: EngineCounters { finished_generation_tokens: Some(answer), ..obs(kv, running, false).counters },
        ..obs(kv, running, false)
    };
    let mut one = AdaptiveWindow::new(None);
    one.observe(&answers_only(0.4, 5, 1_000.0), None);
    one.observe(&answers_only(0.1, 10, 10.0), None);
    assert!(close(one.workload.held(), 0.01), "{:?}", one.workload.held());
    // Without a fall (the positive control) both are kept.
    let mut kept = AdaptiveWindow::new(None);
    kept.observe(&with_tokens(obs(0.4, 5, false), 0.0, 0.0), None);
    kept.observe(&with_tokens(obs(0.4, 5, false), 1_000.0, 1_000.0), None);
    kept.observe(&with_tokens(obs(0.1, 10, false), 1_000.0, 1_000.0), None);
    assert!(close(kept.growth(), 4.0 / 3.0), "{:?}", kept.growth());
    // A ratio of sums: 0.9 of KV over 20 requests across the readings.
    assert!(close(kept.workload.held(), 0.9 / 20.0), "{:?}", kept.workload.held());
}

#[test]
fn the_low_load_time_per_token_counts_only_intervals_running_one_or_two() {
    let itl = Itl::default();
    // Without a target: the figure is learned all the same.
    let reading = |running: u32, sum: f64, count: f64| itl.at(obs(0.2, running, false), sum, count);
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(2, 0.0, 0.0), None);
    // 100 tokens at 20 ms with two running at both ends.
    w.observe(&reading(2, 2.0, 100.0), None);
    // Three running at one end, then at the other: neither counts — two
    // is the most a low-load interval runs.
    w.observe(&reading(3, 10.0, 200.0), None);
    w.observe(&reading(1, 18.0, 300.0), None);
    // Nothing running at one end: no count either.
    w.observe(&reading(0, 19.0, 310.0), None);
    w.observe(&reading(1, 20.0, 320.0), None);
    // 300 tokens at 40 ms with one running at both ends.
    w.observe(&reading(1, 32.0, 620.0), None);
    // Weighted by tokens: (2 + 12) / 400 = 35 ms.
    assert!(close(w.low_load_itl(), 0.035), "{:?}", w.low_load_itl());
    // One running with requests waiting, at either end: the engine is
    // computing prompts in the same steps, so neither counts.
    let queued = |waiting: u32, sum: f64, count: f64| Observation { waiting, ..reading(1, sum, count) };
    w.observe(&queued(4, 100.0, 700.0), None);
    w.observe(&queued(0, 200.0, 800.0), None);
    w.observe(&queued(0, 201.0, 850.0), None);
    // Only the last interval, waiting none at both ends: (14 + 1) / 450.
    assert!(close(w.low_load_itl(), 15.0 / 450.0), "{:?}", w.low_load_itl());
}

#[test]
fn the_low_load_time_per_token_waits_for_enough_tokens() {
    let itl = Itl::default();
    let reading = |sum: f64, count: f64| itl.at(obs(0.2, 1, false), sum, count);
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(0.0, 0.0), None);
    w.observe(&reading(0.02 * (LOW_LOAD_MIN_TOKENS - 1.0), LOW_LOAD_MIN_TOKENS - 1.0), None);
    assert_eq!(w.low_load_itl(), None, "one token short");
    w.observe(&reading(0.02 * LOW_LOAD_MIN_TOKENS, LOW_LOAD_MIN_TOKENS), None);
    assert!(close(w.low_load_itl(), 0.02), "{:?}", w.low_load_itl());
}

#[test]
fn an_engine_restart_forgets_the_low_load_time_per_token() {
    let itl = Itl::default();
    let reading = |sum: f64, count: f64, finished: f64| {
        with_tokens(itl.at(obs(0.2, 1, false), sum, count), finished, finished)
    };
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(0.0, 0.0, 100.0), None);
    w.observe(&reading(10.0, 500.0, 200.0), None);
    assert!(w.low_load_itl().is_some());
    // The finished counters fall: another engine, perhaps another model.
    w.observe(&reading(0.1, 5.0, 10.0), None);
    assert_eq!(w.low_load_itl(), None);
    // Nor is the interval after it learned: back at the old values it was
    // a series missing from one scrape, and its rise is a lifetime.
    let mut dip = AdaptiveWindow::new(None);
    dip.observe(&reading(0.0, 0.0, 100.0), None);
    dip.observe(&reading(10.0, 500.0, 200.0), None);
    dip.observe(&reading(0.1, 5.0, 10.0), None);
    dip.observe(&reading(10.5, 510.0, 210.0), None);
    assert_eq!(dip.low_load_itl(), None, "the lifetime is not an interval");
    // A fallen time-between-tokens count is a restart too, the finished
    // counters standing still: 20 ms was learned before it, 40 ms after,
    // and only the 40 ms stands.
    for (count_after, sum_after) in [(50.0, 1.0), (50.0, 12.0)] {
        let mut fell = AdaptiveWindow::new(None);
        fell.observe(&reading(0.0, 0.0, 100.0), None);
        fell.observe(&reading(10.0, 500.0, 100.0), None);
        fell.observe(&reading(sum_after, count_after, 100.0), None);
        assert_eq!(fell.low_load_itl(), None, "forgotten at the fall to ({count_after}, {sum_after})");
        // The interval after the fall is not learned; the one after that is.
        fell.observe(&reading(sum_after + 1.0, count_after + 10.0, 100.0), None);
        fell.observe(&reading(sum_after + 9.0, count_after + 210.0, 100.0), None);
        assert!(close(fell.low_load_itl(), 0.04), "{:?}", fell.low_load_itl());
    }
    // And behind a stale gap, where the reading before it is not the
    // previous one.
    let mut stale = AdaptiveWindow::new(None);
    stale.observe(&reading(0.0, 0.0, 100.0), None);
    stale.observe(&reading(10.0, 500.0, 100.0), None);
    stale.resume();
    stale.observe(&reading(1.0, 50.0, 100.0), None);
    assert_eq!(stale.low_load_itl(), None, "forgotten across a stale gap");
    // And behind a reading that lacked the counters: their last values
    // are kept through it.
    let mut partial = AdaptiveWindow::new(None);
    partial.observe(&reading(0.0, 0.0, 100.0), None);
    partial.observe(&reading(10.0, 500.0, 100.0), None);
    partial.observe(&with_tokens(obs(0.2, 1, false), 100.0, 100.0), None);
    partial.observe(&reading(1.0, 50.0, 100.0), None);
    assert_eq!(partial.low_load_itl(), None, "forgotten behind a partial scrape");
}

#[test]
fn the_mix_is_a_mean_then_follows_a_change_of_workload_slowly() {
    // Twenty intervals of 1 000 prompt tokens: their mean. Then one of
    // 21 000 moves it a twentieth of the way — not the plain mean of 21, a
    // lifetime average that would never follow a change.
    let mut w = AdaptiveWindow::new(None);
    let (mut prompt, mut answer) = (0.0, 0.0);
    let mut interval = |w: &mut AdaptiveWindow, p: f64, a: f64| {
        prompt += p;
        answer += a;
        w.observe(&with_tokens(obs(0.1, 0, false), prompt, answer), None);
    };
    interval(&mut w, 0.0, 0.0);
    for _ in 0..20 {
        interval(&mut w, 1_000.0, 1_000.0);
    }
    assert_eq!(w.workload.tokens, Some((1_000.0, 1_000.0)));
    interval(&mut w, 21_000.0, 1_000.0);
    assert!(close(w.workload.tokens.map(|t| t.0), 2_000.0), "{:?}", w.workload.tokens);
    // Forty more at 21 000: most of the way there.
    for _ in 0..40 {
        interval(&mut w, 21_000.0, 1_000.0);
    }
    assert!(w.workload.tokens.is_some_and(|t| t.0 > 18_000.0), "{:?}", w.workload.tokens);
}

#[test]
fn without_a_running_count_this_replicas_own_requests_are_counted() {
    // Four seen running at 0.1 each, and an engine counting only answer
    // tokens (each ends at 0.2). The next reading publishes no running
    // count: this replica's own requests not waiting in the engine's queue
    // run there — four commit 0.8, and nothing fits.
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_tokens(obs(0.1, 0, false), 0.0, 0.0), None);
    w.observe(&with_tokens(obs(0.4, 4, false), 0.0, 1_000.0), None);
    assert_eq!(w.state(), AdaptiveState::Steady);
    let unpublished = |waiting| Observation { running: None, waiting, ..obs(0.4, 4, true) };
    assert_eq!(w.fit(&unpublished(0)), Some(0.0), "this replica's own four");
    // Positive control: two of the four still waiting run nowhere yet —
    // two at 0.2 commit 0.4, and two more fit.
    assert_eq!(w.fit(&unpublished(2)), Some(2.0), "two queued");
    // An engine that does publish its running count is believed: two
    // running though four are in flight here (the other two between the
    // rounds of a tool loop).
    assert_eq!(w.fit(&Observation { running: Some(2), ..obs(0.2, 4, true) }), Some(2.0));
    // With no request ever seen running, nothing says what one holds.
    let fresh = AdaptiveWindow::new(None);
    assert_eq!(fresh.fit(&unpublished(0)), None, "nothing measured");
}

#[test]
fn with_data_parallel_ranks_the_end_size_is_one_ranks() {
    // Two ranks, eight running (four a rank), the fullest at 0.4: 0.1 a
    // request on its rank, ending at 4/3 of that. Four at 0.133 commit
    // 0.533 of that rank, and two more fit. Read against the summed eight
    // none would fit; with the figure divided by the ranks twice, seven.
    let mut w = AdaptiveWindow::new(None);
    let ranked = |o: Observation| Observation { running: Some(8), ranks: 2, ..o };
    w.observe(&with_tokens(obs(0.1, 0, false), 0.0, 0.0), None);
    w.observe(&with_tokens(ranked(obs(0.4, 8, false)), 1_000.0, 1_000.0), None);
    assert_eq!(w.fit(&ranked(obs(0.4, 8, true))), Some(2.0));
    // One request on eight ranks, its rank at 0.05: it holds 0.05, not
    // 0.05 over an eighth of a request.
    let mut low = AdaptiveWindow::new(None);
    let alone = |limited| Observation { running: Some(1), ranks: 8, ..obs(0.05, 1, limited) };
    low.observe(&alone(false), None);
    assert!(close(low.workload.held(), 0.05), "{:?}", low.workload.held());
    // The window's own figure too: seventeen more fit beside it at 0.05
    // each — not two at 0.4.
    assert_eq!(low.fit(&alone(true)), Some(17.0));
}

#[test]
fn the_mix_is_kept_through_moves_and_quiet_spells() {
    let mut w = AdaptiveWindow::new(None);
    w.observe(&with_tokens(obs(0.1, 0, false), 0.0, 0.0), None);
    w.observe(&with_tokens(obs(0.1, 0, false), 1_000.0, 1_000.0), None);
    let mix = w.workload.tokens;
    assert!(mix.is_some());
    // A preemption cuts the window: the workload is the same after it.
    w.observe(&with_preemptions(obs(0.4, 4, false), 1.0), None);
    assert_eq!(w.state(), AdaptiveState::BackingOff);
    assert_eq!(w.workload.tokens, mix, "kept through the cut");
    // A quiet spell restarts the window, and the climb back is the fastest
    // there is: the mix is kept through it too.
    let t0 = Instant::now();
    let idle = |s: u64| at(with_preemptions(obs(0.0, 0, false), 1.0), t0 + Duration::from_secs(s));
    w.observe(&idle(1), None);
    w.observe(&idle(1 + IDLE_RESTART.as_secs()), None);
    assert!(w.restarted, "restarted");
    assert_eq!(w.workload.tokens, mix, "kept through the idle restart");
    assert!(w.workload.held().is_some(), "the gauge figure kept through the idle restart");
}

// ── Token-latency target ─────────────────────────────────────────────

/// The histogram bounds these tests read: every millisecond to 60 ms,
/// then 100 and 200 ms.
fn test_gaps() -> GapHistogram {
    let mut h = GapHistogram::default();
    for ms in (1..=60).chain([100, 200]) {
        h.add(f64::from(ms) / 1000.0, 0.0);
    }
    h.add(f64::INFINITY, 0.0);
    h
}

/// `n` gaps of `seconds` each, half in its bucket and half just above, so
/// that their median alone is `seconds` exactly where it is a bound.
fn record_gaps(h: &mut GapHistogram, seconds: f64, n: f64) {
    let ms = (seconds * 1000.0).round();
    let seconds = if (seconds * 1000.0 - ms).abs() < 1e-6 { ms / 1000.0 } else { seconds };
    h.record(seconds, n / 2.0);
    h.record(seconds + 1e-9, n / 2.0);
}

/// An engine's inter-token figures stated as it publishes the mean's
/// halves — a cumulative sum of seconds and count of gaps — with the
/// histogram they imply: each interval's gaps all at the interval's mean,
/// so that its median is its mean. A count that falls starts the
/// histogram afresh, as a restarted engine does.
#[derive(Default)]
struct Itl(std::cell::Cell<Option<(f64, f64, GapHistogram)>>);

impl Itl {
    fn at(&self, o: Observation, sum: f64, count: f64) -> Observation {
        let (sum_before, count_before, mut h) = match self.0.get() {
            Some((s, c, h)) if count >= c => (s, c, h),
            _ => (0.0, 0.0, test_gaps()),
        };
        if count > count_before {
            record_gaps(&mut h, ((sum - sum_before) / (count - count_before)).max(0.0), count - count_before);
        }
        self.0.set(Some((sum, count, h)));
        Observation {
            counters: EngineCounters { itl_sum: Some(sum), itl_count: Some(count), itl_gaps: Some(h), ..o.counters },
            ..o
        }
    }
}

/// A window of 10 out of slow start, with a 50 ms target, its round
/// started at the reading it was primed on. The engine publishes no
/// first-token figures, so every reading ends a round.
fn latency_window() -> AdaptiveWindow {
    let itl = Itl::default();
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    w.observe(&itl.at(light(obs(0.3, 0, false)), 0.0, 0.0), None);
    w.window = 10.0;
    w.slow_start = false;
    w.observe(&itl.at(light(obs(0.3, 10, false)), 0.0, 0.0), None);
    w
}

#[test]
fn a_round_is_judged_on_its_median_gap_so_prefill_stalls_alone_do_not_step_down() {
    // A round of 1 000 gaps: 900 at 40 ms, 100 stalled 6 s behind a new
    // prompt's prefill. Their mean is 636 ms; their median, 40 ms, is
    // within the 50 ms target, and the pressed window grows.
    let stalled = |h: &mut GapHistogram, decode: f64| {
        record_gaps(h, decode, 900.0);
        record_gaps(h, 6.0, 100.0);
    };
    let mut w = latency_window();
    let mut gaps = test_gaps();
    stalled(&mut gaps, 0.04);
    let reading = |gaps: GapHistogram| Observation {
        counters: EngineCounters { itl_gaps: Some(gaps), ..light(obs(0.3, 10, true)).counters },
        ..light(obs(0.3, 10, true))
    };
    w.observe(&reading(gaps), None);
    assert_eq!((w.limit(None), w.state()), (12, AdaptiveState::Probing), "within, stalls and all");
    // The positive control: the decode itself at 60 ms is above it.
    let mut w = latency_window();
    let mut gaps = test_gaps();
    stalled(&mut gaps, 0.06);
    w.observe(&reading(gaps), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "the batch is slow");
}

#[test]
fn the_low_load_figure_is_the_median_gap_not_the_mean() {
    // One running, 300 gaps at 20 ms and 20 stalled 5 s each interval.
    let mut w = AdaptiveWindow::new(None);
    let mut gaps = test_gaps();
    let reading = |gaps: GapHistogram| Observation {
        counters: EngineCounters { itl_gaps: Some(gaps), ..obs(0.2, 1, false).counters },
        ..obs(0.2, 1, false)
    };
    w.observe(&reading(gaps), None);
    for _ in 0..2 {
        record_gaps(&mut gaps, 0.02, 300.0);
        record_gaps(&mut gaps, 5.0, 20.0);
        w.observe(&reading(gaps), None);
    }
    // Within the 20 ms bucket's millisecond; the mean would be 330 ms.
    let figure = w.low_load_itl().expect("learned");
    assert!((0.02..0.021).contains(&figure), "{figure}");
}

#[test]
fn a_round_above_the_latency_target_steps_down_on_both_sides() {
    let itl = Itl::default();
    // Exactly the target: within it, and the pressed window grows.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 50.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (12, AdaptiveState::Probing), "at the target");
    // Just above: one step down.
    let itl = Itl::default();
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 50.1, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "above it");
    // Still above while the flight drains to 8: no further step — nor a
    // "step" from a flight still above the window, which would raise it …
    w.observe(&itl.at(light(obs(0.3, 11, true)), 100.2, 2000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "the step has not taken effect");
    // … then one more once it has.
    w.observe(&itl.at(light(obs(0.3, 8, true)), 150.3, 3000.0), None);
    assert_eq!((w.limit(None), w.state()), (6, AdaptiveState::LatencyBound));
    // A round back within the target grows again.
    w.observe(&itl.at(light(obs(0.3, 6, true)), 160.0, 4000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::Probing));
    // Two steps down, counted; the hold between them is not one.
    assert_eq!(w.decisions().stepped_down, 2);
}

#[test]
fn at_one_request_a_round_above_the_target_holds_and_counts_nothing() {
    let itl = Itl::default();
    // A target the engine misses even at one request: the window holds
    // there — no step to take, none counted, nothing measured afresh.
    let mut w = latency_window();
    w.window = 1.0;
    w.footprint = Footprint { kv: 0.3, running: 1.0 };
    w.observe(&itl.at(light(obs(0.3, 1, true)), 100.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (1, AdaptiveState::LatencyBound));
    assert_eq!(w.decisions().stepped_down, 0);
    assert!(w.footprint.running > 1.0, "the footprint kept its readings");
}

#[test]
fn a_round_above_the_target_steps_down_a_window_whose_engine_is_queueing_too() {
    let itl = Itl::default();
    // The engine keeps a queue of its own on two readings with memory to
    // spare and runs slower than the target: the
    // window still steps down, so it stops keeping that queue full.
    let mut w = latency_window();
    w.observe(&itl.at(Observation { waiting: 3, ..light(obs(0.3, 10, true)) }, 10.0, 1000.0), None);
    w.observe(&itl.at(Observation { waiting: 3, ..light(obs(0.3, 10, true)) }, 110.0, 2000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound));
}

#[test]
fn a_step_down_halves_an_oversized_window_toward_its_flight_and_never_for_someone_elses_latency() {
    let itl = Itl::default();
    // Four in flight under a window of 10: halfway, to 5 — not to the
    // four that happen to run (minus a step), nor one step from 10 that
    // would admit the next burst nearly whole.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 4, false)), 60.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (5, AdaptiveState::LatencyBound));
    // Nine in flight under 10: a step below what runs, 7.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 9, false)), 60.0, 1000.0), None);
    assert_eq!(w.limit(None), 7);
    // Nothing in flight here: the latency is someone else's.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 0, false)), 60.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::Steady));
}

#[test]
fn a_raise_waits_for_a_round_within_the_latency_target() {
    let itl = Itl::default();
    // First-token counters that do not move: a round ends only at
    // PACE_MAX. One ends above the target; until the next ends, a pressed
    // window with room holds.
    let t0 = Instant::now();
    let t = |s: u64| t0 + Duration::from_secs(s);
    let r = |s: u64, in_flight: u32, limited: bool, itl_sum: f64, itl_count: f64| {
        itl.at(with_ttft(at(light(obs(0.3, in_flight, limited)), t(s)), 10.0, 10.0), itl_sum, itl_count)
    };
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    w.observe(&r(0, 0, false, 0.0, 0.0), None);
    w.window = 10.0;
    w.slow_start = false;
    w.observe(&r(1, 10, false, 0.0, 0.0), None);
    w.observe(&r(61, 10, false, 60.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound));
    w.observe(&r(62, 8, true, 61.0, 1010.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "mid-round, still above");
    w.observe(&r(121, 8, true, 70.0, 2000.0), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::Probing), "a round within it");
}

#[test]
fn a_round_with_no_tokens_generated_says_nothing() {
    let itl = Itl::default();
    // With no verdict yet, nothing holds the raise.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 0.0, 0.0), None);
    assert_eq!((w.limit(None), w.state()), (12, AdaptiveState::Probing));
    // After a round above the target, a round with no tokens leaves that
    // verdict standing: no raise, and no further step either.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert_eq!(w.limit(None), 8);
    w.observe(&itl.at(light(obs(0.3, 8, true)), 100.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "no tokens");
    // Nor does one whose counters fell (an engine restart) …
    w.observe(&itl.at(light(obs(0.3, 8, true)), 1.0, 10.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound), "counters fell");
    // … and the next judged round, within the target, lets it grow.
    w.observe(&itl.at(light(obs(0.3, 8, true)), 2.0, 1010.0), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::Probing));
}

#[test]
fn under_a_latency_target_every_raise_is_a_step() {
    let itl = Itl::default();
    // In slow start, pressed with room and within the target: two more,
    // not a doubling that could land at twice the batch that met it. The
    // positive control — an engine that publishes no inter-token figures,
    // the same window doubles — is
    // `a_target_on_an_engine_without_inter_token_figures_is_no_target`.
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    w.observe(&itl.at(light(obs(0.3, 0, false)), 0.0, 0.0), None);
    w.observe(&itl.at(light(obs(0.3, 4, true)), 10.0, 1000.0), None);
    assert!(w.slow_start);
    assert_eq!((w.limit(None), w.state()), (6, AdaptiveState::Probing));
}

#[test]
fn a_target_on_an_engine_without_inter_token_figures_is_no_target() {
    // No inter-token counters published: the target can judge nothing, so
    // slow start doubles as without one.
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    w.observe(&light(obs(0.3, 0, false)), None);
    w.observe(&light(obs(0.3, 4, true)), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::Probing));
}

#[test]
fn a_verdict_stops_holding_once_the_engine_stops_publishing_its_figures() {
    let itl = Itl::default();
    // Above the target, then the engine's inter-token counters vanish (a
    // restart on a build without them): the next round that ends finds
    // nothing to hold the target against, and the window runs as without
    // one — it grows.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound));
    w.observe(&light(obs(0.3, 8, true)), None);
    assert_eq!((w.limit(None), w.state()), (10, AdaptiveState::Probing));
}

#[test]
fn one_scrape_short_of_the_counters_mid_round_changes_nothing() {
    let itl = Itl::default();
    // First-token counters that do not move: the round does not end. A
    // reading in it without the inter-token counters leaves the window a
    // measured one — under the target, every raise stays a step.
    let t0 = Instant::now();
    let r = |s: u64, published: bool| {
        let o = with_ttft(at(light(obs(0.3, 4, true)), t0 + Duration::from_secs(s)), 10.0, 10.0);
        if published { itl.at(o, 0.0, 0.0) } else { o }
    };
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    w.observe(&r(0, true), None);
    w.observe(&r(1, true), None);
    assert_eq!(w.limit(None), 6, "a step, measured");
    w.observe(&r(2, false), None);
    assert!(w.latency_measurable, "one scrape short changes nothing");
}

#[test]
fn stale_readings_leave_a_latency_verdict_standing() {
    let itl = Itl::default();
    // Above the target, then the readings go stale: the reading after
    // them seeds the window, and the verdict still holds the raise — a
    // metrics hiccup says nothing about the latency.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert_eq!(w.limit(None), 8);
    w.resume();
    w.observe(&itl.at(light(obs(0.3, 8, true)), 100.0, 1000.0), None);
    assert_eq!(w.state(), AdaptiveState::Starting);
    w.observe(&itl.at(light(obs(0.3, 8, true)), 100.0, 1000.0), None);
    assert_eq!((w.limit(None), w.state()), (8, AdaptiveState::LatencyBound));
}

#[test]
fn a_changed_target_ends_the_slow_start_of_a_learned_window() {
    // A window that has learned something, still in slow start: a target
    // set, or cleared, ends it — the window was found under the other
    // rule, and doubling from it would send a batch the engine was never
    // shown.
    let mut w = AdaptiveWindow::new(None);
    w.learned = true;
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    assert!(!w.slow_start, "set");
    w.slow_start = true;
    w.set_latency_target(ItlTarget::Fixed { ms: 50 });
    assert!(w.slow_start, "unchanged: nothing ends");
    w.set_latency_target(ItlTarget::Off);
    assert!(!w.slow_start, "cleared");
    // A new window keeps its slow start: nothing found yet to protect.
    let mut fresh = AdaptiveWindow::new(None);
    fresh.set_latency_target(ItlTarget::Fixed { ms: 50 });
    assert!(fresh.slow_start);
}

#[test]
fn an_idle_restart_forgets_a_latency_verdict() {
    let itl = Itl::default();
    // Above the target, then a quiet spell: the burst after it is not held
    // to a verdict about an engine state that has gone.
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert!(w.over_target);
    let t0 = Instant::now();
    let quiet = |s: u64| at(itl.at(light(obs(0.3, 0, false)), 100.0, 1000.0), t0 + Duration::from_secs(s));
    w.observe(&quiet(1), None);
    w.observe(&quiet(1 + IDLE_RESTART.as_secs()), None);
    assert!(!w.over_target, "the verdict went with the spell");
}

/// The engine stops publishing its inter-token histogram: the window runs
/// as without a target until a round measures again — so the verdict of
/// the last measured round goes too, and nothing claims the window is over
/// a target it is no longer held to.
#[test]
fn a_missing_histogram_drops_the_latency_verdict() {
    let itl = Itl::default();
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert!(w.over_target);
    w.observe(&light(obs(0.3, 10, true)), None);
    assert!(!w.latency_measurable);
    assert!(!w.over_target, "a verdict on figures the engine no longer publishes");
}

/// The same where the histogram is missing at the reading a round STARTS
/// on — the first after readings went stale, which keep the verdict: the
/// window then runs as without a target, so the verdict goes, and a window
/// still claiming to be over its target never grows.
#[test]
fn a_round_started_without_the_histogram_drops_the_latency_verdict() {
    let itl = Itl::default();
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 100.0, 1000.0), None);
    assert!(w.over_target);
    w.resume();
    w.observe(&light(obs(0.3, 10, true)), None);
    assert!(w.over_target, "stale readings say nothing about the latency");
    let before = w.window;
    w.observe(&light(obs(0.3, 10, true)), None);
    assert!(!w.latency_measurable);
    assert!(!w.over_target, "a verdict on figures the engine no longer publishes");
    assert!(w.window > before, "run as without a target: pressed with room, it grows");
}

#[test]
fn a_changed_latency_target_starts_its_rounds_afresh() {
    let itl = Itl::default();
    let mut w = latency_window();
    w.observe(&itl.at(light(obs(0.3, 10, true)), 60.0, 1000.0), None);
    assert!(w.over_target);
    w.set_latency_target(ItlTarget::Fixed { ms: 100 });
    assert!(!w.over_target && w.latency_round.is_none());
    w.set_latency_target(ItlTarget::Fixed { ms: 100 });
    w.set_latency_target(ItlTarget::Fixed { ms: 0 });
    assert_eq!(w.latency_target(), None, "a zero target is none");
}

#[test]
fn an_automatic_target_is_three_times_the_low_load_figure_once_learned() {
    let itl = Itl::default();
    let low = |sum: f64, count: f64| itl.at(obs(0.2, 1, false), sum, count);
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Auto);
    w.observe(&low(0.0, 0.0), None);
    w.observe(&low(0.02 * (LOW_LOAD_MIN_TOKENS - 1.0), LOW_LOAD_MIN_TOKENS - 1.0), None);
    assert_eq!(w.latency_target(), None, "learning: one token short");
    w.observe(&low(0.02 * LOW_LOAD_MIN_TOKENS, LOW_LOAD_MIN_TOKENS), None);
    assert!(close(w.latency_target(), 0.06), "{:?}", w.latency_target());
    // Held to it: a round at 61 ms is above it, one at 59 ms within.
    // A first busy reading, not yet pressed, starts the round.
    let busy = |sum: f64, count: f64, limited: bool| itl.at(light(obs(0.3, 4, limited)), sum, count);
    let base = 0.02 * LOW_LOAD_MIN_TOKENS;
    let mut over = w.clone();
    over.observe(&busy(base, LOW_LOAD_MIN_TOKENS, false), None);
    over.observe(&busy(base + 61.0, LOW_LOAD_MIN_TOKENS + 1000.0, true), None);
    assert_eq!(over.state(), AdaptiveState::LatencyBound, "61 ms");
    let mut within = w.clone();
    within.observe(&busy(base, LOW_LOAD_MIN_TOKENS, false), None);
    within.observe(&busy(base + 59.0, LOW_LOAD_MIN_TOKENS + 1000.0, true), None);
    assert_eq!((within.state(), within.limit(None)), (AdaptiveState::Probing, 6), "59 ms");
    // The operator's figure, or none, wins over what was learned.
    w.set_latency_target(ItlTarget::Fixed { ms: 100 });
    assert!(close(w.latency_target(), 0.1));
    w.set_latency_target(ItlTarget::Off);
    assert_eq!(w.latency_target(), None);
}

#[test]
fn an_automatic_target_still_learning_holds_nothing() {
    let itl = Itl::default();
    // Busy from the first reading: no low-load interval, so no target —
    // the window runs as without one (slow start doubles), and says so.
    let mut auto = AdaptiveWindow::new(None);
    auto.set_latency_target(ItlTarget::Auto);
    let mut off = AdaptiveWindow::new(None);
    off.set_latency_target(ItlTarget::Off);
    for (i, in_flight) in [0u32, 4, 8, 16].into_iter().enumerate() {
        let o = itl.at(light(obs(0.3, in_flight, in_flight > 0)), i as f64 * 100.0, i as f64 * 1000.0);
        auto.observe(&o, None);
        off.observe(&o, None);
        assert_eq!((auto.limit(None), auto.state()), (off.limit(None), off.state()));
    }
    assert_eq!(auto.limit(None), 32);
    assert_eq!(auto.latency_target(), None);
}

#[test]
fn the_low_load_figure_follows_the_engine_recent_intervals_most() {
    let itl = Itl::default();
    // Forty intervals at 20 ms, then forty at 40 ms: the plain mean of
    // them all would say 30 ms; the figure is near the recent 40 ms.
    let mut w = AdaptiveWindow::new(None);
    let (mut sum, mut count) = (0.0, 0.0);
    w.observe(&itl.at(obs(0.2, 1, false), sum, count), None);
    for gap in [0.02; 40].into_iter().chain([0.04; 40]) {
        sum += 100.0 * gap;
        count += 100.0;
        w.observe(&itl.at(obs(0.2, 1, false), sum, count), None);
    }
    let figure = w.low_load_itl().expect("learned");
    assert!(figure > 0.037 && figure < 0.04, "{figure}");
    // Its first twenty intervals are their plain mean: nineteen at 20 ms
    // and one at 40 ms are 21 ms.
    let mut young = AdaptiveWindow::new(None);
    let (mut sum, mut count) = (0.0, 0.0);
    young.observe(&itl.at(obs(0.2, 1, false), sum, count), None);
    for gap in [0.02; 19].into_iter().chain([0.04]) {
        sum += 100.0 * gap;
        count += 100.0;
        young.observe(&itl.at(obs(0.2, 1, false), sum, count), None);
    }
    assert!(close(young.low_load_itl(), 0.021), "{:?}", young.low_load_itl());
}

#[test]
fn low_load_is_one_or_two_running_per_data_parallel_rank() {
    let itl = Itl::default();
    let reading = |running: u32, sum: f64, count: f64| {
        Observation { ranks: 4, ..itl.at(obs(0.2, running, false), sum, count) }
    };
    // Eight running over four ranks, at both ends: low load.
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(8, 0.0, 0.0), None);
    w.observe(&reading(8, 6.0, 300.0), None);
    assert!(close(w.low_load_itl(), 0.02), "{:?}", w.low_load_itl());
    // Nine at one end: not.
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(8, 0.0, 0.0), None);
    w.observe(&reading(9, 6.0, 300.0), None);
    assert_eq!(w.low_load_itl(), None);
}

#[test]
fn a_window_holding_requests_back_learns_the_low_load_figure_at_one_running_only() {
    let itl = Itl::default();
    // Two running, none waiting, because this window held requests back:
    // a target holding it at two must not teach the figure its own batch.
    // The same intervals unheld are learned (the positive control) — and
    // so is one running held back: a window a too-tight target trapped at
    // one learns the engine's real figure there.
    let reading = |running: u32, sum: f64, count: f64, limited: bool| itl.at(obs(0.2, running, limited), sum, count);
    let learned = |running: u32, limited: bool| {
        let mut w = AdaptiveWindow::new(None);
        w.observe(&reading(running, 0.0, 0.0, limited), None);
        w.observe(&reading(running, 6.0, 300.0, limited), None);
        w.low_load_itl()
    };
    assert_eq!(learned(2, true), None, "two, held back");
    assert!(close(learned(2, false), 0.02), "two, free");
    assert!(close(learned(1, true), 0.02), "one, held back");
}

#[test]
fn a_sum_that_dips_alone_is_not_an_engine_restart() {
    let itl = Itl::default();
    // The time-between-tokens sum falls while its count climbs: no
    // restart, so the figure stands — and the interval, which says
    // nothing, is not learned. The positive control, a fallen count, is
    // `an_engine_restart_forgets_the_low_load_time_per_token`.
    // The histogram goes on counting gaps of 20 ms.
    let reading = |sum: f64, count: f64| {
        let o = itl.at(obs(0.2, 1, false), 0.02 * count, count);
        Observation { counters: EngineCounters { itl_sum: Some(sum), ..o.counters }, ..o }
    };
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(0.0, 0.0), None);
    w.observe(&reading(10.0, 500.0), None);
    w.observe(&reading(9.999, 600.0), None);
    w.observe(&reading(9.998, 700.0), None);
    assert!(close(w.low_load_itl(), 0.02), "{:?}", w.low_load_itl());
    assert_eq!(w.workload.low_load_intervals, 3, "every interval learned");
}

#[test]
fn an_automatic_target_of_nothing_is_no_target() {
    assert!(auto_itl_target(0.0).is_none(), "a sum that never moved");
    assert!(auto_itl_target(0.000_333).is_none(), "just under a millisecond");
    assert!(auto_itl_target(0.000_334).is_some_and(|t| (t - 0.001_002).abs() < 1e-12), "just over");
    assert!(auto_itl_target(f64::NAN).is_none());
    // Nor is one learned from an engine's histogram applied: every gap
    // under its first bound, a tenth of a millisecond, reads as half it.
    let mut gaps = GapHistogram::default();
    for bound in [0.000_1, f64::INFINITY] {
        gaps.add(bound, 0.0);
    }
    let reading = |gaps: GapHistogram| Observation {
        counters: EngineCounters { itl_count: Some(0.0), itl_gaps: Some(gaps), ..obs(0.2, 1, false).counters },
        ..obs(0.2, 1, false)
    };
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Auto);
    w.observe(&reading(gaps), None);
    gaps.record(0.0, LOW_LOAD_MIN_TOKENS);
    w.observe(&reading(gaps), None);
    assert!(close(w.low_load_itl(), 0.000_05), "{:?}", w.low_load_itl());
    assert_eq!(w.latency_target(), None);
}

#[test]
fn an_automatic_target_that_goes_ends_the_slow_start_of_a_learned_window() {
    let itl = Itl::default();
    // A window grown step by step under an automatic target, still in
    // slow start: its engine restarts and the target goes with the
    // figure. The window was found under the target and must not double
    // from it.
    let low = |sum: f64, count: f64, finished: f64| with_tokens(itl.at(obs(0.2, 1, false), sum, count), finished, finished);
    let mut w = AdaptiveWindow::new(None);
    w.set_latency_target(ItlTarget::Auto);
    w.observe(&low(0.0, 0.0, 100.0), None);
    w.observe(&low(4.0, 200.0, 200.0), None);
    w.observe(&low(8.0, 400.0, 300.0), None);
    assert!(w.latency_gates(), "a target applies and is measured");
    w.learned = true;
    assert!(w.slow_start);
    // The finished counts fall: a restart.
    w.observe(&low(0.1, 5.0, 10.0), None);
    assert_eq!(w.latency_target(), None);
    assert!(!w.slow_start, "slow start ended with the target");
    // A window never held by a target keeps its slow start through the
    // same restart (the positive control).
    let mut plain = AdaptiveWindow::new(None);
    plain.set_latency_target(ItlTarget::Auto);
    plain.learned = true;
    plain.observe(&low(0.0, 0.0, 100.0), None);
    plain.observe(&low(0.1, 5.0, 10.0), None);
    assert!(plain.slow_start);
}

#[test]
fn a_fallen_first_token_counter_is_an_engine_restart_too() {
    let itl = Itl::default();
    let reading = |ttft: f64| with_ttft(itl.at(obs(0.2, 1, false), ttft * 0.02 * 100.0, ttft * 100.0), ttft, ttft * 2.0);
    let mut w = AdaptiveWindow::new(None);
    w.observe(&reading(1.0), None);
    w.observe(&reading(10.0), None);
    assert!(w.low_load_itl().is_some());
    // Every counter climbs on but the first-token count, which falls.
    let fell = Observation { counters: EngineCounters { ttft_count: Some(5.0), ..reading(20.0).counters }, ..reading(20.0) };
    w.observe(&fell, None);
    assert_eq!(w.low_load_itl(), None, "forgotten");
}

proptest! {
    /// Whatever the engine says, in whatever order — restarts, missing
    /// gauges, nonsense counters, any mix of tokens, a latency target or
    /// none — the limit stays within [1, ceiling].
    #[test]
    fn the_limit_never_leaves_its_bounds(
        ceiling in proptest::option::of(1u32..2048),
        target in arbitrary_target(),
        readings in proptest::collection::vec((arbitrary_observation(), 0u64..60_000), 1..64),
    ) {
        let mut w = AdaptiveWindow::new(ceiling);
        w.set_latency_target(target);
        let mut t = Instant::now();
        for (o, gap_ms) in readings {
            t += Duration::from_millis(gap_ms);
            w.observe(&Observation { at: t, ..o }, ceiling);
            let limit = w.limit(ceiling);
            prop_assert!(limit >= 1);
            prop_assert!(f64::from(limit) <= cap(ceiling));
        }
    }

    /// A control step grows the window only when something pressed against
    /// it and the cache had room — never on a preemption, never on a full
    /// cache. (A FIRST reading may raise it to what is in flight: that is
    /// not a control step, and is its own test.)
    #[test]
    fn the_window_grows_only_when_pressed_with_room(
        readings in timed_readings(2..64),
    ) {
        let mut w = AdaptiveWindow::new(None);
        let mut last_preemptions: Option<f64> = None;
        // A reading after none, or after one without the KV gauge, is a
        // first reading: it seeds.
        let mut seeding = true;
        for o in &readings {
            let before = w.window;
            // Pressure an earlier reading kept for its round trip counts.
            let carried = w.pressed_unpaced;
            let preempted = matches!((last_preemptions, o.counters.preemptions), (Some(p), Some(c)) if c > p);
            w.observe(o, None);
            let was_seeding = seeding;
            seeding = o.kv_usage.is_none();
            if !was_seeding && w.window > before {
                prop_assert!(o.limited || carried);
                prop_assert!(o.kv_usage.is_some_and(|k| k < KV_TARGET));
                prop_assert!(!preempted);
            }
            last_preemptions = o.counters.preemptions;
        }
    }

    /// A preemption always leaves no more than half of what this replica
    /// had in flight (never below one).
    #[test]
    fn a_preemption_always_halves_the_flight(
        first in arbitrary_observation(),
        second in arbitrary_observation(),
        extra in 1.0f64..100.0,
    ) {
        let mut w = AdaptiveWindow::new(None);
        let first = Observation {
            counters: EngineCounters { preemptions: Some(10.0), ..first.counters },
            kv_usage: Some(first.kv_usage.unwrap_or(0.5)),
            ..first
        };
        w.observe(&first, None);
        let second = Observation {
            counters: EngineCounters { preemptions: Some(10.0 + extra), ..second.counters },
            in_flight: second.in_flight.max(1),
            kv_usage: Some(second.kv_usage.unwrap_or(0.5)),
            ..second
        };
        w.observe(&second, None);
        prop_assert_eq!(w.state(), AdaptiveState::BackingOff);
        prop_assert!(w.window <= (f64::from(second.in_flight.max(1)) * DECREASE_FACTOR).max(MIN_WINDOW));
    }

    /// A full cache cuts the window to half the flight, never below one —
    /// and never raises a window already below that.
    #[test]
    fn a_full_cache_halves_the_flight(
        first in arbitrary_observation(),
        second in arbitrary_observation(),
        kv in KV_CEILING..=1.0f64,
    ) {
        let mut w = AdaptiveWindow::new(None);
        let first = Observation {
            counters: EngineCounters { preemptions: Some(10.0), ..first.counters },
            kv_usage: Some(first.kv_usage.unwrap_or(0.5)),
            ..first
        };
        w.observe(&first, None);
        let before = w.window;
        let second = Observation {
            counters: EngineCounters { preemptions: Some(10.0), ..second.counters },
            in_flight: second.in_flight.max(1),
            kv_usage: Some(kv),
            ..second
        };
        w.observe(&second, None);
        let flight = f64::from(second.in_flight);
        let to = (flight * DECREASE_FACTOR).max(MIN_WINDOW);
        prop_assert_eq!(w.state(), AdaptiveState::BackingOff);
        prop_assert_eq!(w.window, before.min(to));
    }

    /// Against an engine whose every request holds the same memory — this
    /// replica alone at it, every reading pressed — a raise never takes
    /// the window past what fits below the KV target, from slow start's
    /// doubling to the additive steps. The engine holds the starting
    /// window within the target: a window that never fitted is the ceiling
    /// cut's to answer, not a raise's.
    #[test]
    fn a_raise_never_admits_more_than_fits_below_the_target(
        per_request in 0.002f64..(KV_TARGET / INITIAL_WINDOW),
        readings in 2usize..400,
    ) {
        let mut w = AdaptiveWindow::new(None);
        let mut engine = Engine { per_request, ..Engine::new() };
        for _ in 0..readings {
            let before = w.limit(None);
            let o = engine.reading(before, true, &|n| 100.0 * f64::from(n), &|_| 1.0);
            w.observe(&o, None);
            let after = w.limit(None);
            if after > before {
                prop_assert!(
                    f64::from(after) * per_request <= KV_TARGET + 1e-9,
                    "{before} -> {after} at {per_request} a request"
                );
            }
        }
    }

    /// The same where each request grows after the gauge reads it: the
    /// gauge shows each running request at `held`, and the requests that
    /// finish are of `prompt` and `answer` tokens. A raise never takes the
    /// window past what fits below the KV target at the END size, held ×
    /// (prompt + answer) / (prompt + answer / 2) — computed here from the
    /// engine's inputs, not read back from the window.
    #[test]
    fn a_raise_never_admits_more_than_fits_at_the_end_size(
        held in 0.002f64..(KV_TARGET / INITIAL_WINDOW),
        prompt in 0.0f64..10_000.0,
        answer in 0.0f64..10_000.0,
        readings in 2usize..400,
    ) {
        prop_assume!(prompt + answer > 1.0);
        let end = held * (prompt + answer) / (prompt + answer / 2.0);
        // A start already past what fits never raises, and checks nothing.
        prop_assume!(INITIAL_WINDOW * end <= KV_TARGET);
        let mut w = AdaptiveWindow::new(None);
        let mut engine = Engine { per_request: held, finishing: Some((prompt, answer)), ..Engine::new() };
        for _ in 0..readings {
            let before = w.limit(None);
            let o = engine.reading(before, true, &|n| 100.0 * f64::from(n), &|_| 1.0);
            w.observe(&o, None);
            let after = w.limit(None);
            if after > before {
                prop_assert!(
                    f64::from(after) * end <= KV_TARGET + 1e-9,
                    "{before} -> {after} at {end} a request"
                );
            }
        }
    }

    /// With a latency target — the operator's, or one learned — the window
    /// never grows on a reading after which the last round stands above
    /// it.
    #[test]
    fn a_window_over_its_latency_target_never_grows(
        target in arbitrary_target(),
        readings in timed_readings(2..64),
    ) {
        let mut w = AdaptiveWindow::new(None);
        w.set_latency_target(target);
        for o in &readings {
            let before = w.window;
            let seeding = w.previous.is_none();
            w.observe(o, None);
            if !seeding && w.over_target {
                prop_assert!(w.window <= before, "{before} -> {}", w.window);
            }
        }
    }

    /// A target set and then turned off before the window has run leaves
    /// one that does exactly what one never given a target does, reading
    /// for reading. (Turned off on a learned window, slow start ends:
    /// `a_changed_target_ends_the_slow_start_of_a_learned_window`.)
    #[test]
    fn a_target_turned_off_is_no_target(
        target in arbitrary_target(),
        readings in timed_readings(2..64),
    ) {
        let mut plain = AdaptiveWindow::new(None);
        plain.set_latency_target(ItlTarget::Off);
        let mut cleared = AdaptiveWindow::new(None);
        cleared.set_latency_target(target);
        cleared.set_latency_target(ItlTarget::Off);
        for o in &readings {
            plain.observe(o, None);
            cleared.observe(o, None);
            prop_assert_eq!((plain.limit(None), plain.state()), (cleared.limit(None), cleared.state()));
        }
    }

    /// The window does not read the prefix cache: the same readings with
    /// other prefix-cache counters, or none, move it identically.
    #[test]
    fn the_window_never_reads_the_prefix_cache(
        readings in timed_readings(2..64),
        scrambled in proptest::collection::vec(proptest::option::of((0.0f64..1e7, 0.0f64..1e7)), 64),
    ) {
        let mut kept = AdaptiveWindow::new(Some(64));
        let mut other = AdaptiveWindow::new(Some(64));
        for (o, prefix) in readings.iter().zip(&scrambled) {
            let mut p = *o;
            p.counters.prefix_queries = prefix.map(|(q, _)| q);
            p.counters.prefix_hits = prefix.map(|(_, h)| h);
            kept.observe(o, Some(64));
            other.observe(&p, Some(64));
            prop_assert_eq!((kept.limit(Some(64)), kept.state()), (other.limit(Some(64)), other.state()));
            prop_assert_eq!(kept.decisions(), other.decisions());
        }
    }
}
