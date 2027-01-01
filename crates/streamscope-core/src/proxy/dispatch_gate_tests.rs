use super::*;
use proptest::prelude::*;

fn endpoint(max: u32) -> GateEndpoint {
    GateEndpoint { id: Uuid::new_v4(), max_in_flight: Some(max), waiting_threshold: None, adaptive: false }
}

fn request(endpoints: &[GateEndpoint], scope: FairnessScope, rank: i32) -> GateRequest {
    GateRequest {
        endpoints: endpoints.to_vec(),
        preferred: endpoints.first().map(|e| e.id),
        rank: Some(rank),
        class_id: None,
        sheddable: false,
        over_limit: false,
        scope,
        weight: 1,
        input_tokens: 0,
        output_weight: 2.0,
        ttl: Duration::from_millis(200),
        resend_key: None,
    }
}

fn user() -> FairnessScope {
    (WorkspaceId::new(Uuid::new_v4()), UserId::new(Uuid::new_v4()))
}

fn gate() -> Arc<DispatchGate> {
    Arc::new(DispatchGate::new(GateSettings::default()))
}

/// A gate whose re-sends supersede a copy at once, for the tests about
/// what a supersede does rather than when.
fn resend_gate(settings: GateSettings) -> Arc<DispatchGate> {
    Arc::new(DispatchGate::new(GateSettings { resend_min_age: Duration::ZERO, ..settings }))
}

#[tokio::test]
async fn an_endpoint_that_declares_no_capacity_is_not_gated() {
    let gate = gate();
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: None, adaptive: false };
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
    // Nothing was counted, so nothing can leak.
    assert_eq!(permit.endpoint(), None);
    assert_eq!(gate.stats().in_flight, 0);
}

#[tokio::test]
async fn a_request_waits_for_a_slot_and_takes_it_when_one_frees() {
    let gate = gate();
    let ep = endpoint(1);
    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("first dispatched");
    assert_eq!(gate.stats().in_flight, 1);

    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|p| p.outcome) }
    });
    // Let the second request reach the queue before the slot frees.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1);
    drop(first);

    assert_eq!(waiting.await.expect("task"), Ok(GateOutcome::Held));
    assert_eq!(gate.stats().held_total, 1);
}

/// Every decision is observed once, under its outcome and with its wait:
/// a slot free on arrival waits nothing, a held request waits until a slot
/// frees, a refusal is observed whatever refused it, and a pool the gate
/// does not manage decided nothing.
#[tokio::test]
async fn each_decision_observes_its_wait_once_under_its_outcome() {
    let gate = gate();
    let count = |h: &WaitHistogram| h.buckets.iter().sum::<u64>();
    let ungated = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: None, adaptive: false };
    drop(gate.acquire(request(&[ungated], user(), 0)).await.expect("not gated"));
    assert_eq!(gate.stats().wait, [WaitHistogram::default(), WaitHistogram::default()], "nothing decided");

    let ep = endpoint(1);
    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched at once");
    let wait = gate.stats().wait;
    assert_eq!((count(&wait[0]), wait[0].buckets[0], wait[0].sum_us), (1, 1, 0), "no wait: {wait:?}");

    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(GateRequest { ttl: Duration::from_secs(5), ..request(&[ep], user(), 0) }).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(first);
    let permit = held.await.expect("task").expect("dispatched after a hold");
    let wait = gate.stats().wait;
    assert_eq!(count(&wait[0]), 2);
    assert!(wait[0].sum_us >= 30_000 && wait[0].buckets[0] == 1, "the hold's wait is observed: {wait:?}");
    assert_eq!(count(&wait[1]), 0, "nothing refused yet");

    // Held to its deadline with the slot still taken: refused.
    let refused = gate.acquire(GateRequest { ttl: Duration::from_millis(40), ..request(&[ep], user(), 0) }).await;
    assert_eq!(refused.map(drop).map_err(|r| r.reason), Err(GateRefusal::Timeout));
    let wait = gate.stats().wait;
    assert_eq!((count(&wait[0]), count(&wait[1])), (2, 1));
    assert!(wait[1].sum_us >= 40_000, "the refusal's wait is observed: {wait:?}");
    drop(permit);
}

fn resend(endpoints: &[GateEndpoint], scope: FairnessScope, key: u8, ttl: Duration) -> GateRequest {
    GateRequest { resend_key: Some([key; 32]), ttl, ..request(endpoints, scope, 0) }
}

#[tokio::test]
async fn a_resend_takes_its_waiting_copys_place_and_the_copy_is_superseded() {
    let gate = resend_gate(GateSettings::default());
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let (caller, other) = (user(), user());
    let hold = Duration::from_secs(5);
    let copy = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 7, hold)).await.map(drop) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Arrived after the copy, before the re-send: equal rank, equal counter.
    let later = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(GateRequest { ttl: hold, ..request(&[ep], other, 0) }).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let again = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 7, hold)).await }
    });
    // Refused at the re-send's arrival, not at its own deadline.
    let refused = tokio::time::timeout(Duration::from_millis(500), copy).await.expect("refused at once");
    assert_eq!(refused.expect("task").map_err(|r| r.reason), Err(GateRefusal::Superseded));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 2, "the copy's place is the re-send's, and nothing else moved");
    assert_eq!(gate.stats().superseded_total, 1);
    // The slot frees: the re-send goes first, in the copy's place — ahead of
    // the request that arrived after the copy but before the re-send.
    drop(busy);
    let permit = tokio::time::timeout(Duration::from_secs(1), again)
        .await
        .expect("the later arrival was served instead")
        .expect("task")
        .expect("the re-send is served first");
    assert!(!later.is_finished(), "the later arrival overtook the re-send");
    drop(permit);
    later.await.expect("task").expect("then the later arrival");
}

#[tokio::test]
async fn the_copys_own_deadline_never_removes_the_resend() {
    let gate = resend_gate(GateSettings::default());
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let caller = user();
    let copy = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 3, Duration::from_millis(300))).await.map(drop) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let again = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 3, Duration::from_secs(5))).await }
    });
    assert_eq!(copy.await.expect("task").map_err(|r| r.reason), Err(GateRefusal::Superseded));
    // Well past the copy's deadline: the re-send is its own waiter, not the copy's.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(gate.stats().queue_depth, 1);
    drop(busy);
    assert_eq!(again.await.expect("task").expect("served").outcome, GateOutcome::Held);
}

#[tokio::test]
async fn a_full_pool_still_takes_the_resend_in_its_copys_place() {
    let gate = resend_gate(GateSettings { max_held_per_pool: 1, ..GateSettings::default() });
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let caller = user();
    let copy = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 5, Duration::from_secs(5))).await.map(drop) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // The control: the pool is full, so another request of the same rank is refused.
    assert_eq!(gate.acquire(request(&[ep], user(), 0)).await.map(drop).map_err(|r| r.reason), Err(GateRefusal::Overloaded));
    let again = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 5, Duration::from_secs(5))).await }
    });
    assert_eq!(copy.await.expect("task").map_err(|r| r.reason), Err(GateRefusal::Superseded));
    drop(busy);
    assert!(again.await.expect("task").is_ok(), "the re-send was refused for the room its copy held");
}

#[tokio::test]
async fn a_running_copy_another_key_or_another_pool_is_never_superseded() {
    let gate = resend_gate(GateSettings::default());
    let (ep, elsewhere) = (endpoint(1), endpoint(1));
    let caller = user();
    // Running, not waiting: the re-send waits behind it.
    let running = gate.acquire(resend(&[ep], caller, 1, Duration::from_secs(5))).await.expect("dispatched");
    let _blocker = gate.acquire(request(&[elsewhere], user(), 0)).await.expect("dispatched");
    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 1, Duration::from_secs(5))).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Another body, and the same body waiting for another pool.
    let other_key = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[ep], caller, 2, Duration::from_secs(5))).await }
    });
    let other_pool = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(resend(&[elsewhere], caller, 1, Duration::from_secs(5))).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!((gate.stats().queue_depth, gate.stats().superseded_total), (3, 0));
    assert!(!waiting.is_finished() && !other_key.is_finished() && !other_pool.is_finished());
    drop(running);
    drop(_blocker);
    for task in [waiting, other_key, other_pool] {
        let permit = task.await.expect("task").expect("served");
        drop(permit);
    }
}

#[tokio::test]
async fn identical_requests_sent_together_are_all_held() {
    // Several answers sampled from one prompt, a fixed-body load test:
    // none of them gave up, so none replaces another.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        resend_min_age: Duration::from_millis(300),
        ..GateSettings::default()
    }));
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let caller = user();
    let send = || {
        let gate = gate.clone();
        tokio::spawn(async move { gate.acquire(resend(&[ep], caller, 9, Duration::from_secs(5))).await.map(drop) })
    };
    let together = [send(), send(), send()];
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!((gate.stats().queue_depth, gate.stats().superseded_total), (3, 0));
    // The control: once the copies are older than the minimum age, the same
    // request arriving again does supersede the oldest.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let late = send();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!((gate.stats().queue_depth, gate.stats().superseded_total), (3, 1));
    drop(busy);
    let mut outcomes = Vec::new();
    for task in together.into_iter().chain([late]) {
        outcomes.push(task.await.expect("task"));
    }
    assert_eq!(outcomes.iter().filter(|o| o.as_ref().err().map(|r| r.reason) == Some(GateRefusal::Superseded)).count(), 1, "{outcomes:?}");
}

#[tokio::test]
async fn the_snapshot_reads_what_is_in_flight_and_held_where() {
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let _on_a = gate.acquire(request(&[a], user(), 0)).await.expect("dispatched");
    let _on_b = gate.acquire(request(&[b], user(), 0)).await.expect("dispatched");
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[a, b], user(), 0)).await.map(|p| p.outcome) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    let snapshot = gate.snapshot();
    assert_eq!(snapshot.in_flight.get(&a.id), Some(&1));
    assert_eq!(snapshot.in_flight.get(&b.id), Some(&1));
    // One request waits, for either endpoint: one queue, keyed by both.
    let mut key = vec![a.id, b.id];
    key.sort();
    assert_eq!(snapshot.held, vec![HeldCount { endpoints: key, class_id: None, count: 1 }]);
    drop(_on_a);
    assert_eq!(held.await.expect("task"), Ok(GateOutcome::Held));
    assert!(gate.snapshot().held.is_empty(), "an empty queue is not reported as held");
}

#[tokio::test]
async fn a_report_keeps_the_peak_between_two_beats_and_starts_the_next_from_now() {
    let gate = gate();
    let ep = endpoint(1);
    // One in flight, two more held, then all drained before the beat.
    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let held: Vec<_> = (0..2)
        .map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire(request(&[ep], user(), 0)).await.map(drop) })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 2);
    drop(first);
    for h in held {
        assert_eq!(h.await.expect("task"), Ok(()));
    }
    assert_eq!(gate.stats().in_flight, 0);
    assert_eq!(gate.stats().queue_depth, 0);

    let beat = gate.report_snapshot();
    // The instants say idle; the peaks say what the interval held.
    assert_eq!(beat.in_flight.get(&ep.id).copied().unwrap_or(0), 0);
    assert!(beat.held.is_empty());
    assert_eq!(beat.peaks.in_flight.get(&ep.id), Some(&1));
    assert_eq!(beat.peaks.held_pool.get(&vec![ep.id]), Some(&2));
    assert_eq!(beat.peaks.held_class.get(&(vec![ep.id], None)), Some(&2));

    // The next interval starts from what is true now, not from the burst.
    let next = gate.report_snapshot();
    assert_eq!(next.peaks.in_flight.get(&ep.id).copied().unwrap_or(0), 0);
    assert_eq!(next.peaks.held_pool.get(&vec![ep.id]).copied().unwrap_or(0), 0);
    // A plain snapshot neither reports nor ends an interval.
    assert!(gate.snapshot().peaks.in_flight.is_empty());
}

#[test]
fn where_the_engine_queues_is_read_from_one_reading_never_two_peaks() {
    // Queued while running 3, then running 12 with no queue: it was never
    // seen queueing at 12, and saying so would suggest over-committing it.
    let gate = gate();
    let id = Uuid::new_v4();
    let reading = |waiting: u32, running: u32| EndpointLoad {
        ranks: 1, kv_capacity_tokens: None, waiting, running: Some(running), kv_usage: Some(0.5), read_at: Instant::now(), mark: 0,
        counters: Default::default(),
    };
    gate.record_load(id, reading(1, 3));
    gate.record_load(id, reading(0, 12));
    let peak = gate.report_snapshot().peaks.engine[&id];
    assert_eq!((peak.waiting, peak.running, peak.running_queued), (1, Some(12), Some(3)));
}

#[test]
fn the_low_load_time_per_token_is_reported_in_microseconds() {
    // The window learns seconds; the heartbeat carries whole microseconds,
    // which admin reads back as milliseconds.
    assert_eq!(itl_micros(0.020_5), 20_500);
    assert_eq!(itl_micros(0.000_000_4), 0);
    assert_eq!(itl_micros(1e9), u32::MAX, "saturated, never wrapped");
}

#[test]
fn a_report_keeps_the_engines_highest_reading_and_never_one_below_the_instant() {
    let gate = gate();
    let id = Uuid::new_v4();
    let reading = |kv: f64, running: u32, waiting: u32| EndpointLoad {
        ranks: 1,
        kv_capacity_tokens: None,
        waiting,
        running: Some(running),
        kv_usage: Some(kv),
        read_at: Instant::now(),
        mark: 0,
        counters: Default::default(),
    };
    gate.record_load(id, reading(0.9, 7, 3));
    gate.record_load(id, reading(0.1, 1, 0));
    let beat = gate.report_snapshot();
    assert_eq!(beat.engine[&id].0.kv_usage, Some(0.1), "the instant is the last reading");
    assert_eq!(
        beat.peaks.engine[&id],
        EnginePeak { waiting: 3, running: Some(7), kv_usage: Some(0.9), running_queued: Some(7) }
    );
    // No reading since: the peak is the instant still reported, not the
    // burst already reported, and not absent.
    let next = gate.report_snapshot();
    assert_eq!(
        next.peaks.engine[&id],
        EnginePeak { waiting: 0, running: Some(1), kv_usage: Some(0.1), running_queued: None }
    );
}

#[tokio::test]
async fn what_is_held_is_counted_per_class_within_one_pool() {
    let gate = gate();
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let (interactive, background) = (Uuid::new_v4(), Uuid::new_v4());
    let classed = |class_id, rank| GateRequest { class_id: Some(class_id), ..request(&[ep], user(), rank) };
    let waiters: Vec<_> = [(interactive, 0), (background, 20), (background, 20)]
        .into_iter()
        .map(|(class_id, rank)| {
            let gate = gate.clone();
            let req = classed(class_id, rank);
            tokio::spawn(async move { gate.acquire(req).await.map(|p| p.outcome) })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut held = gate.snapshot().held;
    held.sort_by_key(|h| h.count);
    assert_eq!(
        held,
        vec![
            HeldCount { endpoints: vec![ep.id], class_id: Some(interactive), count: 1 },
            HeldCount { endpoints: vec![ep.id], class_id: Some(background), count: 2 },
        ],
        "one pool, two classes: two counts, never one lump and never a class the queue does not hold"
    );
    for w in waiters {
        // Nothing frees the slot, so each gives up at its deadline.
        assert_eq!(w.await.expect("task").map_err(|r| r.reason), Err(GateRefusal::Timeout));
    }
}

#[test]
fn the_snapshot_carries_a_reading_only_while_the_gate_applies_it() {
    let gate = Arc::new(DispatchGate::new(GateSettings {
        load_max_age: Duration::from_millis(40),
        ..GateSettings::default()
    }));
    let fresh = Uuid::new_v4();
    gate.record_load(
        fresh,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 3, running: Some(2), kv_usage: Some(0.25), read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let (load, age) = gate.snapshot().engine[&fresh];
    assert_eq!((load.waiting, load.running, load.kv_usage), (3, Some(2), Some(0.25)));
    assert!(age <= Duration::from_millis(40));
    // Past its shelf life the gate no longer acts on it, so neither does
    // the report: a stale "busy" must not stand as a live figure.
    std::thread::sleep(Duration::from_millis(60));
    assert!(gate.snapshot().engine.is_empty());
}

#[tokio::test]
async fn a_sheddable_class_is_refused_at_once_instead_of_held() {
    let gate = gate();
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let mut req = request(&[ep], user(), 20);
    req.sheddable = true;
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Shed);
    assert_eq!(gate.stats().shed_total, 1);
}

/// A refusal says how long the gate held the request: none for one refused
/// on arrival, however long the call took — as a dispatch on arrival
/// waited none — and the hold for one refused after waiting (the control).
/// The proxy writes this figure on the row, and the server dashboard lists
/// as a waiter whoever's rows carry a wait.
#[tokio::test]
async fn a_refusal_reports_the_hold_before_it_and_none_when_refused_on_arrival() {
    let gate = gate();
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let mut shed = request(&[ep], user(), 20);
    shed.sheddable = true;
    let refused = gate.acquire(shed).await.unwrap_err();
    assert_eq!((refused.reason, refused.waited), (GateRefusal::Shed, Duration::ZERO));

    let mut held = request(&[ep], user(), 0);
    held.ttl = Duration::from_millis(30);
    let refused = gate.acquire(held).await.unwrap_err();
    assert_eq!(refused.reason, GateRefusal::Timeout);
    assert!(refused.waited >= Duration::from_millis(30), "{:?}", refused.waited);
}

#[tokio::test]
async fn a_hold_that_outlives_its_ttl_is_refused_with_a_timeout() {
    let gate = gate();
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);
    // The waiter that gave up is gone from the queue, not left to be
    // handed a slot nobody is waiting on.
    assert_eq!(gate.stats().queue_depth, 0);
    assert_eq!(gate.stats().timeout_total, 1);
}

#[tokio::test]
async fn the_more_important_class_is_released_first() {
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");

    // Queue background first, then interactive: arrival order must not win.
    // Each task HOLDS its permit, as a real request does while it is being
    // answered — releasing it here would free the slot the next assertion is
    // about.
    let background = tokio::spawn({
        let (gate, scope) = (gate.clone(), user());
        async move { gate.acquire(request(&[ep], scope, 20)).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let interactive = tokio::spawn({
        let (gate, scope) = (gate.clone(), user());
        async move { gate.acquire(request(&[ep], scope, 0)).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 2);

    drop(busy);
    // The interactive request is served by the freed slot; background waits
    // for the one after it.
    let permit = interactive.await.expect("task").expect("interactive released first");
    assert_eq!(gate.stats().queue_depth, 1);
    // Nothing else frees a slot while that permit is held, so background
    // waits out its deadline.
    assert_eq!(background.await.expect("task").unwrap_err().reason, GateRefusal::Timeout);
    drop(permit);
}

#[tokio::test]
async fn the_user_who_has_consumed_least_is_released_first() {
    // Two users working side by side on a two-slot engine. One has consumed
    // far more than the other; when a slot frees, it goes to the one who has
    // consumed less, whatever order they queued in.
    let gate = gate();
    let ep = endpoint(2);
    let (heavy, light) = (user(), user());
    let heavy_running = gate.acquire(request(&[ep], heavy, 10)).await.expect("dispatched");
    let light_running = gate.acquire(request(&[ep], light, 10)).await.expect("dispatched");
    heavy_running.charge_output(10_000);

    // The heavy user queues FIRST, so arrival order would serve it first.
    let heavy_wait = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], heavy, 10)).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let light_wait = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], light, 10)).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 2);

    drop(heavy_running);
    let permit = light_wait.await.expect("task").expect("the light user goes first");
    assert_eq!(heavy_wait.await.expect("task").unwrap_err().reason, GateRefusal::Timeout);
    drop(permit);
    drop(light_running);
}

#[tokio::test]
async fn an_engine_whose_own_queue_is_too_long_takes_nothing_more() {
    let gate = gate();
    let ep = GateEndpoint {
        id: Uuid::new_v4(),
        max_in_flight: None,
        waiting_threshold: Some(2),
        adaptive: false,
    };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 5, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);

    // The queue drains: the next request goes out with no wait.
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 0, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn a_reading_that_stops_being_refreshed_stops_being_believed() {
    // An engine reports a long queue and then goes quiet — its metrics port
    // died, it restarted, the network broke. The last "busy" reading must
    // EXPIRE: standing for ever would hold and then refuse every request for
    // an endpoint that is idle, with nothing to ever clear it.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        load_max_age: Duration::from_millis(50),
        ..GateSettings::default()
    }));
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(2), adaptive: false };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 9, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(20);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);

    // Nothing new arrives; the reading ages out and the in-flight count is
    // the only bound again.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn a_caller_that_vanishes_before_taking_its_turn_gives_the_slot_back() {
    // The window is narrow and entirely real: a release hands the slot over
    // while the caller still EXISTS, and the caller is then dropped without
    // polling again — which is what axum does the moment a client
    // disconnects. Driven by hand so the order is exact, not raced.
    use std::task::{Context, Poll};

    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");

    // Boxed and owned, so dropping it really drops the future (a `pin!`
    // binding is a reference — dropping that drops nothing).
    let mut waiting = Box::pin(gate.acquire(request(&[ep], user(), 0)));
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending), "it queues");
    assert_eq!(gate.stats().queue_depth, 1);

    // The slot frees and is handed to that waiter — which never comes back
    // for it.
    drop(busy);
    assert_eq!(gate.stats().queue_depth, 0);
    assert_eq!(gate.stats().in_flight, 1, "reserved for the waiter");

    drop(waiting);
    assert_eq!(gate.stats().in_flight, 0, "the unclaimed slot came back");

    // And the endpoint still takes work.
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn a_caller_dropped_while_queued_gives_its_place_back_at_once() {
    // Its client disconnected before any slot came free. The deadline that
    // would have taken it out of the queue lived in the dropped future, so
    // nothing else ever would: under a steady stream of more important
    // work, a release never reaches it, and it holds a share of the hold
    // budget for good.
    use std::assert_matches;
    use std::task::{Context, Poll};

    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 1,
        ..GateSettings::default()
    }));
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");

    let mut waiting = Box::pin(gate.acquire(request(&[ep], user(), 0)));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert_matches!(waiting.as_mut().poll(&mut cx), Poll::Pending, "it queues");
    assert_eq!(gate.stats().queue_depth, 1);

    drop(waiting);
    assert_eq!(gate.stats().queue_depth, 0, "the place went with the caller");
    assert!(gate.snapshot().held.is_empty());
    // The pool's one share is free: the next caller is held, not refused.
    let mut next = request(&[ep], user(), 0);
    next.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(next).await.unwrap_err().reason, GateRefusal::Timeout);
}


/// Ask for a slot of class `rank` on `endpoints`, willing to wait a minute.
fn spawn_acquire(
    gate: &Arc<DispatchGate>,
    endpoints: &[GateEndpoint],
    rank: i32,
) -> tokio::task::JoinHandle<Result<GatePermit, Refused>> {
    let (gate, endpoints) = (gate.clone(), endpoints.to_vec());
    tokio::spawn(async move {
        let mut req = request(&endpoints, user(), rank);
        req.ttl = Duration::from_secs(60);
        gate.acquire(req).await
    })
}

/// Wait until the gate holds `n` requests.
async fn until_held(gate: &Arc<DispatchGate>, n: u64) {
    for _ in 0..200 {
        if gate.stats().queue_depth >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(gate.stats().queue_depth, n);
}

/// Queue `n` requests of class `rank` on `endpoints`, each willing to wait
/// a minute, and wait until they are all held.
async fn hold(
    gate: &Arc<DispatchGate>,
    endpoints: &[GateEndpoint],
    rank: i32,
    n: usize,
) -> Vec<tokio::task::JoinHandle<Result<GatePermit, Refused>>> {
    let before = gate.stats().queue_depth;
    let handles = (0..n).map(|_| spawn_acquire(gate, endpoints, rank)).collect::<Vec<_>>();
    until_held(gate, before + n as u64).await;
    handles
}

#[tokio::test]
async fn a_full_pool_makes_room_for_a_more_important_request() {
    // Background fills its pool's share of the hold budget and holds for
    // minutes. An interactive request then arrives: released by class, it
    // must not be ADMITTED by arrival — the newest background request gives
    // way instead, and the oldest keeps its place.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 2,
        ..GateSettings::default()
    }));
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let mut background = hold(&gate, &[ep], 20, 1).await;
    background.extend(hold(&gate, &[ep], 20, 1).await);

    // An equal or lesser class finds the pool full and is refused itself.
    let mut same = request(&[ep], user(), 20);
    same.ttl = Duration::from_secs(60);
    assert_eq!(gate.acquire(same).await.unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 2, "nobody gave way to an equal");

    let interactive = spawn_acquire(&gate, &[ep], 0);
    let newest = background.pop().expect("two held");
    assert_eq!(newest.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded, "the newest gave way");
    assert_eq!(gate.stats().queue_depth, 2);

    drop(busy);
    let permit = interactive.await.expect("task").expect("served first");
    assert_eq!(permit.outcome, GateOutcome::Held);
    drop(permit);
    background.pop().expect("one left").await.expect("task").expect("the oldest is still served");
}

fn over(endpoints: &[GateEndpoint], rank: i32) -> GateRequest {
    GateRequest { over_limit: true, ttl: Duration::from_secs(60), ..request(endpoints, user(), rank) }
}

fn spawn_over(gate: &Arc<DispatchGate>, endpoints: &[GateEndpoint], rank: i32) -> tokio::task::JoinHandle<Result<GatePermit, Refused>> {
    let (gate, req) = (gate.clone(), over(endpoints, rank));
    tokio::spawn(async move { gate.acquire(req).await })
}

#[tokio::test]
async fn a_request_over_its_limit_takes_a_free_slot_and_then_waits_behind_every_class() {
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(over(&[ep], 0)).await.expect("a free slot");
    assert_eq!(busy.outcome, GateOutcome::Immediate);
    assert_eq!(gate.stats().over_limit_total, 1);

    // The over-limit one is Interactive and came first; Background is not.
    let beyond = spawn_over(&gate, &[ep], 0);
    until_held(&gate, 1).await;
    let background = spawn_acquire(&gate, &[ep], 20);
    until_held(&gate, 2).await;
    drop(busy);
    let first = background.await.expect("task").expect("within its limit, first");
    assert!(!beyond.is_finished());
    drop(first);
    assert_eq!(beyond.await.expect("task").expect("then the other").outcome, GateOutcome::Held);
    assert_eq!(gate.stats().over_limit_total, 2, "counted as it is sent, never as it waits");
}

#[tokio::test]
async fn an_arrival_within_its_limit_goes_ahead_of_everyone_waiting_over_theirs() {
    // The pool has a free slot only for the arrival: a waiter over its
    // limit whose engine's room is unknown keeps the queue non-empty.
    let gate = gate();
    let unread = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(0), adaptive: false };
    let bounded = endpoint(1);
    let busy = gate.acquire(request(&[bounded], user(), 0)).await.expect("dispatched");
    let beyond = spawn_over(&gate, &[bounded, unread], 0);
    until_held(&gate, 1).await;
    let arrival = gate.acquire(GateRequest { preferred: None, ..request(&[unread], user(), 20) }).await.expect("sent");
    assert_eq!((arrival.endpoint(), arrival.outcome), (Some(unread.id), GateOutcome::Immediate));
    drop(busy);
    assert_eq!(beyond.await.expect("task").expect("released").endpoint(), Some(bounded.id));
}

#[tokio::test]
async fn room_nobody_confirms_is_no_room_for_a_request_over_its_limit() {
    // No in-flight limit, and the engine has never been heard: a request
    // within its limit goes out, one over it is refused at once.
    let gate = gate();
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(2), adaptive: false };
    drop(gate.acquire(request(&[ep], user(), 0)).await.expect("silence is not busy"));
    assert!(!gate.has_spare_capacity(&[ep], Some(0), false, None));
    let refused = gate.acquire(over(&[ep], 0)).await.unwrap_err();
    assert_eq!(refused.waited, Duration::ZERO);
    // Heard, it is served up to the bound and held past it.
    let reading = |waiting, gate: &Arc<DispatchGate>| EndpointLoad {
        ranks: 1, kv_capacity_tokens: None, waiting, running: None, kv_usage: None, read_at: Instant::now(),
        mark: gate.dispatch_mark(ep.id), counters: Default::default(),
    };
    gate.record_load(ep.id, reading(0, &gate));
    assert!(gate.has_spare_capacity(&[ep], Some(0), false, None));
    drop(gate.acquire(over(&[ep], 0)).await.expect("the engine says it has room"));
    gate.record_load(ep.id, reading(3, &gate));
    let held = spawn_over(&gate, &[ep], 0);
    until_held(&gate, 1).await;
    held.abort();
}

#[tokio::test]
async fn a_full_queue_drops_whoever_is_over_their_limit_first() {
    let gate = Arc::new(DispatchGate::new(GateSettings { max_held: 8, max_held_per_pool: 2, ..GateSettings::default() }));
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let _background = hold(&gate, &[ep], 20, 1).await;
    let beyond = spawn_over(&gate, &[ep], 0);
    until_held(&gate, 2).await;
    assert!(!gate.has_spare_capacity(&[ep], Some(0), false, None), "the queue is full of nobody it may displace");
    assert_eq!(gate.acquire(over(&[ep], 0)).await.unwrap_err().reason, GateRefusal::Overloaded);
    // Equal in class to the background waiter: it takes the other's place.
    let _arrival = spawn_acquire(&gate, &[ep], 20);
    assert_eq!(beyond.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 2);
}

#[tokio::test]
async fn a_request_over_its_limit_never_replaces_its_copy_within_it() {
    let gate = resend_gate(GateSettings { max_held_per_pool: 2, ..GateSettings::default() });
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let send = |over_limit, key| {
        let (gate, req) = (gate.clone(), GateRequest { over_limit, ..resend(&[ep], user(), key, Duration::from_secs(60)) });
        tokio::spawn(async move { gate.acquire(req).await })
    };
    let within = send(false, 7);
    until_held(&gate, 1).await;
    let beyond = send(true, 7);
    until_held(&gate, 2).await;
    assert_eq!(gate.stats().superseded_total, 0);
    // The queue is full, but for the copy over the limit it would replace.
    assert!(!gate.has_spare_capacity(&[ep], Some(0), false, None));
    assert!(gate.has_spare_capacity(&[ep], Some(0), false, Some([7; 32])));
    let again = send(true, 7);
    assert_eq!(beyond.await.expect("task").unwrap_err().reason, GateRefusal::Superseded);
    // A re-send within the limit replaces either, its own standing first.
    let resent = send(false, 7);
    assert_eq!(within.await.expect("task").unwrap_err().reason, GateRefusal::Superseded);
    drop(busy);
    drop(resent.await.expect("task").expect("first"));
    again.await.expect("task").expect("then the one over the limit");
}

#[tokio::test]
async fn what_a_user_takes_beyond_the_limit_never_puts_them_behind_within_it() {
    let gate = gate();
    let (ep, other) = (endpoint(1), endpoint(1));
    // Keeps the gate from going quiet, which would forget every account.
    let _elsewhere = gate.acquire(request(&[other], user(), 0)).await.expect("dispatched");
    let (dana, ben) = (user(), user());
    drop(gate.acquire(GateRequest { input_tokens: 100, ..request(&[ep], ben, 0) }).await.expect("ben"));
    let extra = gate.acquire(GateRequest { scope: dana, input_tokens: 10_000, ..over(&[ep], 0) }).await.expect("spare");
    extra.charge_output(10_000);
    // The slot is busy with Dana's extra; Ben waits first, then Dana.
    let wait = |scope| {
        let (gate, req) = (gate.clone(), GateRequest { ttl: Duration::from_secs(60), ..request(&[ep], scope, 0) });
        tokio::spawn(async move { gate.acquire(req).await })
    };
    let ben_waits = wait(ben);
    until_held(&gate, 1).await;
    let dana_waits = wait(dana);
    until_held(&gate, 2).await;
    drop(extra);
    let first = dana_waits.await.expect("task").expect("she has used less within her limit");
    assert!(!ben_waits.is_finished());
    drop(first);
    ben_waits.await.expect("task").expect("then ben");
}

#[tokio::test]
async fn use_beyond_a_limit_and_use_within_one_never_level_each_other() {
    let gate = gate();
    let ep = endpoint(8);
    let used = |scope| gate.lock().counters.get(&scope).map(|c| c.weighted);
    let ask = |scope, input_tokens, over_limit| {
        gate.acquire(GateRequest { scope, input_tokens, over_limit, ..request(&[ep], user(), 0) })
    };
    let (dana, alice, ben) = (user(), user(), user());
    // A cheap one beyond the limit runs beside Alice's heavy work.
    let _cheap = ask(dana, 10, true).await.expect("spare");
    let alices = ask(alice, 50_000, false).await.expect("alice");
    assert_eq!(used(alice), Some(50_000.0), "not lifted to, nor from, the other kind");
    let _bens = ask(ben, 1, false).await.expect("ben");
    assert_eq!(used(ben), Some(50_001.0), "level with who works within the limit");
    // And Dana's own account within the limit follows Alice's, not hers beyond.
    drop(alices);
    let _danas = ask(dana, 1, false).await.expect("dana");
    assert_eq!(used(dana), Some(50_002.0));
    assert_eq!(used(over_limit_scope(dana)), Some(10.0));
}

#[tokio::test]
async fn a_request_over_its_limit_is_in_no_figure_of_a_pool_short_of_capacity() {
    let gate = Arc::new(DispatchGate::new(GateSettings { max_held_per_pool: 1, ..GateSettings::default() }));
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let before = gate.stats();
    // Timed out, shed, refused by a full queue, and giving its place up.
    assert!(gate.acquire(GateRequest { ttl: Duration::from_millis(20), ..over(&[ep], 0) }).await.is_err());
    assert!(gate.acquire(GateRequest { sheddable: true, ..over(&[ep], 0) }).await.is_err());
    let waiting = spawn_over(&gate, &[ep], 0);
    until_held(&gate, 1).await;
    assert!(gate.acquire(over(&[ep], 0)).await.is_err());
    let _within = spawn_acquire(&gate, &[ep], 0);
    assert!(waiting.await.expect("task").is_err());
    let after = gate.stats();
    assert_eq!(
        (after.shed_total, after.timeout_total, after.overloaded_total, after.wait),
        (before.shed_total, before.timeout_total, before.overloaded_total, before.wait)
    );
    // Positive control: within the limit, each counts.
    assert!(gate.acquire(request(&[ep], user(), 0)).await.is_err());
    assert_eq!(gate.stats().overloaded_total, before.overloaded_total + 1);
}

#[tokio::test]
async fn a_full_gateway_takes_a_place_held_over_a_limit_from_any_pool() {
    // The process-wide budget is full of requests over their limit on
    // engine A. One within its limit, for engine B, takes a place there;
    // another over its limit does not.
    let gate = Arc::new(DispatchGate::new(GateSettings { max_held: 1, max_held_per_pool: 8, ..GateSettings::default() }));
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a], user(), 0)).await.expect("dispatched");
    let _busy_b = gate.acquire(request(&[b], user(), 0)).await.expect("dispatched");
    let beyond = spawn_over(&gate, &[a], 0);
    until_held(&gate, 1).await;
    assert_eq!(gate.acquire(over(&[b], 0)).await.unwrap_err().reason, GateRefusal::Overloaded);
    let _within = spawn_acquire(&gate, &[b], 20);
    assert_eq!(beyond.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 1);
}

#[tokio::test]
async fn the_quick_answer_agrees_with_the_gate_on_a_sheddable_class_and_a_free_slot() {
    let gate = gate();
    let ep = endpoint(1);
    assert!(gate.has_spare_capacity(&[ep], Some(0), true, None));
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert!(!gate.has_spare_capacity(&[ep], Some(0), true, None), "never held");
    assert!(gate.has_spare_capacity(&[ep], Some(0), false, None), "held");
    assert!(!gate.has_spare_capacity(&[], Some(0), false, None), "no gated target");
    gate.begin_shutdown();
    assert!(gate.has_spare_capacity(&[ep], Some(0), false, None), "the gate says it is shutting down");
    assert_eq!(gate.acquire(over(&[ep], 0)).await.unwrap_err().reason, GateRefusal::ShuttingDown);
}

#[tokio::test]
async fn a_full_pool_refuses_the_waiter_fairness_would_serve_last() {
    // A heavy user's background flood fills the pool before a light user's
    // one request, the newest, arrives. An interactive request takes a
    // place: the heavy user's newest gives way — not the light user's,
    // whom the release order would serve first.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 3,
        ..GateSettings::default()
    }));
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let (heavy, light) = (user(), user());
    gate.lock().charge_scope(heavy, 10_000.0);
    let background = |scope| {
        let gate = gate.clone();
        tokio::spawn(async move {
            let mut req = request(&[ep], scope, 20);
            req.ttl = Duration::from_secs(60);
            gate.acquire(req).await
        })
    };
    let mut flood = Vec::new();
    for n in 1..=2 {
        flood.push(background(heavy));
        until_held(&gate, n).await;
    }
    let _light = background(light);
    until_held(&gate, 3).await;

    let _interactive = spawn_acquire(&gate, &[ep], 0);
    let newest_heavy = flood.pop().expect("two held");
    assert_eq!(newest_heavy.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 3, "the light user and the oldest heavy one wait on");
}

#[tokio::test]
async fn a_full_gateway_makes_room_only_in_the_arriving_requests_own_pool() {
    // The process-wide budget is full of background work on engine A. A
    // more important request for A takes one of those places; one for
    // ANOTHER engine — another tenant's, as like as not, whose class ranks
    // are its own numbers — takes nobody's.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 2,
        max_held_per_pool: 8,
        ..GateSettings::default()
    }));
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a], user(), 0)).await.expect("dispatched");
    let _busy_b = gate.acquire(request(&[b], user(), 0)).await.expect("dispatched");
    let mut background = hold(&gate, &[a], 20, 2).await;
    let mut elsewhere = request(&[b], user(), 0);
    elsewhere.ttl = Duration::from_secs(60);
    assert_eq!(gate.acquire(elsewhere).await.unwrap_err().reason, GateRefusal::Overloaded);
    // An equal class on A takes nobody's place either.
    let mut equal = request(&[a], user(), 20);
    equal.ttl = Duration::from_secs(60);
    assert_eq!(gate.acquire(equal).await.unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 2);

    let _standard = spawn_acquire(&gate, &[a], 10);
    let newest = background.pop().expect("two held");
    assert_eq!(newest.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 2);
}


#[tokio::test]
async fn a_full_pool_share_is_made_room_in_only_by_its_own_waiters() {
    // {A}'s share (two) is full of Standard; a Background waiter sits on
    // {A, B}. An interactive request for {A} takes a Standard place — the
    // Background one in the other pool would leave {A} over its share.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 2,
        ..GateSettings::default()
    }));
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a], user(), 0)).await.expect("dispatched");
    let _busy_b = gate.acquire(request(&[b], user(), 0)).await.expect("dispatched");
    let _background = hold(&gate, &[a, b], 20, 1).await;
    let mut standard = hold(&gate, &[a], 10, 2).await;
    let _interactive = spawn_acquire(&gate, &[a], 0);
    let newest = standard.pop().expect("two held");
    assert_eq!(newest.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    let held = gate.snapshot().held;
    let in_pool = |pool: Vec<Uuid>| held.iter().filter(|h| h.endpoints == pool).map(|h| h.count).sum::<u32>();
    let mut both = vec![a.id, b.id];
    both.sort_unstable();
    assert_eq!((in_pool(vec![a.id]), in_pool(both)), (2, 1), "{{A}} at its share; the Background waiter kept its place");
}

#[tokio::test]
async fn a_request_on_a_narrower_slot_still_makes_room_on_its_engine() {
    // Background waits on {A, B}; a retry of an interactive request whose
    // slot no longer names B asks for {A} alone — another queue key, the
    // same engine A. Its place comes from those waiters all the same.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 2,
        max_held_per_pool: 8,
        ..GateSettings::default()
    }));
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a], user(), 0)).await.expect("dispatched");
    let _busy_b = gate.acquire(request(&[b], user(), 0)).await.expect("dispatched");
    let mut background = hold(&gate, &[a, b], 20, 2).await;
    let _interactive = spawn_acquire(&gate, &[a], 0);
    let newest = background.pop().expect("two held");
    assert_eq!(newest.await.expect("task").unwrap_err().reason, GateRefusal::Overloaded);
    assert_eq!(gate.stats().queue_depth, 2);
}

#[tokio::test]
async fn a_held_session_goes_to_its_own_engine_when_that_one_frees() {
    // Two engines, each full. One user's session lives on A, another's on
    // B; the one on A has consumed less. B frees: the turn whose history
    // is cached on B takes it, and the one on A waits for A — rather than
    // the lighter user being sent to B to re-read its history there.
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let busy_b = gate.acquire(request(&[b, a], user(), 0)).await.expect("dispatched");
    assert_eq!((busy_a.endpoint(), busy_b.endpoint()), (Some(a.id), Some(b.id)));
    let (light, heavy) = (user(), user());
    gate.lock().charge_scope(heavy, 10_000.0);

    let held = |order: [GateEndpoint; 2], scope| {
        let gate = gate.clone();
        let mut req = request(&order, scope, 0);
        req.ttl = Duration::from_secs(5);
        tokio::spawn(async move { gate.acquire(req).await.map(|p| (p.endpoint(), p)) })
    };
    let on_a = held([a, b], light);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let on_b = held([b, a], heavy);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 2);

    drop(busy_b);
    let (endpoint, _permit_b) = on_b.await.expect("task").expect("released");
    assert_eq!(endpoint, Some(b.id), "B went to the session cached on B");
    assert_eq!(gate.stats().queue_depth, 1, "the session on A still waits for A");

    drop(busy_a);
    let (endpoint, _permit_a) = on_a.await.expect("task").expect("released");
    assert_eq!(endpoint, Some(a.id));
}


#[tokio::test]
async fn a_request_with_no_engine_of_its_own_waits_for_none() {
    // The light user's retry is held on A and B with no engine of its own:
    // its session's replica failed it (no preference left), or that
    // replica is one the gate does not bound. B frees: fairness decides,
    // as if there were no affinity at all.
    let unbounded = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: None, adaptive: false };
    for (light_endpoints, light_preferred) in [(vec![], None), (vec![unbounded], Some(unbounded.id))] {
        let gate = gate();
        let (a, b) = (endpoint(1), endpoint(1));
        let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
        let busy_b = gate.acquire(request(&[b, a], user(), 0)).await.expect("dispatched");
        let (light, heavy) = (user(), user());
        gate.lock().charge_scope(heavy, 10_000.0);
        let held = |order: Vec<GateEndpoint>, scope, preferred| {
            let gate = gate.clone();
            let mut req = request(&order, scope, 0);
            req.ttl = Duration::from_secs(30);
            req.preferred = preferred;
            tokio::spawn(async move { gate.acquire(req).await.map(|p| (p.endpoint(), p)) })
        };
        let retry = held([light_endpoints.clone(), vec![a, b]].concat(), light, light_preferred);
        until_held(&gate, 1).await;
        let on_b = held(vec![b, a], heavy, Some(b.id));
        until_held(&gate, 2).await;

        drop(busy_b);
        let (endpoint, _permit) = retry.await.expect("task").expect("released");
        assert_eq!(endpoint, Some(b.id), "the lighter user goes first, to B ({light_preferred:?})");
        assert_eq!(gate.stats().queue_depth, 1);
        drop(busy_a);
        let _ = on_b.await;
    }
}

#[tokio::test]
async fn an_arrival_whose_engine_is_full_waits_for_it_rather_than_take_another() {
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    assert_eq!(busy_a.endpoint(), Some(a.id));
    // Its session lives on A, which is full; B is free. It is held.
    let turn = spawn_acquire(&gate, &[a, b], 0);
    until_held(&gate, 1).await;
    drop(busy_a);
    let permit = turn.await.expect("task").expect("released");
    assert_eq!((permit.endpoint(), permit.outcome), (Some(a.id), GateOutcome::Held), "A freed: it went home");
    // With no engine of its own, the same arrival takes B at once.
    let mut req = request(&[a, b], user(), 0);
    req.preferred = None;
    let other = gate.acquire(req).await.expect("dispatched");
    assert_eq!((other.endpoint(), other.outcome), (Some(b.id), GateOutcome::Immediate));
}

#[tokio::test]
async fn a_grace_that_ends_releases_the_waiter_though_no_slot_frees() {
    // B stays idle and A stays full: nothing frees, nothing is read. The
    // gate's own timer releases the waiter to B when its wait ends — here
    // the last stretch of a two-second hold, one second in.
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let started = Instant::now();
    let turn = {
        let gate = gate.clone();
        let mut req = request(&[a, b], user(), 0);
        req.ttl = Duration::from_secs(2);
        tokio::spawn(async move { gate.acquire(req).await })
    };
    until_held(&gate, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(gate.stats().queue_depth, 1, "within its wait it keeps waiting for A");
    let permit = turn.await.expect("task").expect("released");
    assert_eq!((permit.endpoint(), permit.outcome), (Some(b.id), GateOutcome::Held));
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(1) && waited < Duration::from_millis(1800), "released at its wait's end, not its deadline: {waited:?}");
}

#[tokio::test]
async fn an_earlier_grace_end_is_not_hidden_by_a_later_timer() {
    // A long hold's wait for A ends five seconds from now; a more important
    // turn with a two-second hold arrives after it, and its wait for A ends
    // one second after it arrived. The timer the first wait set is later:
    // the second must get its own, and take B when its wait ends — not
    // time out waiting for the first timer.
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let long = spawn_acquire(&gate, &[a, b], 0);
    until_held(&gate, 1).await;
    let started = Instant::now();
    let short = {
        let gate = gate.clone();
        let mut req = request(&[a, b], user(), -1);
        req.ttl = Duration::from_secs(2);
        tokio::spawn(async move { gate.acquire(req).await })
    };
    let permit = short.await.expect("task").expect("released at its wait's end");
    assert_eq!(permit.endpoint(), Some(b.id));
    assert!(started.elapsed() < Duration::from_millis(1800), "{:?}", started.elapsed());
    long.abort();
}

#[tokio::test]
async fn an_arrival_never_takes_an_engine_a_more_important_waiter_turned_down() {
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let busy_b = gate.acquire(request(&[b, a], user(), 0)).await.expect("dispatched");
    // An interactive turn of a session on A is held; B frees and it turns
    // B down for A.
    let interactive = spawn_acquire(&gate, &[a, b], 0);
    until_held(&gate, 1).await;
    drop(busy_b);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1, "B is free, the interactive turn waits for A");
    // A background turn of a session on B arrives: B is free and its own,
    // but a more important turn is waiting — it queues behind it.
    let background = spawn_acquire(&gate, &[b, a], 20);
    until_held(&gate, 2).await;
    // A frees: the interactive turn goes home, and only then the
    // background one takes B.
    drop(busy_a);
    let first = interactive.await.expect("task").expect("released");
    assert_eq!(first.endpoint(), Some(a.id));
    let second = background.await.expect("task").expect("released");
    assert_eq!(second.endpoint(), Some(b.id));
}

#[tokio::test]
async fn an_arrival_whose_turn_is_now_goes_out_and_is_never_counted_held() {
    // An interactive turn waits for A and turns B down; an arrival more
    // important than it, whose own engine is B, goes through the queue —
    // and out to B in that same pass: it never waited.
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let interactive = spawn_acquire(&gate, &[a, b], 0);
    until_held(&gate, 1).await;
    let held_before = gate.stats().held_total;
    let urgent = gate.acquire(request(&[b, a], user(), -1)).await.expect("its turn");
    assert_eq!((urgent.endpoint(), urgent.outcome, urgent.waited), (Some(b.id), GateOutcome::Immediate, Duration::ZERO));
    assert_eq!(gate.stats().held_total, held_before, "not counted as held");
    drop(busy_a);
    assert_eq!(interactive.await.expect("task").expect("released").endpoint(), Some(a.id));
}

#[tokio::test]
async fn a_full_hold_budget_never_refuses_what_an_idle_engine_takes() {
    // The process-wide budget is full (another pool holds its one
    // waiter). An arrival whose own engine A is full could wait for it —
    // but may not be held; B is idle, so it takes B rather than being
    // refused.
    let gate = Arc::new(DispatchGate::new(GateSettings { max_held: 1, ..GateSettings::default() }));
    let (a, b, other) = (endpoint(1), endpoint(1), endpoint(1));
    let _busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    let _busy_other = gate.acquire(request(&[other], user(), 0)).await.expect("dispatched");
    let elsewhere = spawn_acquire(&gate, &[other], 0);
    until_held(&gate, 1).await;
    let permit = gate.acquire(request(&[a, b], user(), 0)).await.expect("not refused while B is idle");
    assert_eq!((permit.endpoint(), permit.outcome), (Some(b.id), GateOutcome::Immediate));
    // Positive control: with no engine free it is refused.
    let mut req = request(&[a, b], user(), 0);
    req.ttl = Duration::from_millis(50);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Overloaded);
    elsewhere.abort();
}

#[tokio::test]
async fn a_request_that_may_not_wait_takes_any_free_engine_in_its_turn_or_is_refused() {
    let sheddable = |order: &[GateEndpoint]| {
        let mut req = request(order, user(), 30);
        req.sheddable = true;
        req
    };
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let busy_a = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    // Nobody held: a sheddable turn whose engine is full takes the free
    // one at once — it cannot wait for its own.
    let shed_ok = gate.acquire(sheddable(&[a, b])).await.expect("dispatched");
    assert_eq!((shed_ok.endpoint(), shed_ok.outcome), (Some(b.id), GateOutcome::Immediate));
    drop(shed_ok);
    // A more important turn waits for A and turns B down: the sheddable
    // turn, behind it, may not take B and may not wait — refused.
    let interactive = spawn_acquire(&gate, &[a, b], 0);
    until_held(&gate, 1).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.acquire(sheddable(&[b, a])).await.unwrap_err().reason, GateRefusal::Shed);
    assert_eq!(gate.stats().queue_depth, 1, "the refused turn left nothing queued");
    // Positive control: a sheddable turn MORE important than the waiter
    // takes the engine it turned down, at once.
    let mut urgent = sheddable(&[b, a]);
    urgent.rank = Some(-1);
    let urgent = gate.acquire(urgent).await.expect("its turn");
    assert_eq!((urgent.endpoint(), urgent.outcome), (Some(b.id), GateOutcome::Immediate));
    drop(busy_a);
    assert_eq!(interactive.await.expect("task").expect("released").endpoint(), Some(a.id));
}

/// Two endpoints of limit one, `lo` sorting before `hi`, each with room or
/// not, and nothing queued yet.
fn two_endpoints(room_lo: bool, room_hi: bool) -> (Inner, Uuid, Uuid) {
    let (x, y) = (Uuid::new_v4(), Uuid::new_v4());
    let (lo, hi) = if x < y { (x, y) } else { (y, x) };
    let mut inner = Inner { load_max_age: Duration::from_secs(30), ..Inner::default() };
    for (id, room) in [(lo, room_lo), (hi, room_hi)] {
        inner.limits.insert(id, 1);
        inner.in_flight.insert(id, u32::from(!room));
    }
    (inner, lo, hi)
}

fn waiter(rank: i32, scope: FairnessScope, order: &[Uuid], affinity_ends: Instant, seq: u64) -> Waiter {
    Waiter {
        over_limit: false,
        rank,
        class_id: None,
        scope,
        order: order.to_vec(),
        preferred: order.first().copied(),
        affinity_ends,
        passed_over_at: None,
        charge: 0.0,
        seq,
        place: seq,
        resend_key: None,
        since: Instant::now(),
        tx: oneshot::channel().0,
    }
}

fn consumed(inner: &mut Inner, scope: FairnessScope, weighted: f64) {
    inner.counters.insert(scope, Counter { weighted, active: 0 });
}

#[test]
fn a_waiter_goes_to_its_own_endpoint_not_the_one_whose_id_sorts_first() {
    let (mut inner, lo, hi) = two_endpoints(true, true);
    let now = Instant::now();
    inner.queues.insert(vec![lo, hi], vec![waiter(0, user(), &[hi, lo], now + Duration::from_secs(60), 1)]);
    assert_eq!(released(&mut inner, now).map(|(_, e)| e), Some(hi));
}

/// `lo` full, `hi` with room; the lighter user's session is on `lo`, the
/// heavier one's on `hi`; both may wait for minutes.
fn light_on_lo_heavy_on_hi(now: Instant, light_ends: Instant) -> (Inner, Uuid, Uuid) {
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let (light, heavy) = (user(), user());
    consumed(&mut inner, light, 10.0);
    consumed(&mut inner, heavy, 500.0);
    inner.queues.insert(
        vec![lo, hi],
        vec![
            waiter(0, light, &[lo, hi], light_ends, 1),
            waiter(0, heavy, &[hi, lo], now + Duration::from_secs(600), 2),
        ],
    );
    (inner, lo, hi)
}

fn released(inner: &mut Inner, at: Instant) -> Option<(usize, Uuid)> {
    let room = inner.room();
    inner.next_release(at, &room, &mut std::collections::HashSet::new()).map(|(_, i, e)| (i, e))
}

#[test]
fn a_passed_over_waiter_keeps_its_engine_for_one_grace_then_takes_any() {
    // However long either has waited, the first release that could take
    // the lighter user elsewhere does not: the grace starts there.
    let now = Instant::now();
    let (mut inner, lo, hi) = light_on_lo_heavy_on_hi(now, now + Duration::from_secs(600));
    assert_eq!(released(&mut inner, now), Some((1, hi)), "the session cached on `hi` goes first");
    let passed = |inner: &Inner| inner.queues[&vec![lo, hi]].iter().map(|w| w.passed_over_at).collect::<Vec<_>>();
    assert_eq!(passed(&inner), [Some(now), None], "the lighter one was passed over; the heavier one was not");
    let later = now + AFFINITY_GRACE - Duration::from_millis(1);
    assert_eq!(released(&mut inner, later), Some((1, hi)), "still within its grace");
    assert_eq!(passed(&inner), [Some(now), None], "the grace runs from the FIRST pass");
    assert_eq!(released(&mut inner, now + AFFINITY_GRACE), Some((0, hi)), "after it, the lighter user goes first");
}


#[test]
fn only_a_winner_on_its_own_engine_passes_over_and_only_for_that_engine() {
    let now = Instant::now();
    let far = now + Duration::from_secs(600);
    let sorted = |a: Uuid, b: Uuid| if a < b { (a, b) } else { (b, a) };
    let mut inner = Inner { load_max_age: Duration::from_secs(30), ..Inner::default() };
    // Two pools — two tenants' engines, as like as not — each with a full
    // `lo` and an `hi` with room.
    let mut pools = Vec::new();
    for _ in 0..2 {
        let (lo, hi) = sorted(Uuid::new_v4(), Uuid::new_v4());
        for (id, busy) in [(lo, 1), (hi, 0)] {
            inner.limits.insert(id, 1);
            inner.in_flight.insert(id, busy);
        }
        pools.push((lo, hi));
    }
    let [(lo1, hi1), (lo2, hi2)] = [pools[0], pools[1]];
    let (heavy, lighter, lightest) = (user(), user(), user());
    consumed(&mut inner, heavy, 500.0);
    consumed(&mut inner, lighter, 50.0);
    consumed(&mut inner, lightest, 5.0);
    // Pool 1: the heavy user's session is on `hi1` and keeps its engine;
    // the lighter one's is on the full `lo1`. Pool 2: the lightest user's
    // session is on the full `lo2`, headed for `hi2`.
    inner.queues.insert(vec![lo1, hi1], vec![waiter(0, heavy, &[hi1, lo1], far, 1), waiter(0, lighter, &[lo1, hi1], far, 2)]);
    inner.queues.insert(vec![lo2, hi2], vec![waiter(0, lightest, &[lo2, hi2], far, 3)]);
    let passed = |inner: &Inner, key: Vec<Uuid>| inner.queues[&key].iter().map(|w| w.passed_over_at).collect::<Vec<_>>();

    assert_eq!(released(&mut inner, now), Some((0, hi1)), "the heavy user keeps its engine");
    assert_eq!(passed(&inner, vec![lo1, hi1]), [None, Some(now)], "passed over for `hi1`: the lighter one");
    assert_eq!(passed(&inner, vec![lo2, hi2]), [None], "headed for `hi2`, nobody passed it over");

    // Both would miss: the lighter one, which would have gone, waits for
    // its own engine and starts its grace; the heavier one, behind it, is
    // not sent to the engine it turned down either, and its grace starts
    // at the same moment — the engine could have taken it too.
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let (a, b) = (user(), user());
    consumed(&mut inner, a, 5.0);
    consumed(&mut inner, b, 50.0);
    inner.queues.insert(vec![lo, hi], vec![waiter(0, a, &[lo, hi], far, 1), waiter(0, b, &[lo, hi], far, 2)]);
    assert_eq!(released(&mut inner, now), None, "both miss: `hi` stays free for one grace");
    assert_eq!(passed(&inner, vec![lo, hi]), [Some(now), Some(now)], "both graces start: one grace in all");
    assert_eq!(released(&mut inner, now + AFFINITY_GRACE), Some((0, hi)), "then the lighter takes it");

    // Three replicas in one pool: `lo` full, `y` and `hi` with room. The
    // heavy user keeps `hi`; the lighter one, whose own `lo` is full, is
    // headed for `y` — not passed over for `hi`, which it was not going to.
    let y = Uuid::new_v4();
    let (mut inner, lo, hi) = two_endpoints(false, true);
    inner.limits.insert(y, 1);
    inner.in_flight.insert(y, 0);
    let mut key = vec![lo, y, hi];
    key.sort_unstable();
    let (light, heavy) = (user(), user());
    consumed(&mut inner, light, 5.0);
    consumed(&mut inner, heavy, 500.0);
    inner.queues.insert(key.clone(), vec![waiter(0, heavy, &[hi, lo, y], far, 1), waiter(0, light, &[lo, y, hi], far, 2)]);
    assert_eq!(released(&mut inner, now), Some((0, hi)), "the heavy user keeps its engine");
    assert_eq!(passed(&inner, key), [None, None], "the lighter one was headed for `y`");
}

#[test]
fn in_the_last_stretch_of_its_hold_a_waiter_takes_any_engine() {
    let now = Instant::now();
    let (mut inner, _, hi) = light_on_lo_heavy_on_hi(now, now + Duration::from_millis(1));
    assert_eq!(released(&mut inner, now), Some((1, hi)), "a millisecond before, it still waits for its own");
    let (mut inner, _, hi) = light_on_lo_heavy_on_hi(now, now);
    assert_eq!(released(&mut inner, now), Some((0, hi)), "from then on, it takes the first engine free");
}

#[test]
fn the_grace_never_reaches_into_the_last_stretch_of_a_hold() {
    let t = Instant::now();
    // A long hold gives up its engine one grace before its deadline …
    assert_eq!(affinity_ends(t, Duration::from_secs(12)), t + Duration::from_secs(7));
    // … a short one at half its hold, so the grace never outweighs the hold.
    assert_eq!(affinity_ends(t, Duration::from_secs(8)), t + Duration::from_secs(4));
    assert_eq!(affinity_ends(t, AFFINITY_GRACE * 2), t + AFFINITY_GRACE);
    // A hold too long to be an instant waits for its engine not at all —
    // and does not panic.
    assert_eq!(affinity_ends(t, Duration::MAX), t);
}

#[test]
fn no_cache_puts_a_lesser_class_ahead() {
    // The interactive turn's engine is full; the background turn's has
    // room. The interactive one waits for its own engine for a grace, and
    // the background one does not take the engine it turned down; after
    // the grace the interactive one goes first — to the other engine.
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let now = Instant::now();
    let later = now + Duration::from_secs(600);
    inner.queues.insert(
        vec![lo, hi],
        vec![waiter(20, user(), &[hi, lo], later, 1), waiter(0, user(), &[lo, hi], later, 2)],
    );
    assert_eq!(released(&mut inner, now), None);
    assert_eq!(released(&mut inner, now + AFFINITY_GRACE - Duration::from_millis(1)), None);
    assert_eq!(released(&mut inner, now + AFFINITY_GRACE), Some((1, hi)));
}

#[test]
fn a_waiter_whose_engine_is_full_leaves_an_idle_engine_idle_for_one_grace_then_takes_it() {
    let now = Instant::now();
    let (mut inner, lo, hi) = two_endpoints(false, true);
    inner.queues.insert(vec![lo, hi], vec![waiter(0, user(), &[lo, hi], now + Duration::from_secs(600), 1)]);
    assert_eq!(released(&mut inner, now), None, "`lo` is its engine: it waits for it");
    assert_eq!(inner.grace_wake, Some(now + AFFINITY_GRACE), "and the queue is looked at again when the grace ends");
    let held_since = |inner: &Inner| inner.queues[&vec![lo, hi]][0].passed_over_at;
    assert_eq!(held_since(&inner), Some(now));
    inner.grace_wake = None;
    let just_before = now + AFFINITY_GRACE - Duration::from_millis(1);
    assert_eq!(released(&mut inner, just_before), None);
    assert_eq!(held_since(&inner), Some(now), "the grace runs from the first time, not from the latest");
    assert_eq!(released(&mut inner, now + AFFINITY_GRACE), Some((0, hi)));
    // Its own engine freeing within the grace serves it there.
    let (mut inner, lo, hi) = two_endpoints(true, true);
    inner.queues.insert(vec![lo, hi], vec![waiter(0, user(), &[lo, hi], now + Duration::from_secs(600), 1)]);
    assert_eq!(released(&mut inner, now), Some((0, lo)));
    // A short hold waits only until its last stretch begins.
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let ends = now + Duration::from_secs(2);
    inner.queues.insert(vec![lo, hi], vec![waiter(0, user(), &[lo, hi], ends, 1)]);
    assert_eq!(released(&mut inner, now), None);
    assert_eq!(inner.grace_wake, Some(ends), "the wake is the earlier of the grace and the last stretch");
    assert_eq!(released(&mut inner, ends), Some((0, hi)));
}

#[test]
fn another_waiters_wait_never_runs_a_waiter_out() {
    // The interactive turn waits for its full `lo` and closes `hi`; the
    // background turn's own engine is `hi`. Until the last stretch of its
    // hold it waits behind the interactive one; in it, it takes `hi`.
    let now = Instant::now();
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let background_ends = now + Duration::from_secs(2);
    inner.queues.insert(
        vec![lo, hi],
        vec![waiter(0, user(), &[lo, hi], now + Duration::from_secs(600), 1), waiter(20, user(), &[hi, lo], background_ends, 2)],
    );
    assert_eq!(released(&mut inner, now), None, "class order: it waits behind the interactive turn");
    assert_eq!(inner.grace_wake, Some(background_ends.min(now + AFFINITY_GRACE)), "woken for its last stretch");
    assert_eq!(released(&mut inner, background_ends), Some((1, hi)), "its last stretch is not spent waiting");
}

#[test]
fn a_waiter_with_no_engine_of_its_own_takes_any_at_once() {
    let now = Instant::now();
    let (mut inner, lo, hi) = two_endpoints(false, true);
    let mut w = waiter(0, user(), &[lo, hi], now + Duration::from_secs(600), 1);
    w.preferred = None;
    inner.queues.insert(vec![lo, hi], vec![w]);
    assert_eq!(released(&mut inner, now), Some((0, hi)));
    assert_eq!(inner.grace_wake, None);
}

#[test]
fn what_a_waiter_turns_down_closes_only_its_own_engines() {
    // Pool 1's interactive turn waits for its full `lo1` and turns `hi1`
    // down; a background turn of another pool, on other engines, still
    // goes to its own free one.
    let now = Instant::now();
    let far = now + Duration::from_secs(600);
    let (mut inner, lo1, hi1) = two_endpoints(false, true);
    let other = Uuid::new_v4();
    inner.limits.insert(other, 1);
    inner.in_flight.insert(other, 0);
    inner.queues.insert(vec![lo1, hi1], vec![waiter(0, user(), &[lo1, hi1], far, 1)]);
    inner.queues.insert(vec![other], vec![waiter(20, user(), &[other], far, 2)]);
    assert_eq!(released(&mut inner, now).map(|(_, e)| e), Some(other));
}

proptest! {
    /// Whoever is over their limit never goes before someone within it
    /// who could take an engine, whatever the classes, the wait or the
    /// consumption; and never to an engine a waiter within its limit is
    /// keeping for itself. NOT claimed: that one over its limit goes at all.
    #[test]
    fn nobody_over_their_limit_goes_before_anybody_within_it(
        room in prop_oneof![Just((true, false)), Just((false, true)), Just((true, true))],
        waiters in proptest::collection::vec(
            (any::<bool>(), 0i32..3, any::<bool>(), 0u32..1000, any::<bool>(), any::<bool>()), 1..12),
    ) {
        let (mut inner, lo, hi) = two_endpoints(room.0, room.1);
        let now = Instant::now() + Duration::from_secs(60);
        let mut queue = Vec::new();
        for (seq, (over, rank, on_lo, used, grace_over, last_stretch)) in waiters.iter().copied().enumerate() {
            let scope = user();
            consumed(&mut inner, scope, f64::from(used));
            let order = if on_lo { [lo, hi] } else { [hi, lo] };
            let ends = if last_stretch { now } else { now + Duration::from_secs(600) };
            let mut w = waiter(rank, scope, &order, ends, seq as u64);
            if over {
                w.over_limit = true;
                w.preferred = None;
            } else if grace_over {
                w.passed_over_at = Some(now - AFFINITY_GRACE);
            }
            queue.push(w);
        }
        let within = queue.iter().filter(|w| !w.over_limit).count();
        let everyone_over = within == 0;
        inner.queues.insert(vec![lo, hi], queue);
        match released(&mut inner, now) {
            Some((index, _)) => prop_assert_eq!(inner.queues[&vec![lo, hi]][index].over_limit, everyone_over),
            // Every engine with room is kept by somebody within the limit.
            None => prop_assert!(!everyone_over),
        }
    }

    /// Whatever waits, on whatever engine: a release is of the most
    /// important class waiting, to an endpoint with room — its own when its
    /// own has room — and never sends a waiter away from its own engine
    /// within its grace. Nothing is released exactly when every waiter of
    /// that class is still waiting for its own full engine. NOT claimed:
    /// anything about pools that share no engine (each is its own order).
    #[test]
    fn a_release_keeps_the_class_order_and_waits_for_the_sessions_engine(
        room in prop_oneof![Just((true, false)), Just((false, true)), Just((true, true))],
        waiters in proptest::collection::vec((0i32..3, any::<bool>(), 0u32..1000, any::<bool>()), 1..12),
    ) {
        let (mut inner, lo, hi) = two_endpoints(room.0, room.1);
        let now = Instant::now() + Duration::from_secs(60);
        let mut queue = Vec::new();
        for (seq, (rank, on_lo, used, grace_over)) in waiters.iter().copied().enumerate() {
            let scope = user();
            consumed(&mut inner, scope, f64::from(used));
            let order = if on_lo { [lo, hi] } else { [hi, lo] };
            let mut w = waiter(rank, scope, &order, now + Duration::from_secs(600), seq as u64);
            if grace_over {
                w.passed_over_at = Some(now - AFFINITY_GRACE);
            }
            queue.push(w);
        }
        let has_room = |id: Uuid| if id == lo { room.0 } else { room.1 };
        let would_miss = |w: &Waiter| !has_room(w.order[0]) && w.passed_over_at.is_none_or(|t| now < t + AFFINITY_GRACE);
        let top = queue.iter().map(|w| w.rank).min().expect("non-empty");
        let top_all_miss = queue.iter().filter(|w| w.rank == top).all(would_miss);
        inner.queues.insert(vec![lo, hi], queue);

        let released = released(&mut inner, now);
        prop_assert_eq!(released.is_none(), top_all_miss);
        if let Some((index, endpoint)) = released {
            let w = &inner.queues[&vec![lo, hi]][index];
            prop_assert_eq!(w.rank, top);
            prop_assert!(has_room(endpoint));
            if has_room(w.order[0]) {
                prop_assert_eq!(endpoint, w.order[0]);
            }
            prop_assert!(!would_miss(w));
        }
    }
}

#[tokio::test]
async fn one_reading_does_not_let_a_whole_backlog_out() {
    // A reading is a snapshot. An endpoint bounded only by its engine's own
    // queue would otherwise empty the gateway's entire backlog into it on
    // the strength of one "there is room" — burying the bound the operator
    // set until the next poll notices.
    let gate = gate();
    // "Send nothing while anything is waiting there" — the strictest
    // setting an operator can give, and the one that shows the accounting.
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(0), adaptive: false };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 0, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );

    // The engine's queue is empty, so one goes out.
    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(first.outcome, GateOutcome::Immediate);
    // And now it is not empty any more, whatever the last reading said.
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);

    // A fresh reading replaces the estimate with what the engine says. Taken
    // the way the poller takes one: the mark is read at the same instant,
    // so what went out before it is the engine's business, not ours.
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None,
            waiting: 0,
            running: None,
            kv_usage: None,
            read_at: Instant::now(),
            mark: gate.dispatch_mark(ep.id),
            counters: Default::default(),
        },
    );
    let next = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(next.outcome, GateOutcome::Immediate);
    drop(first);
    drop(next);
}

#[tokio::test]
async fn one_pool_cannot_take_every_hold_the_gateway_has() {
    // The process-wide budget is a shared resource; a single saturated pool
    // filling it would refuse another tenant's briefly-busy endpoint through
    // a knob that tenant cannot see.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 1,
        ..GateSettings::default()
    }));
    let (hog, other) = (endpoint(1), endpoint(1));
    let _busy_hog = gate.acquire(request(&[hog], user(), 0)).await.expect("dispatched");
    let _busy_other = gate.acquire(request(&[other], user(), 0)).await.expect("dispatched");

    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[hog], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // That pool has taken its share and refuses more...
    let mut more_of_the_same = request(&[hog], user(), 0);
    more_of_the_same.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(more_of_the_same).await.unwrap_err().reason, GateRefusal::Overloaded);
    // ...while the other pool can still hold one, which is the point.
    let mut elsewhere = request(&[other], user(), 0);
    elsewhere.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(elsewhere).await.unwrap_err().reason, GateRefusal::Timeout);
    let _ = held.await;
}

#[tokio::test]
async fn one_pool_is_one_queue_whatever_order_its_endpoints_arrive_in() {
    // Routing hands the same replicas over in a per-request order — session
    // affinity, weighted round-robin, the breaker's health reorder. Keyed as
    // given, one pool would split into a queue per permutation, each taking
    // its own share of the process-wide hold budget: the bound would be
    // worth as many holds as the pool can be spelled.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 8,
        max_held_per_pool: 1,
        ..GateSettings::default()
    }));
    let (a, b) = (endpoint(1), endpoint(1));
    let both = [a, b];
    let _busy_a = gate.acquire(request(&both, user(), 0)).await.expect("dispatched");
    let _busy_b = gate.acquire(request(&[b, a], user(), 0)).await.expect("dispatched");

    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&both, user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // The pool has taken its one share. Named the other way round, it is the
    // same pool and has still taken it.
    let mut reversed = request(&[b, a], user(), 0);
    reversed.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(reversed).await.unwrap_err().reason, GateRefusal::Overloaded);
    let _ = held.await;
}

#[tokio::test]
async fn a_request_that_is_over_stops_counting_against_the_engines_queue() {
    // The provisional charge stands in for a request that has reached the
    // engine but not yet the gauge that reports it. Once it is over it is in
    // neither, so it comes back off. Left standing, a gateway busy between
    // two polls would read an idle engine as over its threshold and hold
    // everything until the next reading.
    let gate = gate();
    let ep = GateEndpoint {
        id: Uuid::new_v4(),
        max_in_flight: Some(1),
        waiting_threshold: Some(0),
        adaptive: false,
    };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 0, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );

    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    drop(first);
    // Same reading, and the engine is idle again on both counts.
    let next = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(next.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn an_endpoint_with_requests_waiting_on_it_is_not_forgotten() {
    // Taking a replica out of the configuration while requests wait on it
    // must not make it look free: releasing that queue would send the flood
    // straight at the engine the operator just disabled.
    let gate = gate();
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(0), adaptive: false };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 5, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1);

    gate.retain_endpoints(&std::collections::HashSet::new(), &std::collections::HashSet::new());
    gate.reconsider();
    assert_eq!(gate.stats().queue_depth, 1, "the waiter was not released to a dropped endpoint");
    let _ = waiting.await;
}

#[tokio::test]
async fn a_bound_an_operator_cleared_stops_being_applied_to_whoever_is_queued() {
    // Nothing brings a queued request back to the gate to be re-judged: a
    // later request for the same endpoint now takes the ungated fast path,
    // which touches no state at all. So the release path would go on
    // measuring the waiter against a limit that no longer exists, and it
    // would sit out its whole deadline beside requests going straight out.
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1);

    // The endpoint is still there; what it declares is not.
    let live: std::collections::HashSet<Uuid> = [ep.id].into_iter().collect();
    gate.retain_endpoints(&live, &std::collections::HashSet::new());
    gate.reconsider();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        gate.stats().queue_depth,
        0,
        "the waiter is still being judged by a bound that is gone"
    );
    drop(busy);
    let _ = held.await;
}

#[tokio::test]
async fn an_endpoint_that_has_never_reported_is_bounded_by_in_flight_alone() {
    // A metrics read that never arrived must not read as "no headroom" —
    // that would stall a healthy pool over a monitoring outage.
    let gate = gate();
    let ep = GateEndpoint {
        id: Uuid::new_v4(),
        max_in_flight: Some(1),
        waiting_threshold: Some(0),
        adaptive: false,
    };
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn a_second_endpoint_takes_what_the_first_cannot() {
    let gate = gate();
    let (a, b) = (endpoint(1), endpoint(1));
    let first = gate.acquire(request(&[a, b], user(), 0)).await.expect("dispatched");
    // No engine of its own to wait for (one whose own engine is full waits
    // for it first: `an_arrival_whose_engine_is_full_waits_for_it_rather_than_take_another`).
    let mut req = request(&[a, b], user(), 0);
    req.preferred = None;
    let second = gate.acquire(req).await.expect("dispatched");
    assert_eq!(first.endpoint(), Some(a.id));
    assert_eq!((second.endpoint(), second.outcome), (Some(b.id), GateOutcome::Immediate), "the full endpoint is skipped");
}

#[tokio::test]
async fn a_caller_that_gives_up_does_not_take_a_sibling_out_of_the_queue() {
    // One user, two requests waiting. The first gives up at its own deadline;
    // the second must still be released when a slot frees. Identifying a
    // waiter by its scope rather than by itself would remove the sibling
    // here, leaving a caller queued that nothing can ever release.
    let gate = gate();
    let ep = endpoint(1);
    let scope = user();
    let busy = gate.acquire(request(&[ep], scope, 10)).await.expect("dispatched");

    // The patient one queues FIRST, so the one that gives up is not the
    // oldest of its scope — which is exactly the case a scope-keyed removal
    // gets wrong.
    let patient = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], scope, 10)).await }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let impatient = tokio::spawn({
        let gate = gate.clone();
        async move {
            let mut req = request(&[ep], scope, 10);
            req.ttl = Duration::from_millis(40);
            gate.acquire(req).await.map(|_| ())
        }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(gate.stats().queue_depth, 2);

    // The first deadline passes with the slot still held.
    assert_eq!(impatient.await.expect("task").unwrap_err().reason, GateRefusal::Timeout);
    assert_eq!(gate.stats().queue_depth, 1, "the sibling is still queued");

    drop(busy);
    let permit = patient.await.expect("task").expect("the sibling is released");
    drop(permit);
}

#[test]
fn every_refusal_says_which_one_it_was() {
    // The word reaches the audit row's category and the operator's log. Two
    // refusals that read the same are two outages that cannot be told apart.
    let words: Vec<&str> = [
        GateRefusal::Shed,
        GateRefusal::Timeout,
        GateRefusal::Overloaded,
        GateRefusal::ShuttingDown,
        GateRefusal::Superseded,
    ]
    .iter()
    .map(|r| r.as_str())
    .collect();
    assert_eq!(words, ["shed", "queue_timeout", "gateway_saturated", "shutting_down", "superseded"]);
}

#[tokio::test]
async fn output_is_charged_by_what_it_costs_and_by_the_workspaces_share() {
    // Generating is the scarce work, so an output token counts for more than
    // an input one; a workspace with a bigger share pays proportionally less
    // for the same work. Both factors decide who waits, so both are pinned.
    let gate = gate();
    let ep = endpoint(4);
    let scope = user();
    let mut req = request(&[ep], scope, 10);
    req.weight = 2;
    req.output_weight = 3.0;
    req.input_tokens = 100;
    let permit = gate.acquire(req).await.expect("dispatched");
    // Admission: 100 input tokens over a share of 2.
    assert_eq!(gate.lock().counters.get(&scope).expect("counted").weighted, 50.0);
    permit.charge_output(20);
    // Plus 20 output tokens at 3× an input token, over the same share.
    assert_eq!(gate.lock().counters.get(&scope).expect("counted").weighted, 80.0);
    drop(permit);
}

#[tokio::test]
async fn a_caller_gone_before_its_turn_comes_does_not_wedge_the_release() {
    // The other cancellation order: the caller is already gone when the slot
    // frees. Its place went with it, so the release finds nobody to hand
    // the slot to — and must neither deadlock nor lose the endpoint.
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    waiting.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    drop(busy);
    assert_eq!(gate.stats().in_flight, 0);
    assert_eq!(gate.stats().queue_depth, 0);
    // The gate still works: it neither deadlocked nor lost the endpoint.
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn a_slot_offered_to_a_receiver_already_gone_goes_back_without_deadlocking() {
    // A caller's place leaves the queue with it (`QueuedGuard`), so a
    // hand-over to a receiver that is gone takes a waiter put there by
    // hand. It must still be undone where it was made — inside the gate's
    // own lock, where the grant's own release would deadlock.
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    {
        let mut inner = gate.lock();
        inner.seq += 1;
        let seq = inner.seq;
        inner.held += 1;
        inner.queues.entry(vec![ep.id]).or_default().push(waiter(0, user(), &[ep.id], Instant::now(), seq));
    }
    drop(busy);
    assert_eq!((gate.stats().in_flight, gate.stats().queue_depth), (0, 0));
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
}

#[tokio::test]
async fn an_endpoint_the_configuration_dropped_is_forgotten_unless_it_is_busy() {
    let gate = gate();
    let (gone, kept) = (endpoint(1), endpoint(1));
    let running = gate.acquire(request(&[gone], user(), 0)).await.expect("dispatched");
    gate.record_load(
        kept.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 1, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let _ = gate.acquire(request(&[kept], user(), 0)).await.expect("dispatched");

    // Neither is in the configuration any more — but one still has work in
    // flight, and its permit will come back looking for its counter.
    gate.retain_endpoints(&std::collections::HashSet::new(), &std::collections::HashSet::new());
    {
        let inner = gate.lock();
        assert!(inner.in_flight.contains_key(&gone.id), "the busy endpoint is kept");
        assert!(!inner.load.contains_key(&kept.id), "the idle one is forgotten");
    }
    drop(running);
    gate.retain_endpoints(&std::collections::HashSet::new(), &std::collections::HashSet::new());
    assert!(gate.lock().in_flight.is_empty(), "and forgotten once it is idle");
}

#[tokio::test]
async fn a_queue_held_against_an_expired_reading_is_looked_at_again() {
    // The endpoint is gated by the engine's own queue alone, so there is no
    // in-flight count of ours to release and no new reading arriving — the
    // two things that normally reconsider the queue. Without a periodic
    // nudge the waiters sit out their deadline while anything arriving
    // after the expiry goes straight out.
    let gate = Arc::new(DispatchGate::new(GateSettings {
        load_max_age: Duration::from_millis(40),
        ..GateSettings::default()
    }));
    let ep = GateEndpoint { id: Uuid::new_v4(), max_in_flight: None, waiting_threshold: Some(1), adaptive: false };
    gate.record_load(
        ep.id,
        EndpointLoad { ranks: 1, kv_capacity_tokens: None, waiting: 9, running: None, kv_usage: None, read_at: Instant::now(), mark: 0, counters: Default::default() },
    );
    let waiting = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|p| p.outcome) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1);

    // The reading ages out and nobody reports anything new.
    tokio::time::sleep(Duration::from_millis(50)).await;
    gate.reconsider();
    assert_eq!(waiting.await.expect("task"), Ok(GateOutcome::Held));
}

#[tokio::test]
async fn the_mark_a_reading_carries_counts_what_has_been_sent() {
    // A reading is only worth the count it is measured against: if the mark
    // does not move with dispatches, the difference between it and the live
    // counter is not what the engine's gauge has yet to see — it is a
    // constant, and the provisional accounting silently stops working.
    let gate = gate();
    let ep = endpoint(4);
    assert_eq!(gate.dispatch_mark(ep.id), 0);
    let first = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(gate.dispatch_mark(ep.id), 1);
    let second = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(gate.dispatch_mark(ep.id), 2);
    // And it does not wind back: it marks what was sent, not what is still
    // out — which is what the in-flight cap is for.
    drop(first);
    drop(second);
    assert_eq!(gate.dispatch_mark(ep.id), 2);
}

#[tokio::test]
async fn an_idle_users_counter_is_not_the_floor_an_arrival_is_lifted_to() {
    // The floor exists so a caller arriving from idle starts level with the
    // people who kept working. Measured across everyone the gate REMEMBERS
    // rather than everyone currently working, it would be the lowest
    // counter of anyone who has ever been here — so an arrival would be
    // lifted to nothing and go ahead of the caller it should queue behind.
    let gate = gate();
    let ep = endpoint(4);
    let (quiet, working, arriving) = (user(), user(), user());

    // Someone cheap goes out first, so the expensive one is not lifted to
    // their level: that leaves a low counter beside a high one.
    let done = gate.acquire(request(&[ep], quiet, 0)).await.expect("dispatched");
    let mut heavy = request(&[ep], working, 0);
    heavy.input_tokens = 1_000;
    let _busy = gate.acquire(heavy).await.expect("dispatched");
    // The cheap one stops. Its counter stays — someone else is still
    // working, so the gateway is not quiet and nothing is cleared.
    drop(done);

    // The newcomer starts level with the one still working.
    let _new = gate.acquire(request(&[ep], arriving, 0)).await.expect("dispatched");
    assert_eq!(
        gate.lock().counters.get(&arriving).map(|c| c.weighted),
        Some(1_000.0),
        "lifted to the counter of someone idle instead of someone working"
    );
}

#[tokio::test]
async fn a_request_that_never_ran_costs_its_caller_nothing() {
    // Refusals and give-ups charge nothing: the work was never done, and a
    // caller who was turned away must not fall behind for it.
    let gate = gate();
    let ep = endpoint(1);
    let (running, refused) = (user(), user());
    let busy = gate.acquire(request(&[ep], running, 10)).await.expect("dispatched");

    let mut shed = request(&[ep], refused, 20);
    shed.sheddable = true;
    shed.input_tokens = 10_000;
    assert_eq!(gate.acquire(shed).await.unwrap_err().reason, GateRefusal::Shed);

    let mut timed_out = request(&[ep], refused, 10);
    timed_out.input_tokens = 10_000;
    timed_out.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(timed_out).await.unwrap_err().reason, GateRefusal::Timeout);

    assert_eq!(gate.lock().counters.get(&refused).map(|c| c.weighted), None);
    drop(busy);
}

#[tokio::test]
async fn a_refused_wait_leaves_no_slot_behind() {
    let gate = gate();
    let ep = endpoint(1);
    let busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);
    // The engine is still holding exactly the one request that is running.
    assert_eq!(gate.stats().in_flight, 1);
    drop(busy);
    assert_eq!(gate.stats().in_flight, 0);
}

#[tokio::test]
async fn the_gateway_refuses_rather_than_holding_more_than_it_may() {
    let gate = Arc::new(DispatchGate::new(GateSettings {
        max_held: 1,
        ..GateSettings::default()
    }));
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(30);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Overloaded);
    let _ = held.await;
}

#[tokio::test]
async fn shutting_down_still_serves_what_it_can_serve_now() {
    // The replica stays in its load balancer's rotation for a few seconds
    // after SIGTERM. Refusing a request the pool has room for would make an
    // ordinary rolling restart look like an outage to everyone in flight.
    let gate = gate();
    let ep = endpoint(1);
    gate.begin_shutdown();
    let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    assert_eq!(permit.outcome, GateOutcome::Immediate);
    // ...but the next one, which would have to wait, is turned away at once.
    assert_eq!(
        gate.acquire(request(&[ep], user(), 0)).await.unwrap_err().reason,
        GateRefusal::ShuttingDown
    );
    drop(permit);
}

#[tokio::test]
async fn a_waiter_that_never_takes_its_slot_is_not_charged_for_it() {
    // The charge happens when the slot is handed over, so the caller that
    // vanishes in between must get it back — otherwise a client that keeps
    // disconnecting while queued falls behind for work nobody did.
    use std::task::{Context, Poll};

    let gate = gate();
    let ep = endpoint(1);
    let (running, ghost) = (user(), user());
    let busy = gate.acquire(request(&[ep], running, 0)).await.expect("dispatched");

    let mut waiting = Box::pin(async {
        let mut req = request(&[ep], ghost, 0);
        req.input_tokens = 5_000;
        gate.acquire(req).await.map(|_| ())
    });
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Pending));

    drop(busy);
    drop(waiting);
    let counted = gate.lock().counters.get(&ghost).map(|c| c.weighted).unwrap_or(0.0);
    assert_eq!(counted, 0.0, "the request never ran, so it costs nothing");
}

#[tokio::test]
async fn shutting_down_refuses_every_hold_instead_of_outliving_the_process() {
    let gate = gate();
    let ep = endpoint(1);
    let _busy = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.begin_shutdown();
    assert_eq!(held.await.expect("task").unwrap_err().reason, GateRefusal::ShuttingDown);
    assert_eq!(
        gate.acquire(request(&[ep], user(), 0)).await.unwrap_err().reason,
        GateRefusal::ShuttingDown
    );
    // Both refusals are counted: the one cleared from the queue and the
    // one never let in.
    assert_eq!(gate.stats().shutting_down_total, 2);
    assert_eq!(gate.stats().shed_total, 0, "a shutdown is not a shed");
}

#[tokio::test]
async fn a_user_arriving_beside_a_heavy_one_banks_no_credit() {
    // A user who was not here while someone else worked does not arrive with
    // a credit to spend: they start level with the users who kept working.
    let gate = gate();
    let ep = endpoint(2);
    let (heavy, newcomer) = (user(), user());
    let running = gate.acquire(request(&[ep], heavy, 10)).await.expect("dispatched");
    running.charge_output(5_000);

    let permit = gate.acquire(request(&[ep], newcomer, 10)).await.expect("dispatched");
    {
        let inner = gate.lock();
        let newcomer = inner.counters.get(&newcomer).expect("counted").weighted;
        let heavy = inner.counters.get(&heavy).expect("counted").weighted;
        assert_eq!(newcomer, heavy, "the newcomer starts level, not ahead");
    }
    drop(permit);
    drop(running);
}

#[tokio::test]
async fn a_slot_nobody_took_gives_back_both_the_charge_and_the_slot() {
    // The hand-over reserves before it sends: the waiter's scope is charged
    // and the slot started, then the grant goes out. A grant that is never
    // claimed — the caller disappeared between the two — must undo BOTH.
    // Left behind, the charge orders every later request against work that
    // never ran, and the slot stays out of service for the life of the
    // process.
    let gate = gate();
    let ep = endpoint(1);

    // Someone else keeps working throughout: consumption is dropped
    // wholesale once the gateway goes quiet, which would answer the
    // question without the refund ever running.
    let other = gate.acquire(request(&[endpoint(1)], user(), 0)).await.expect("dispatched");
    other.charge_output(5_000);

    let scope = user();
    let floor = gate.lock().active_floor(false);
    assert!(floor > 0.0, "the other caller has consumed something to come back to");
    {
        let mut inner = gate.lock();
        inner.charge_scope(scope, 12.0);
        inner.start(ep.id, scope);
    }
    assert_eq!(gate.lock().counters[&scope].weighted, floor + 12.0, "charged on reservation");
    assert_eq!(gate.stats().in_flight, 2);

    drop(SlotGrant { gate: Some(gate.clone()), endpoint: ep.id, scope, charge: 12.0 });

    assert_eq!(
        gate.lock().counters[&scope].weighted,
        floor,
        "the charge for a request that never ran is given back, and only that"
    );
    assert_eq!(gate.stats().in_flight, 1, "and the slot goes back to whoever is next");
    drop(other);
}

#[tokio::test]
async fn consumption_is_kept_while_anything_is_still_running() {
    // The busy period ends when the gateway holds NOTHING — not when the
    // queue happens to be empty. Forgetting while requests are in flight
    // would reset the order mid-flight and hand the next slot to whoever
    // asked most recently.
    let gate = gate();
    let ep = endpoint(2);
    let (heavy, other) = (user(), user());
    let running = gate.acquire(request(&[ep], heavy, 10)).await.expect("dispatched");
    running.charge_output(5_000);
    let second = gate.acquire(request(&[ep], other, 10)).await.expect("dispatched");

    // One finishes; nobody is waiting, but the other is still running.
    drop(second);
    assert!(
        gate.lock().counters.get(&heavy).is_some_and(|c| c.weighted > 0.0),
        "what the running caller consumed is still counted"
    );
    drop(running);
    assert!(gate.lock().counters.is_empty(), "and forgotten once nothing is left");
}

#[tokio::test]
async fn what_a_user_consumed_is_forgotten_once_the_gateway_goes_quiet() {
    let gate = gate();
    let ep = endpoint(1);
    let (heavy, later) = (user(), user());
    let running = gate.acquire(request(&[ep], heavy, 10)).await.expect("dispatched");
    running.charge_output(10_000);
    drop(running);

    // Nothing is in flight and nobody is waiting: that busy period is over.
    assert!(gate.lock().counters.is_empty());

    // So the next one starts level for everyone.
    let a = gate.acquire(request(&[ep], heavy, 10)).await.expect("dispatched");
    let inner_heavy = gate.lock().counters.get(&heavy).expect("counted").weighted;
    drop(a);
    let b = gate.acquire(request(&[ep], later, 10)).await.expect("dispatched");
    let inner_later = gate.lock().counters.get(&later).expect("counted").weighted;
    drop(b);
    assert_eq!(inner_heavy, inner_later);
}

proptest! {
    /// Between two users who are both backlogged, the gate never serves one
    /// arbitrarily far ahead of the other: the difference in what they have
    /// consumed stays bounded by one request's charge. That is the property
    /// a fairness scheduler exists to hold — dropping it silently would look
    /// exactly like a busy pool.
    #[test]
    fn two_backlogged_users_stay_within_one_request_of_each_other(
        charges in prop::collection::vec(1u32..500, 20..60),
    ) {
        let mut inner = Inner::default();
        let (a, b) = ((WorkspaceId::new(Uuid::from_u128(1)), UserId::new(Uuid::from_u128(2))),
                      (WorkspaceId::new(Uuid::from_u128(1)), UserId::new(Uuid::from_u128(3))));
        // Both users are always backlogged: one request each is in flight
        // for the whole run, so neither is ever idle-lifted.
        inner.counters.entry(a).or_default().active = 1;
        inner.counters.entry(b).or_default().active = 1;
        let max_charge = f64::from(*charges.iter().max().expect("non-empty"));

        for charge in charges {
            // The gate always serves whoever has consumed less; that user
            // then pays for the request it was given.
            let ca = inner.counters.get(&a).map(|c| c.weighted).unwrap_or(0.0);
            let cb = inner.counters.get(&b).map(|c| c.weighted).unwrap_or(0.0);
            let next = if ca <= cb { a } else { b };
            inner.charge_scope(next, f64::from(charge));
        }

        let ca = inner.counters.get(&a).map(|c| c.weighted).unwrap_or(0.0);
        let cb = inner.counters.get(&b).map(|c| c.weighted).unwrap_or(0.0);
        prop_assert!(
            (ca - cb).abs() <= max_charge,
            "service difference {} exceeded one request's charge {max_charge}",
            (ca - cb).abs()
        );
    }
}

fn adaptive(ceiling: Option<u32>) -> GateEndpoint {
    GateEndpoint { id: Uuid::new_v4(), max_in_flight: ceiling, waiting_threshold: None, adaptive: true }
}

/// What the metrics poller does from the configuration on every pass.
fn adopt(gate: &DispatchGate, ep: GateEndpoint) {
    gate.adopt_configuration(&[(ep.id, bounds(ep.max_in_flight, ep.adaptive))].into());
}

fn bounds(max_in_flight: Option<u32>, adaptive: bool) -> EndpointBounds {
    EndpointBounds {
        gated: max_in_flight.is_some() || adaptive,
        max_in_flight,
        waiting_threshold: None,
        adaptive,
        itl_target: ItlTarget::Off,
        url: "http://engine".to_string(),
        engine_since: None,
        engine_read: adaptive,
    }
}

fn reading(kv: f64, preemptions: f64) -> EndpointLoad {
    EndpointLoad { ranks: 1, kv_capacity_tokens: None,
        waiting: 0,
        running: Some(0),
        kv_usage: Some(kv),
        read_at: Instant::now(),
        mark: 0,
        counters: super::super::qos_metrics::EngineCounters { preemptions: Some(preemptions), ..Default::default() },
    }
}

async fn fill(gate: &Arc<DispatchGate>, ep: GateEndpoint, n: usize) -> Vec<GatePermit> {
    let mut permits = Vec::new();
    for _ in 0..n {
        let permit = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
        assert_eq!(permit.outcome, GateOutcome::Immediate);
        permits.push(permit);
    }
    permits
}

#[tokio::test]
async fn the_decision_total_never_falls_as_windows_come_and_go() {
    let gate = gate();
    let (a, b) = (adaptive(None), adaptive(None));
    let both = |a_adaptive: bool| {
        HashMap::from([(a.id, bounds(a.max_in_flight, a_adaptive)), (b.id, bounds(b.max_in_flight, true))])
    };
    // What the poller does with each configuration: adopt its bounds,
    // then forget what it no longer has.
    let configure = |bounds: HashMap<Uuid, EndpointBounds>| {
        let live: std::collections::HashSet<Uuid> = bounds.keys().copied().collect();
        let gated = bounds.iter().filter(|(_, b)| b.gated).map(|(id, _)| *id).collect();
        gate.adopt_configuration(&bounds);
        gate.retain_endpoints(&live, &gated);
    };
    configure(both(true));
    // A preemption on each engine under load: one back-off per window.
    let mut permits = Vec::new();
    for ep in [a, b] {
        gate.record_load(ep.id, reading(0.1, 0.0));
        permits.push(fill(&gate, ep, 4).await);
        gate.record_load(ep.id, reading(0.6, 1.0));
    }
    assert_eq!(gate.adaptive_decisions_total().cut_preemption, 2);
    // `b` dropped by the configuration once idle: its window goes, its
    // count stays.
    drop(permits.pop());
    configure([(a.id, bounds(a.max_in_flight, true))].into());
    assert!(!gate.snapshot().adaptive.contains_key(&b.id), "the window is gone");
    assert_eq!(gate.adaptive_decisions_total().cut_preemption, 2);
    // Back with a new window, which counts from zero; then `a` stops
    // learning its limit — the total still holds both.
    configure(both(true));
    configure(both(false));
    assert!(!gate.snapshot().adaptive.contains_key(&a.id), "the window is gone");
    assert!(gate.snapshot().adaptive.contains_key(&b.id));
    assert_eq!(gate.adaptive_decisions_total().cut_preemption, 2);
    drop(permits);
}

#[tokio::test]
async fn adopting_asks_for_a_reading_only_when_what_was_read_no_longer_applies() {
    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let id = Uuid::new_v4();
    let at = |url: &str, threshold: Option<u32>, adaptive: bool| {
        HashMap::from([(
            id,
            EndpointBounds {
                gated: threshold.is_some() || adaptive,
                max_in_flight: Some(4),
                waiting_threshold: threshold,
                adaptive,
                itl_target: ItlTarget::Off,
                url: url.to_string(),
                engine_since: None,
                engine_read: threshold.is_some() || adaptive,
            },
        )])
    };
    assert!(gate.adopt_configuration(&at("http://a", None, false)).is_empty(), "an endpoint nothing reads needs no reading");
    assert_eq!(gate.adopt_configuration(&at("http://a", Some(2), false)), [id].into(), "a queue bound just added needs its engine read");
    gate.record_load(id, reading(0.1, 0.0));
    assert!(gate.snapshot().engine.contains_key(&id));
    assert!(gate.adopt_configuration(&at("http://a", Some(2), false)).is_empty(), "unchanged: what was read still applies");
    assert!(gate.snapshot().engine.contains_key(&id), "an unchanged endpoint keeps its reading");
    assert_eq!(gate.adopt_configuration(&at("http://b", Some(2), false)), [id].into(), "moved: the new machine is unread");
    assert!(!gate.snapshot().engine.contains_key(&id), "the old machine's reading is dropped");
    gate.record_load(id, reading(0.1, 0.0));
    assert_eq!(gate.adopt_configuration(&at("http://b", Some(2), true)), [id].into(), "a learned window just created is unread");
    assert!(gate.adopt_configuration(&at("http://b", Some(2), true)).is_empty(), "an existing window on the same machine is read");
}

#[tokio::test]
async fn a_busy_endpoint_that_moves_keeps_its_reading_until_the_new_machine_is_read() {
    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let id = Uuid::new_v4();
    let at = |url: &str| {
        HashMap::from([(
            id,
            EndpointBounds { waiting_threshold: Some(2), engine_read: true, url: url.to_string(), ..bounds(Some(4), false) },
        )])
    };
    gate.adopt_configuration(&at("http://a"));
    assert_eq!(gate.record_read(id, "http://a", reading(0.1, 0.0)), Placement::Here);
    let ep = GateEndpoint { id, max_in_flight: Some(4), waiting_threshold: Some(2), adaptive: false };
    let running = gate.acquire(request(&[ep], user(), 0)).await.expect("dispatched");
    // Moved while work runs on it: the reading is what holds its queue
    // back, so it stays until the new machine's replaces it.
    gate.adopt_configuration(&at("http://b"));
    assert!(gate.snapshot().engine.contains_key(&id), "a busy endpoint keeps its reading across a move");
    assert_eq!(gate.record_read(id, "http://b", reading(0.2, 0.0)), Placement::Here, "the new machine's reading replaces it");
    drop(running);
    // Positive control: moved while idle, the reading goes.
    gate.adopt_configuration(&at("http://c"));
    assert!(!gate.snapshot().engine.contains_key(&id), "an idle endpoint's reading goes with the move");
}

#[tokio::test]
async fn a_reading_of_where_an_endpoint_no_longer_is_is_not_recorded() {
    let gate = Arc::new(DispatchGate::new(GateSettings::default()));
    let (id, gone) = (Uuid::new_v4(), Uuid::new_v4());
    let read_at = |url: &str| EndpointBounds { waiting_threshold: Some(2), engine_read: true, url: url.to_string(), ..bounds(Some(4), false) };
    gate.adopt_configuration(&HashMap::from([(id, read_at("http://a")), (gone, read_at("http://g"))]));
    // A pass begun under that configuration; the endpoint moves and the
    // other is dropped before its readings come back.
    gate.adopt_configuration(&HashMap::from([(id, read_at("http://b"))]));
    assert_eq!(gate.record_read(id, "http://a", reading(0.1, 0.0)), Placement::Moved, "the old machine's reading");
    assert_eq!(gate.record_read(gone, "http://g", reading(0.1, 0.0)), Placement::Dropped, "a dropped endpoint's reading");
    assert!(gate.snapshot().engine.is_empty());
    // Every endpoint dropped: still nothing is recorded.
    gate.adopt_configuration(&HashMap::new());
    assert_eq!(gate.record_read(id, "http://b", reading(0.1, 0.0)), Placement::Dropped, "with no endpoint configured at all");
    gate.adopt_configuration(&HashMap::from([(id, read_at("http://b"))]));
    // Positive control: a reading of where it is now is recorded.
    assert_eq!(gate.record_read(id, "http://b", reading(0.1, 0.0)), Placement::Here);
    assert!(gate.snapshot().engine.contains_key(&id));
}

#[tokio::test]
async fn a_learned_limit_applies_only_while_its_engine_is_heard() {
    let gate = Arc::new(DispatchGate::new(GateSettings {
        load_max_age: Duration::from_millis(80),
        ..GateSettings::default()
    }));
    let ep = adaptive(Some(6));
    adopt(&gate, ep);
    // Unheard: the ceiling is the limit.
    let permits = fill(&gate, ep, 6).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(10);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout, "the ceiling holds");
    drop(permits);

    // Heard: the window (four to start) is the limit, below the ceiling.
    gate.record_load(ep.id, reading(0.1, 0.0));
    let permits = fill(&gate, ep, 4).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(10);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout, "the window holds");
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(4));

    // The reading ages out: back to the ceiling, and the window is kept.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (Some(6), AdaptiveState::NoReading));
    let more = fill(&gate, ep, 2).await;
    drop((permits, more));
}

#[tokio::test]
async fn a_pressed_window_grows_on_the_next_reading_and_releases_what_it_held() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[ep], user(), 0)).await.map(|p| p.outcome) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1);

    // The engine has room and the window was pressed: it doubles, and the
    // held request goes out without waiting for a release.
    gate.record_load(ep.id, reading(0.2, 0.0));
    assert_eq!(held.await.expect("task"), Ok(GateOutcome::Held));
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (Some(8), AdaptiveState::Probing));
}

#[tokio::test]
async fn the_engines_token_mix_reaches_the_window_and_counts_what_runs_at_its_end() {
    // Four running at 0.4 of the cache, 0.1 each by the gauge, pressed. An
    // engine whose requests finished with answer tokens only: a running
    // request holds twice the average by its end, 0.2 — the four
    // commit 0.8, not one more fits below the target, and the window
    // holds. Without token counters (the positive control) the gauge alone
    // says, and it doubles.
    for (counted, expected) in [(true, (Some(4), AdaptiveState::MemoryBound)), (false, (Some(8), AdaptiveState::Probing))] {
        let gate = gate();
        let ep = adaptive(None);
        adopt(&gate, ep);
        let with_tokens = |load: EndpointLoad, answer: f64| {
            if !counted {
                return load;
            }
            let counters = super::super::qos_metrics::EngineCounters {
                finished_prompt_tokens: Some(0.0),
                finished_generation_tokens: Some(answer),
                ..load.counters
            };
            EndpointLoad { counters, ..load }
        };
        gate.record_load(ep.id, with_tokens(reading(0.1, 0.0), 0.0));
        let permits = fill(&gate, ep, 4).await;
        let held = tokio::spawn({
            let gate = gate.clone();
            async move { gate.acquire(request(&[ep], user(), 0)).await.map(drop) }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.record_load(ep.id, with_tokens(EndpointLoad { running: Some(4), ..reading(0.4, 0.0) }, 4_000.0));
        let status = gate.snapshot().adaptive[&ep.id];
        assert_eq!((status.limit, status.state), expected, "token counters: {counted}");
        drop(permits);
        held.await.expect("task").expect("released");
    }
}

#[tokio::test]
async fn an_unpressed_window_does_not_grow() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 3).await;
    gate.record_load(ep.id, reading(0.1, 0.0));
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (Some(4), AdaptiveState::Steady));
}

#[tokio::test]
async fn a_spill_past_a_full_adaptive_endpoint_presses_its_window() {
    let gate = gate();
    let (a, b) = (adaptive(None), endpoint(10));
    adopt(&gate, a);
    gate.record_load(a.id, reading(0.1, 0.0));
    let _on_a = fill(&gate, a, 4).await;
    let mut req = request(&[a, b], user(), 0);
    req.preferred = None;
    let spilled = gate.acquire(req).await.expect("dispatched");
    assert_eq!((spilled.endpoint(), spilled.outcome), (Some(b.id), GateOutcome::Immediate));
    gate.record_load(a.id, reading(0.1, 0.0));
    assert_eq!(gate.snapshot().adaptive[&a.id].limit, Some(8));
}

#[tokio::test]
async fn a_switch_to_a_fixed_limit_applies_to_whoever_is_queued() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    let queued: Vec<_> = (0..4)
        .map(|_| {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire(request(&[ep], user(), 0)).await.map(|p| p.outcome) })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 4);
    // Switched to a fixed limit of 5: exactly one more goes out, not all.
    gate.adopt_configuration(&[(ep.id, bounds(Some(5), false))].into());
    gate.reconsider();
    assert_eq!((gate.stats().in_flight, gate.stats().queue_depth), (5, 3));
    drop(queued);
}

#[tokio::test]
async fn a_request_a_change_behind_cannot_set_an_adaptive_ceiling() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    // Routed on the snapshot before the switch: it still says a fixed 1.
    let stale = GateEndpoint { max_in_flight: Some(1), ..ep };
    let _first = gate.acquire(request(&[stale], user(), 0)).await.expect("dispatched");
    let second = gate.acquire(request(&[stale], user(), 0)).await.expect("the window, not the stale 1");
    assert_eq!(second.outcome, GateOutcome::Immediate);
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(4));
}

#[tokio::test]
async fn a_window_is_about_one_machine() {
    let gate = gate();
    let ep = adaptive(None);
    let at = |url: &str| EndpointBounds { url: url.to_string(), ..bounds(None, true) };
    gate.adopt_configuration(&[(ep.id, at("http://a"))].into());
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(10);
    let _ = gate.acquire(req).await;
    gate.record_load(ep.id, reading(0.1, 0.0));
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(8), "learned on host a");
    // Re-pointed at another machine: what was learned is about the old one.
    gate.adopt_configuration(&[(ep.id, at("http://b"))].into());
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (None, AdaptiveState::Starting));
}

#[test]
fn an_engine_is_asked_once_read_or_failed_where_it_is_now() {
    let gate = gate();
    let id = Uuid::new_v4();
    let at = |url: &str, since: Option<i64>| {
        HashMap::from([(id, EndpointBounds { url: url.to_string(), engine_since: since, ..bounds(None, true) })])
    };
    gate.adopt_configuration(&at("http://a", None));
    assert!(!gate.snapshot().asked.contains(&id), "not asked yet");
    // A failed read where it is: asked.
    assert_eq!(gate.record_failure(id, "http://a"), Placement::Here);
    assert!(gate.snapshot().asked.contains(&id), "asked, and it failed");
    // Restated as it was: still asked.
    gate.adopt_configuration(&at("http://a", None));
    assert!(gate.snapshot().asked.contains(&id));
    // Stamped anew (Relearn): not asked there yet; a failed read of the
    // old place says nothing.
    gate.adopt_configuration(&at("http://a", Some(5)));
    assert!(!gate.snapshot().asked.contains(&id), "relearned: not asked yet");
    gate.adopt_configuration(&at("http://b", Some(5)));
    assert_eq!(gate.record_failure(id, "http://a"), Placement::Moved);
    assert!(!gate.snapshot().asked.contains(&id), "a read of where it was is no ask");
    // An answer where it is now: asked.
    assert_eq!(gate.record_read(id, "http://b", reading(0.1, 0.0)), Placement::Here);
    assert!(gate.snapshot().asked.contains(&id));
    // No longer read (its bound cleared), then read again: not asked yet.
    let read = |engine_read: bool| {
        HashMap::from([(id, EndpointBounds { url: "http://b".to_string(), engine_since: Some(5), engine_read, ..bounds(None, true) })])
    };
    gate.adopt_configuration(&read(false));
    gate.adopt_configuration(&read(true));
    assert!(!gate.snapshot().asked.contains(&id), "read again: not asked yet");
    gate.record_failure(id, "http://b");
    // Dropped from the configuration: forgotten.
    gate.adopt_configuration(&HashMap::new());
    assert!(!gate.snapshot().asked.contains(&id));
}

#[tokio::test]
async fn a_window_is_about_one_engine() {
    let gate = gate();
    let ep = adaptive(None);
    let stamped = |since: Option<i64>| EndpointBounds { engine_since: since, ..bounds(None, true) };
    gate.adopt_configuration(&[(ep.id, stamped(Some(100)))].into());
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(10);
    let _ = gate.acquire(req).await;
    gate.record_load(ep.id, reading(0.1, 0.0));
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(8), "learned on the first engine");
    // The same stamp restated: the same engine, the window stands.
    gate.adopt_configuration(&[(ep.id, stamped(Some(100)))].into());
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(8), "same engine");
    // Stamped again at the same URL (Relearn): another engine.
    gate.adopt_configuration(&[(ep.id, stamped(Some(200)))].into());
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (None, AdaptiveState::Starting));
}

#[tokio::test]
async fn a_queue_bound_the_configuration_cleared_stops_applying_to_whoever_waits() {
    let gate = gate();
    let bounded = GateEndpoint { id: Uuid::new_v4(), max_in_flight: Some(1), waiting_threshold: Some(0), adaptive: false };
    gate.record_load(bounded.id, EndpointLoad { waiting: 5, ..reading(0.1, 0.0) });
    let held = tokio::spawn({
        let gate = gate.clone();
        async move { gate.acquire(request(&[bounded], user(), 0)).await.map(|p| p.outcome) }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(gate.stats().queue_depth, 1, "held by the engine's queue");
    // Switched to a learned limit: the queue bound is gone for the waiter too.
    gate.adopt_configuration(&[(bounded.id, bounds(None, true))].into());
    gate.reconsider();
    assert_eq!(held.await.expect("task"), Ok(GateOutcome::Held));
}

#[tokio::test]
async fn a_waiter_that_gave_up_leaves_no_pressure_behind() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    let mut req = request(&[ep], user(), 0);
    req.ttl = Duration::from_millis(10);
    assert_eq!(gate.acquire(req).await.unwrap_err().reason, GateRefusal::Timeout);
    assert!(gate.snapshot().held.is_empty(), "no queue is left for a waiter that is gone");
    // The refusal pressed the window once …
    gate.record_load(ep.id, reading(0.1, 0.0));
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(8));
    // … and nothing presses it after that.
    gate.record_load(ep.id, reading(0.1, 0.0));
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (Some(8), AdaptiveState::Steady));
}

#[tokio::test]
async fn a_window_applies_only_from_its_first_reading() {
    // Created while its engine already has a fresh reading: until the
    // window has seen what is in flight, the ceiling (here none) applies.
    let gate = gate();
    let ep = adaptive(None);
    gate.record_load(ep.id, reading(0.5, 0.0));
    let _permits = fill(&gate, ep, 10).await;
    adopt(&gate, ep);
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, None);
    gate.record_load(ep.id, reading(0.5, 0.0));
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(10), "seeded from what is in flight");
}

#[tokio::test]
async fn a_preemption_shrinks_the_window_below_what_is_in_flight() {
    let gate = gate();
    let ep = adaptive(None);
    adopt(&gate, ep);
    gate.record_load(ep.id, reading(0.1, 0.0));
    let _permits = fill(&gate, ep, 4).await;
    gate.record_load(ep.id, reading(0.6, 2.0));
    let status = gate.snapshot().adaptive[&ep.id];
    assert_eq!((status.limit, status.state), (Some(2), AdaptiveState::BackingOff));
}

#[tokio::test]
async fn a_window_is_adopted_from_configuration_and_dropped_with_it() {
    let gate = gate();
    let ep = adaptive(Some(8));
    gate.adopt_configuration(&[(ep.id, bounds(Some(8), true))].into());
    gate.record_load(ep.id, reading(0.1, 0.0));
    assert_eq!(gate.snapshot().adaptive[&ep.id].state, AdaptiveState::Starting, "learning before any request");
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(4));
    gate.adopt_configuration(&[(ep.id, bounds(Some(2), true))].into());
    assert_eq!(gate.snapshot().adaptive[&ep.id].limit, Some(2), "a lowered ceiling applies before any request");
    gate.adopt_configuration(&[(ep.id, bounds(None, false))].into());
    assert!(gate.snapshot().adaptive.is_empty(), "switched back to a fixed limit");
}
