use std::sync::atomic::AtomicBool;

use futures::FutureExt;
use futures::future::BoxFuture;

use super::*;
use crate::secret_store::backend::Backend;

/// A store whose next answer a test sets.
#[derive(Clone)]
struct Fake {
    answer: Arc<Mutex<Outcome>>,
    reads: Arc<AtomicUsize>,
    last_fresh: Arc<AtomicBool>,
    slow: Duration,
    /// The answer is the one of the read's start, not of its end.
    taken_at_once: bool,
}

impl Backend for Fake {
    fn check_path(&self, _: &SecretPath) -> Result<(), &'static str> {
        Ok(())
    }

    fn read<'a>(&'a self, _: &'a SecretPath, fresh: bool) -> BoxFuture<'a, Outcome> {
        async move {
            let at_the_start = self.answer.lock().unwrap().clone();
            if self.taken_at_once {
                self.reads.fetch_add(1, Ordering::SeqCst);
            }
            tokio::time::sleep(self.slow).await;
            self.last_fresh.store(fresh, Ordering::SeqCst);
            if self.taken_at_once {
                return at_the_start;
            }
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.answer.lock().unwrap().clone()
        }
        .boxed()
    }
}

impl Fake {
    fn new() -> Self {
        Self {
            answer: Arc::new(Mutex::new(value("one"))),
            reads: Arc::default(),
            last_fresh: Arc::default(),
            slow: Duration::from_millis(50),
            taken_at_once: false,
        }
    }

    fn answers(&self, outcome: Outcome) {
        *self.answer.lock().unwrap() = outcome;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// Cells over one store `main`, open or not.
    fn cells(&self, reads_per_minute: u32, open: bool) -> &'static Cells {
        let made = Made::new(self.clone()).at_most(reads_per_minute);
        let stores = Stores::of("main", made);
        let cells = Box::leak(Box::new(Cells::new(Box::leak(Box::new(stores)), DAY)));
        if open {
            cells.open();
        }
        cells
    }
}

/// A secret that a store holds, for the tests of what presents one: it was read long
/// enough ago to be read again. The second is what the store says next.
pub(crate) async fn secret_of_a_store(value_now: &str, then: &str) -> crate::secret_store::credential::Secret {
    let fake = Fake::new();
    fake.answers(value(value_now));
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    assert_eq!(text(cell.get(None).await), Ok(value_now.into()));
    cell.ask.lock().unwrap().not_before = Instant::now();
    fake.answers(value(then));
    crate::secret_store::credential::Secret::of_cell(cell)
}

const DAY: Duration = Duration::from_secs(86_400);

fn value(text: &str) -> Outcome {
    Outcome::Value { content: Content::text(text), version: None }
}

fn down() -> Outcome {
    Unavailable::new(Why::Unreachable, "no connection").into()
}

fn at(path: &str) -> SecretRef {
    SecretRef::parse(&format!("secret://main/{path}")).unwrap()
}

async fn pass(secs: u64) {
    tokio::time::sleep(Duration::from_secs(secs)).await;
}

fn text(value: Result<Arc<str>, Miss>) -> Result<String, Miss> {
    value.map(|v| v.to_string())
}

#[tokio::test(start_paused = true)]
async fn a_first_request_waits_and_the_next_ones_do_not() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    assert_eq!(text(cell.now(None)), Err(Miss::Pending));
    assert_eq!(text(cell.get(None).await), Ok("one".into()));
    let before = Instant::now();
    assert_eq!(text(cell.get(None).await), Ok("one".into()));
    assert_eq!(before.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_read_before_the_egress_lists_are_known() {
    let fake = Fake::new();
    let cells = fake.cells(600, false);
    let cell = cells.hold(&at("a")).unwrap();
    let before = Instant::now();
    assert_eq!(text(cell.get(None).await), Err(Miss::Pending));
    assert_eq!(before.elapsed().as_secs(), PATIENCE.as_secs());
    assert!(fake.reads() == 0 && !cells.first_pass_ended());
    cells.open();
    pass(1).await;
    assert!(fake.reads() == 1 && cells.first_pass_ended());
}

#[tokio::test(start_paused = true)]
async fn a_start_does_not_wait_for_ever() {
    let mut fake = Fake::new();
    fake.slow = Duration::from_secs(3600);
    let cells = fake.cells(600, true);
    let _cell = cells.hold(&at("a")).unwrap();
    pass(FIRST_PASS.as_secs() - 1).await;
    assert!(!cells.first_pass_ended());
    pass(1).await;
    assert!(cells.first_pass_ended());
}

#[tokio::test(start_paused = true)]
async fn one_secret_is_one_cell_read_at_its_interval_while_it_is_held() {
    let fake = Fake::new();
    let cells = fake.cells(600, true);
    let one = cells.hold(&at("a#x")).unwrap();
    let two = cells.hold(&at("a#y")).unwrap();
    assert!(Arc::ptr_eq(&one, &two));
    pass(3600).await;
    // 12 intervals of 5 minutes, a fifth more or less.
    assert!((10..=16).contains(&fake.reads()), "{}", fake.reads());
    drop((one, two));
    pass(120).await;
    let reads = fake.reads();
    assert!(cells.live().is_empty());
    pass(3600).await;
    assert_eq!(fake.reads(), reads);
    // Asked for again, it has a task again.
    let again = cells.hold(&at("a")).unwrap();
    assert_eq!(text(again.get(None).await), Ok("one".into()));
}

#[tokio::test(start_paused = true)]
async fn what_a_store_said_is_kept_once_nobody_holds_its_secret() {
    let fake = Fake::new();
    let cells = fake.cells(600, true);
    let store = at("a").store;
    assert_eq!(cells.answers(&store), None);
    for (outcome, said) in [(down(), Err(Why::Unreachable)), (value("one"), Ok(()))] {
        fake.answers(outcome);
        let cell = cells.hold(&at("a")).unwrap();
        pass(1).await;
        drop(cell);
        pass(120).await;
        assert!(cells.live().is_empty());
        assert_eq!(cells.answers(&store), Some(said));
    }
    // A secret in use says more than one that no longer is.
    fake.answers(down());
    let _held = cells.hold(&at("b")).unwrap();
    pass(1).await;
    assert_eq!(cells.answers(&store), Some(Err(Why::Unreachable)));
}

#[tokio::test(start_paused = true)]
async fn a_new_value_replaces_the_old_one() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(1).await;
    fake.answers(value("two"));
    assert_eq!(text(cell.now(None)), Ok("one".into()));
    pass(361).await;
    assert_eq!(text(cell.now(None)), Ok("two".into()));
}

#[tokio::test(start_paused = true)]
async fn a_store_that_is_down_keeps_the_last_value_for_a_day_and_no_longer() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(1).await;
    fake.answers(down());
    pass(DAY.as_secs() - 10).await;
    assert_eq!(text(cell.now(None)), Ok("one".into()));
    assert_eq!(cell.status(None).failing, Some(Why::Unreachable));
    // Counted from the last read that gave it: that was before the store went down.
    pass(400).await;
    assert_eq!(text(cell.now(None)), Err(Miss::Unavailable(Why::Unreachable)));
    fake.answers(value("two"));
    pass(361).await;
    assert_eq!(text(cell.now(None)), Ok("two".into()));
    assert_eq!(cell.status(None).failing, None);
}

#[tokio::test(start_paused = true)]
async fn a_store_that_says_no_ends_the_value_at_once() {
    for (outcome, miss) in [
        (Outcome::NotFound, Miss::NotFound),
        (Outcome::Denied, Miss::Denied),
        (Outcome::NotFoundOrDenied, Miss::NotFoundOrDenied),
        (Outcome::Unusable(Unusable::NotText), Miss::Unusable(Unusable::NotText)),
        (value(""), Miss::Unusable(Unusable::Empty)),
    ] {
        let fake = Fake::new();
        let cell = fake.cells(600, true).hold(&at("a")).unwrap();
        pass(1).await;
        fake.answers(outcome);
        pass(361).await;
        assert_eq!(text(cell.now(None)), Err(miss));
        // Down after that: the old value does not come back.
        fake.answers(down());
        pass(3600).await;
        assert!(cell.now(None).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_failure_is_tried_again_sooner_but_not_before_the_store_says() {
    let fake = Fake::new();
    fake.answers(down());
    let _cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(60).await;
    // At about 0, 5, 15 and 35 seconds.
    assert!((3..=5).contains(&fake.reads()), "{}", fake.reads());

    let fake = Fake::new();
    let wait = Unavailable { retry_after: Some(Duration::from_secs(1000)), ..Unavailable::new(Why::Throttled, "429") };
    fake.answers(wait.into());
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(799).await;
    assert_eq!(cell.refused("x", None).await, None);
    assert_eq!(fake.reads(), 1);
}

/// A file that is emptied, then written, is read between the two.
#[tokio::test(start_paused = true)]
async fn a_blank_text_or_field_is_read_again_sooner() {
    let item = |key: &str| Outcome::Value {
        content: Content::Fields([("key".to_string(), key.into()), ("other".to_string(), "two".into())].into()),
        version: None,
    };
    for (blank, full, field) in [(value(" "), value("one"), None), (item(" "), item("one"), Some("key"))] {
        let fake = Fake::new();
        fake.answers(full.clone());
        let cell = fake.cells(600, true).hold(&at("a")).unwrap();
        assert_eq!(text(cell.get(field).await), Ok("one".into()));
        fake.answers(blank);
        while cell.now(field) != Err(Miss::Unusable(Unusable::Empty)) {
            pass(1).await;
        }
        fake.answers(full);
        pass(2 * RETRY.as_secs()).await;
        assert_eq!(text(cell.now(field)), Ok("one".into()));
        // What was blank keeps no other pace.
        let reads = fake.reads();
        pass(2 * RETRY.as_secs()).await;
        assert_eq!(fake.reads(), reads);
    }
}

/// An item can have a field that nobody fills: it slows nothing else down.
#[tokio::test(start_paused = true)]
async fn a_field_that_stays_blank_costs_few_reads_and_no_later_retry() {
    let item = |key: &str| Outcome::Value {
        content: Content::Fields([("key".to_string(), key.into()), ("notes".to_string(), "".into())].into()),
        version: None,
    };
    let fake = Fake::new();
    fake.answers(item("one"));
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    assert_eq!(text(cell.get(Some("key")).await), Ok("one".into()));
    let refresh = Made::new(fake.clone()).refresh.as_secs();
    pass(10 * refresh).await;
    assert!(fake.reads() < 25, "{}", fake.reads());
    for (gone, miss) in [(Outcome::NotFound, Miss::NotFound), (item(" "), Miss::Unusable(Unusable::Empty))] {
        fake.answers(gone);
        while cell.now(Some("key")) != Err(miss) {
            pass(1).await;
        }
        fake.answers(item("one"));
        pass(2 * RETRY.as_secs()).await;
        assert_eq!(text(cell.now(Some("key"))), Ok("one".into()));
        pass(10 * refresh).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_value_is_read_again_and_sent_again_only_when_it_differs() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    fake.answers(value("two"));
    // A burst costs one read, and each request gets the new value.
    let burst = futures::future::join_all((0..50).map(|_| cell.refused("one", None))).await;
    assert!(burst.iter().all(|v| v.as_deref() == Some("two")));
    assert_eq!(fake.reads(), 2);
    assert!(fake.last_fresh.load(Ordering::SeqCst));
    // One that still had the old value needs no read.
    assert_eq!(cell.refused("one", None).await.as_deref(), Some("two"));
    pass(1).await;
    assert_eq!(fake.reads(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_upstream_that_always_refuses_costs_few_reads_and_little_waiting() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    let (mut waited, before) = (Duration::ZERO, fake.reads());
    for _ in 0..3600 {
        let asked = Instant::now();
        assert_eq!(cell.refused("one", None).await, None);
        waited += asked.elapsed();
        pass(1).await;
    }
    // The gaps double from 10 seconds to a minute, beside the interval's own reads.
    let reads = fake.reads() - before;
    assert!(reads <= 80, "{reads}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    // A value replaced after all of them is taken within that minute.
    fake.answers(value("two"));
    let replaced = Instant::now();
    while cell.refused("one", None).await.is_none() {
        pass(1).await;
    }
    assert!(replaced.elapsed() <= LONGEST_ASK_GAP + Duration::from_secs(2), "{:?}", replaced.elapsed());
}

/// The read of the interval took the old value just before the store replaced it.
#[tokio::test(start_paused = true)]
async fn a_refusal_during_a_read_of_the_interval_is_answered_by_the_next_read() {
    let fake = Fake { taken_at_once: true, slow: Duration::from_secs(1), ..Fake::new() };
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    while fake.reads() == 1 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    fake.answers(value("two"));
    assert_eq!(cell.refused("one", None).await.as_deref(), Some("two"));
    assert_eq!(fake.reads(), 3);
}

/// The same, when the running read was itself asked for by an earlier refusal.
#[tokio::test(start_paused = true)]
async fn a_refusal_during_an_asked_read_is_answered_by_the_next_read_and_by_no_third() {
    let fake = Fake { taken_at_once: true, slow: Duration::from_secs(1), ..Fake::new() };
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    let later = |ms: u64| {
        let cell = cell.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            cell.refused("one", None).await.map(|v| v.to_string())
        }
    };
    let replace = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        fake.answers(value("two"));
    };
    let (first, second, ()) = tokio::join!(later(0), later(500), replace);
    assert_eq!((first, second.as_deref()), (None, Some("two")));
    assert_eq!(fake.reads(), 3);
    // Refusals that never stop share the second read: two for each turn, then the gap.
    fake.answers(value("one"));
    pass(400).await;
    let before = fake.reads();
    futures::future::join_all((0..90).map(|n| later(n * 100))).await;
    assert_eq!(fake.reads() - before, 2);
}

/// The store says how long to wait, while someone asks for the next read.
#[tokio::test(start_paused = true)]
async fn an_ask_during_a_read_waits_as_long_as_the_store_says() {
    let fake = Fake { slow: Duration::from_secs(1), ..Fake::new() };
    let cells = fake.cells(600, true);
    let cell = cells.hold(&at("a")).unwrap();
    pass(30).await;
    fake.answers(Outcome::Unavailable(Unavailable { why: Why::Throttled, retry_after: Some(Duration::from_secs(1000)), detail: String::new() }));
    while cell.ask.lock().unwrap().begun == 1 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let asked = Instant::now();
    let (refused, tested) = tokio::join!(cell.refused("one", None), cell.fresh(None));
    assert_eq!((refused, text(tested)), (None, Ok("one".into())));
    assert!(asked.elapsed() <= Duration::from_secs(1), "nobody waits for a read that will not be");
    // The egress lists installed again, the same, change nothing of it.
    cells.open();
    pass(990).await;
    assert_eq!(fake.reads(), 2);
    pass(20).await;
    assert_eq!(fake.reads(), 3);
}

/// A correction stored while the version before it is being read.
#[tokio::test(start_paused = true)]
async fn an_administrators_test_during_a_read_says_what_the_store_has_after_it() {
    let fake = Fake { taken_at_once: true, slow: Duration::from_secs(1), ..Fake::new() };
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    fake.answers(value("two"));
    while fake.reads() == 1 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    fake.answers(value("three"));
    let (refused, tested) = tokio::join!(cell.refused("one", None), cell.fresh(None));
    assert_eq!((refused.as_deref(), text(tested)), (Some("two"), Ok("three".into())));
    // And during a read that refusals share among themselves.
    pass(15).await;
    let refused_at = |ms: u64| async move {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    };
    let tested = async {
        refused_at(1500).await;
        fake.answers(value("four"));
        text(cell.fresh(None).await)
    };
    let second = async {
        refused_at(500).await;
        cell.refused("three", None).await
    };
    let (_, _, tested) = tokio::join!(cell.refused("three", None), second, tested);
    assert_eq!(tested, Ok("four".into()));
}

/// A read that ends between a request's look at the value and its ask.
#[tokio::test(start_paused = true)]
async fn a_refusal_that_may_not_ask_still_takes_a_value_that_just_came() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    pass(30).await;
    fake.answers(value("two"));
    let burst = futures::future::join_all((0..200).map(|n| {
        let cell = cell.clone();
        async move {
            tokio::time::sleep(Duration::from_micros(n * 500)).await;
            cell.refused("one", None).await
        }
    }))
    .await;
    assert!(burst.iter().all(|v| v.as_deref() == Some("two")));
}

#[tokio::test(start_paused = true)]
async fn the_store_is_read_no_more_than_it_says_and_who_waits_goes_first() {
    let fake = Fake::new();
    let cells = fake.cells(60, true);
    let held: Vec<_> = (0..300).map(|n| cells.hold(&at(&format!("s{n}"))).unwrap()).collect();
    pass(5).await;
    // One minute's reads at once, less the tenth kept, then one each second.
    assert!((54..=60).contains(&fake.reads()), "{}", fake.reads());
    let waiting = held.iter().find(|c| c.now(None).is_err()).unwrap();
    assert_eq!(text(waiting.get(None).await), Ok("one".into()));
    pass(60).await;
    assert!(fake.reads() <= 60 + 66, "{}", fake.reads());
}

#[tokio::test(start_paused = true)]
async fn a_change_of_the_egress_lists_asks_again_at_once_what_failed() {
    let fake = Fake::new();
    let cells = fake.cells(600, true);
    fake.answers(Unavailable::new(Why::NotAllowed, "").into());
    let cell = cells.hold(&at("a")).unwrap();
    pass(1000).await;
    assert_eq!(text(cell.now(None)), Err(Miss::Unavailable(Why::NotAllowed)));
    fake.answers(value("one"));
    cells.open();
    pass(1).await;
    assert_eq!(text(cell.now(None)), Ok("one".into()));
}

#[tokio::test(start_paused = true)]
async fn an_administrators_test_reads_now_and_says_what_is_wrong() {
    let fake = Fake::new();
    let cells = fake.cells(2, true);
    let (whole, field) = (cells.hold(&at("a")).unwrap(), cells.hold(&at("a#key")).unwrap());
    assert!(whole.fresh(None).await.is_ok());
    assert_eq!(field.fresh(Some("key")).await.err(), Some(Miss::Unusable(Unusable::NoFields)));
    // Read a moment ago: the same item is not read again for its other name.
    assert!(whole.fresh(None).await.is_ok());
    assert_eq!(fake.reads(), 1);
    assert_eq!(cells.hold(&SecretRef::parse("secret://other/a").unwrap()).err(), Some(Miss::NoStore));
}

/// Corrected and tried again, as often as someone does: each test says what is there, and
/// takes nothing from the refusals' own turn.
#[tokio::test(start_paused = true)]
async fn an_administrator_who_tries_again_and_again_sees_each_correction() {
    let fake = Fake::new();
    let cell = fake.cells(600, true).hold(&at("a")).unwrap();
    for n in 0..8 {
        pass(3).await;
        fake.answers(value(&format!("v{n}")));
        assert_eq!(text(cell.fresh(None).await), Ok(format!("v{n}")));
        pass(3).await;
        assert_eq!(text(cell.fresh(None).await), Ok(format!("v{n}")));
    }
    assert_eq!(cell.ask.lock().unwrap().gap, ASK_GAP);
}
