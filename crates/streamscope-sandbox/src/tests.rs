use super::*;

fn shout(text: &str) -> String {
    text.to_uppercase()
}

fn one<'a>(text: &'a str) -> Input<'a> {
    let mut input = Input::default();
    input.object(1);
    input.key("text").text(text);
    input
}

fn script(body: &str) -> String {
    format!("def transform(ctx):\n    {}\n", body.replace('\n', "\n    "))
}

fn run_body(body: &str, text: &str) -> Result<Value, Error> {
    run(&script(body), Mode::Once, &one(text), shout, &mut Budget::new())
}

fn text_of(result: Result<Value, Error>) -> String {
    match result {
        Ok(Value::Text(text)) => text,
        other => panic!("expected a text, got {other:?}"),
    }
}

#[test]
fn every_kind_of_value_crosses_both_ways() {
    let long = "un texte assez long pour être numéroté — 日本語";
    let mut input = Input::default();
    input.object(6);
    input.key("none").null();
    input.key("yes").bool(true);
    input.key("big").int(i64::MAX);
    input.key("text").text(long);
    input.key("map").map([("clé", "valeur")].into_iter());
    input.key("list").list(2);
    input.int(-1);
    input.bool(false);
    let t = |s: &str| Value::Text(s.to_owned());
    let expected = Value::Map(vec![
        ("none".to_owned(), Value::Null),
        ("yes".to_owned(), Value::Bool(true)),
        ("big".to_owned(), Value::Int(i64::MAX)),
        ("text".to_owned(), t(long)),
        ("map".to_owned(), Value::Map(vec![("clé".to_owned(), t("valeur"))])),
        ("list".to_owned(), Value::List(vec![Value::Int(-1), Value::Bool(false)])),
    ]);
    assert_eq!(run(&script("return ctx"), Mode::Once, &input, shout, &mut Budget::new()), Ok(expected));
}

#[test]
fn each_calls_the_script_once_per_item_in_one_run() {
    let mut input = Input::default();
    input.list(3);
    for word in ["a", "b", "c"] {
        input.text(word);
    }
    let source = "seen = []\ndef transform(m):\n    seen.append(m)\n    return m + str(len(seen))\n";
    let expected = ["a1", "b2", "c3"].map(|s| Value::Text(s.to_owned())).to_vec();
    assert_eq!(run(source, Mode::Each, &input, shout, &mut Budget::new()), Ok(Value::List(expected)));
}

#[test]
fn the_helper_is_called_and_its_work_is_counted() {
    assert_eq!(text_of(run_body("return redact_pii(ctx['text'])", "abc")), "ABC");
    // A pasted log of a few megabytes is redacted whole.
    assert_eq!(text_of(run_body("return redact_pii('x' * (3 << 20))[:1]", "")), "X");
    // Its work is the run's: calls in a loop end the run as any other work does.
    let (looped, _) = measured("while True:\n    redact_pii('x' * (1 << 20))", RUN_FUEL, UNHURRIED);
    assert_eq!(looped, Err(Error::TooMuchWork));
    // A text whose work is more than a whole run allows is refused before the host starts on it.
    let over = RUN_FUEL / HELPER_FUEL_PER_BYTE + 1;
    let (refused, _) = measured(&format!("return redact_pii('x' * {over})"), RUN_FUEL, UNHURRIED);
    assert_eq!(refused, Err(Error::TooMuchWork));
}

#[test]
fn a_script_error_is_pythons_own_message() {
    let error = run_body("return ctx['absent']", "");
    assert!(matches!(&error, Err(Error::Script(e)) if e.contains("KeyError") && e.contains("line 2")), "{error:?}");
    let error = check("def transform(ctx)\n    return ctx");
    assert!(matches!(&error, Err(Error::Compile(e)) if e.contains("SyntaxError")), "{error:?}");
    assert!(matches!(run("x = 1", Mode::Once, &one(""), shout, &mut Budget::new()), Err(Error::Script(_))), "no transform()");
    assert_eq!(check("def transform(ctx):\n    return ctx"), Ok(()));
}

#[test]
fn a_value_that_cannot_be_returned_is_an_error_that_names_it() {
    for (value, named) in [("{1, 2}", "set"), ("{1: 2}", "int"), ("2 ** 70", "int"), ("1.5", "float"), ("b'x'", "bytes")] {
        let error = run_body(&format!("return {value}"), "");
        assert!(matches!(&error, Err(Error::Script(e)) if e.contains(named)), "{value}: {error:?}");
    }
    assert!(run_body("a = []\na.append(a)\nreturn a", "").is_err(), "a list holding itself");
}

#[test]
fn a_runaway_script_is_stopped() {
    for body in [
        "while True: pass",
        "while True:\n    try:\n        while True: pass\n    except BaseException: pass",
        "return sorted([2, 1], key=lambda x: sum(0 for _ in iter(int, 1)))",
        "return len(str(3 ** (10 ** 7)))",
    ] {
        assert_eq!(measured(body, RUN_FUEL, UNHURRIED).0, Err(Error::TooMuchWork), "{body}");
    }
    // With a chain of its own the run's limit ends it, whichever of the two comes first on a busy
    // host: never the chain's.
    let error = run_body("while True: pass", "");
    assert!(matches!(error, Err(Error::TooMuchWork | Error::TooLong(_))), "{error:?}");
}

/// A clock no busy machine reaches, for what the count of work alone decides.
const UNHURRIED: Duration = Duration::from_secs(60);

/// Runs `body` with `fuel` and `time`, as [`run`] does: its outcome and the fuel it used.
fn measured(body: &str, fuel: u64, time: Duration) -> (Result<(), Error>, u64) {
    let sandbox = sandbox().unwrap();
    let program = sandbox.compile(&script(body), Mode::Once, Keep::No).unwrap();
    // The clock ticks only while a place is held.
    let _place = sandbox.places.take(Kind::Script);
    let mut run = Run::new(sandbox, fuel, time, shout).unwrap();
    let outcome = (|| {
        let (program, program_len) = run.put(&program)?;
        let (data, data_len) = run.put(&one("").encoded())?;
        run.call::<_, ()>("run", (program, program_len, data, data_len))
    })();
    (outcome, fuel - run.store.get_fuel().unwrap())
}

#[test]
fn a_run_does_the_same_work_whatever_the_load() {
    let body = "n = 0\nfor i in range(20000):\n    n += len(str(i))\nreturn n";
    let (first, used) = measured(body, RUN_FUEL, UNHURRIED);
    assert_eq!(first, Ok(()));
    assert!(used > 0 && used < RUN_FUEL, "{used}");
    // Other runs busy every CPU meanwhile: the work counted does not change.
    let busy = std::sync::atomic::AtomicBool::new(true);
    std::thread::scope(|s| {
        for _ in 0..places() {
            s.spawn(|| while busy.load(std::sync::atomic::Ordering::Relaxed) {
                std::hint::black_box((0..1000u64).sum::<u64>());
            });
        }
        let loaded: Vec<_> = (0..3).map(|_| measured(body, RUN_FUEL, UNHURRIED)).collect();
        // Stopped before anything is asserted: a failing assertion would leave them spinning.
        busy.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(loaded, vec![(Ok(()), used); 3]);
    });
}

#[test]
fn a_chain_stops_when_its_budget_is_spent_and_not_before() {
    // Time to spare, so only the work decides here (the time is the next test's).
    let mut budget = Budget { fuel: CHAIN_FUEL, time: Duration::from_secs(120) };
    let busy = script("n = 0\nfor i in range(400000):\n    n += i\nreturn n");
    let mut runs = 0;
    let refused = loop {
        match run(&busy, Mode::Once, &one(""), shout, &mut budget) {
            Ok(_) => runs += 1,
            Err(e) => break e,
        }
        assert!(runs < 1000, "the budget never ran out");
    };
    assert_eq!(refused, Error::ChainSpent);
    // Every run the budget could pay in full ran: the last one, cut short, is the refusal. The
    // runtime checks the count only where the code loops or calls, so one run either side.
    let (_, one_run) = measured("n = 0\nfor i in range(400000):\n    n += i\nreturn n", RUN_FUEL, UNHURRIED);
    let paid = usize::try_from(CHAIN_FUEL / one_run).unwrap();
    assert!((paid - 1..=paid + 1).contains(&runs), "{runs} runs, {paid} paid for, {one_run} a run");
    // Spent stays spent, and a new chain starts whole.
    assert_eq!(run(&script("return 1"), Mode::Once, &one(""), shout, &mut budget), Err(Error::ChainSpent));
    assert_eq!(run(&script("return 1"), Mode::Once, &one(""), shout, &mut Budget::new()), Ok(Value::Int(1)));
}

#[test]
fn a_chain_stops_when_its_time_is_spent() {
    // Less time than one run's work takes: the chain's time, not the run's work, ends it.
    let mut budget = Budget { fuel: CHAIN_FUEL, time: Duration::from_millis(30) };
    let started = Instant::now();
    assert_eq!(run(&script("while True: pass"), Mode::Once, &one(""), shout, &mut budget), Err(Error::ChainSpent));
    assert!(started.elapsed() < Duration::from_millis(900), "{:?}", started.elapsed());
    // The clock ticks on its own beat, so a run may end up to a tick early: what is left is less
    // than a tick, and nothing more runs.
    assert_eq!(run(&script("return 1"), Mode::Once, &one(""), shout, &mut budget), Err(Error::ChainSpent));
}

#[test]
fn a_program_asked_for_at_once_is_compiled_once() {
    let source = script("return 'compiled once'");
    let key: [u8; 32] = Sha256::digest(format!("{source}\n{}\n", Mode::Once.call()).as_bytes()).into();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                start.wait();
                assert_eq!(text_of(run(&source, Mode::Once, &one(""), shout, &mut Budget::new())), "compiled once");
            });
        }
    });
    let compiled = COMPILED.lock().unwrap().iter().filter(|k| **k == key).count();
    assert_eq!(compiled, 1);
    assert!(!sandbox().unwrap().compiling.lock().unwrap().contains_key(&key), "no turn is left behind");
}

/// A caller that misses the kept program just before it is kept takes its turn after the compile
/// ended: it finds the program and leaves no turn behind either.
#[test]
fn a_caller_who_comes_as_the_compile_ends_leaves_no_turn_behind() {
    let source = "a program only this test keeps";
    let key: [u8; 32] = Sha256::digest(format!("{source}\n{}\n", Mode::Once.call()).as_bytes()).into();
    let sandbox = sandbox().unwrap();
    std::thread::scope(|s| {
        // Held: the caller has missed the program and waits here for its turn.
        let turns = sandbox.compiling.lock().unwrap();
        let late = s.spawn(|| sandbox.compile(source, Mode::Once, Keep::Yes));
        std::thread::sleep(Duration::from_millis(200));
        sandbox.compiled.lock().unwrap().insert(key, Ok(Arc::from(&b"kept"[..])), MAX_COMPILED_BYTES);
        drop(turns);
        assert_eq!(late.join().unwrap().unwrap().as_ref(), b"kept", "it compiled its own");
    });
    assert!(!sandbox.compiling.lock().unwrap().contains_key(&key), "a turn is left behind");
}

#[test]
fn a_run_short_of_work_is_still_stopped_by_its_time() {
    let started = Instant::now();
    let (outcome, _) = measured("while True: pass", u64::MAX / 2, Duration::from_millis(50));
    assert_eq!(outcome, Err(Error::TooLong(Duration::from_millis(50))));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_work_allowed_is_the_bound_on_both_sides() {
    let body = "n = 0\nfor i in range(2000):\n    n += i\nreturn n";
    let (_, used) = measured(body, RUN_FUEL, UNHURRIED);
    // The count is checked where the module's code loops or calls, so the exact boundary is the
    // runtime's: twice the work is well over it, half well short of it.
    assert_eq!(measured(body, used * 2, UNHURRIED).0, Ok(()));
    assert_eq!(measured(body, used / 2, UNHURRIED).0, Err(Error::TooMuchWork));
}

/// Prints the module's instructions per millisecond for a few kinds of work: `FUEL_PER_MS` is the
/// plain loop's. A measurement, not a check: run it alone on an idle host.
#[test]
#[ignore = "a measurement: run alone on an idle host"]
fn fuel_is_about_the_time_it_names() {
    for (what, body) in [
        ("loop", "n = 0\nwhile True:\n    n += 1"),
        ("strings", "s = ''\nwhile True:\n    s = (s + 'abc')[-1000:]"),
        ("dicts", "d = {}\nn = 0\nwhile True:\n    d[str(n % 5000)] = n\n    n += 1"),
        ("json", "import json\nv = {'a': [1, 2, 3], 'b': 'text' * 20}\nwhile True:\n    v = json.loads(json.dumps(v))"),
        ("big int", "return len(str(3 ** (10 ** 7)))"),
    ] {
        let time = Duration::from_millis(500);
        let started = Instant::now();
        let (_, used) = measured(body, u64::MAX / 2, time);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        println!("{what}: {:.0} instructions per ms over {ms:.0} ms", used as f64 / ms);
    }
}

#[test]
fn memory_and_depth_are_bounded() {
    for body in ["a = []\nwhile True: a.append('x' * 100000 + str(len(a)))", "s = 'x'\nwhile True: s += s"] {
        let error = run_body(body, "");
        assert!(matches!(error, Err(Error::Crashed | Error::Script(_) | Error::TooMuchWork)), "{body}: {error:?}");
    }
    assert!(run_body("def f(): return f() + 1\nreturn f()", "").is_err());
    assert!(run_body("import json\nreturn json.loads('[' * 1000000)", "").is_err());
    // The process goes on.
    assert_eq!(text_of(run_body("return ctx['text']", "still here")), "still here");
}

#[test]
fn a_small_output_cannot_expand_without_bound() {
    let big = "x".repeat(10_000);
    let input = one(&big);
    // The script's own output, read as `run` reads it, with a clock no busy
    // machine reaches: what is judged here is the size, never the speed.
    let read = |body: &str| {
        let sandbox = sandbox().unwrap();
        let program = sandbox.compile(&script(body), Mode::Once, Keep::No).unwrap();
        let _place = sandbox.places.take(Kind::Script);
        let mut run = Run::new(sandbox, RUN_FUEL, Duration::from_secs(60), shout).unwrap();
        let (program, program_len) = run.put(&program).unwrap();
        let (data, data_len) = run.put(&input.encoded()).unwrap();
        run.call::<_, ()>("run", (program, program_len, data, data_len)).unwrap();
        input.decode(run.output().unwrap().expect("the script succeeds"))
    };
    assert!(read("return [ctx['text']] * 800").is_some(), "eight megabytes are allowed");
    assert_eq!(read("return [ctx['text']] * 2000"), None);
}

#[test]
fn a_script_reads_the_date_and_time() {
    for body in [
        "from datetime import datetime\nreturn str(datetime.now().year)",
        "from datetime import date\nreturn str(date.today().year)",
        "import time\nreturn str(int(time.time()) // 31557600 + 1970)",
    ] {
        let year = text_of(run_body(body, ""));
        assert!(year.parse::<u32>().is_ok_and(|y| y >= 2026), "{body}: {year}");
    }
}

#[test]
fn a_script_reaches_nothing_of_the_host() {
    for body in [
        "return open('/etc/passwd').read()",
        "import os\nreturn os.getenv('PATH') or 'nothing'",
        "import os\nreturn str(dict(os.environ))",
        "import socket",
        "import subprocess",
        "from pathlib import Path\nreturn Path('/etc/passwd').read_text()",
        "return redact('x')",
    ] {
        let result = run_body(body, "");
        assert!(matches!(result, Err(Error::Script(_))), "{body}: {result:?}");
    }
}

#[test]
fn nothing_passes_from_one_run_to_the_next() {
    let source = "seen = []\ndef transform(ctx):\n    seen.append(ctx['text'])\n    return len(seen)\n";
    for _ in 0..20 {
        assert_eq!(run(source, Mode::Once, &one("secret"), shout, &mut Budget::new()), Ok(Value::Int(1)));
    }
}

#[test]
fn the_same_source_is_another_program_in_another_mode() {
    let source = "def transform(x):\n    return x\n";
    let mut list = Input::default();
    list.list(1);
    list.text("a");
    let expected = Ok(Value::List(vec![Value::Text("a".to_owned())]));
    assert_eq!(run(source, Mode::Once, &list, shout, &mut Budget::new()), expected);
    assert_eq!(run(source, Mode::Each, &list, shout, &mut Budget::new()), expected);
    assert!(matches!(run(source, Mode::Each, &Input::default_null(), shout, &mut Budget::new()), Err(Error::Script(_))));
}

impl Input<'_> {
    fn default_null() -> Self {
        let mut input = Self::default();
        input.null();
        input
    }
}

fn kept(source: &str, mode: Mode) -> bool {
    let key: [u8; 32] = Sha256::digest(format!("{source}\n{}\n", mode.call()).as_bytes()).into();
    sandbox().expect("loads").compiled.lock().expect("not poisoned").programs.contains_key(&key)
}

#[test]
fn a_checked_draft_is_not_kept_and_a_run_program_is() {
    let source = script("return ctx  # kept-or-not");
    assert_eq!(check(&source), Ok(()));
    assert!(!kept(&source, Mode::Once), "a draft is checked once");
    assert!(run(&source, Mode::Once, &one("x"), shout, &mut Budget::new()).is_ok());
    assert!(kept(&source, Mode::Once));
}

#[test]
fn the_compiled_cache_starts_again_past_its_size() {
    let mut cache = CompiledCache::default();
    let program = |n: usize| -> Compiled { Ok(Arc::from(vec![0; n])) };
    cache.insert([1; 32], program(6), 10);
    cache.insert([1; 32], program(6), 10);
    assert_eq!(cache.bytes, 6, "the same program twice counts once");
    cache.insert([2; 32], program(4), 10);
    assert_eq!((cache.programs.len(), cache.bytes), (2, 10), "up to the limit itself");
    cache.insert([3; 32], program(1), 10);
    assert_eq!((cache.programs.len(), cache.bytes), (1, 1), "past it, only the new one");
}

/// Prints what one run costs over a conversation of 160K tokens (about 640 KB of text in 110
/// messages), with a script that changes one key. A measurement: run it alone on an idle host.
#[test]
#[ignore = "a measurement: run alone on an idle host"]
fn a_long_conversation_run_costs() {
    let text = "word ".repeat(1200);
    let messages: Vec<String> = (0..110).map(|n| format!("{n} {text}")).collect();
    let input = || {
        let mut input = Input::default();
        input.object(2);
        input.key("metadata").map(std::iter::empty::<(&str, &str)>());
        input.key("messages").list(messages.len());
        for m in &messages {
            input.object(2);
            input.key("role").text("user");
            input.key("content").text(m);
        }
        input
    };
    let source = "def transform(ctx):\n    ctx['metadata']['bench'] = 'heavy'\n    return ctx\n";
    assert!(run(source, Mode::Once, &input(), shout, &mut Budget::new()).is_ok());
    let rounds = 50;
    let started = Instant::now();
    for _ in 0..rounds {
        let encoded = input();
        assert!(run(source, Mode::Once, &encoded, shout, &mut Budget::new()).is_ok());
    }
    println!("160K conversation: {:.2} ms a run", started.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds));
    // Eight at once, as a busy gateway runs them.
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..rounds {
                    assert!(run(source, Mode::Once, &input(), shout, &mut Budget::new()).is_ok());
                }
            });
        }
    });
    println!("160K conversation, 8 threads: {:.2} ms a run each", started.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds));
}
