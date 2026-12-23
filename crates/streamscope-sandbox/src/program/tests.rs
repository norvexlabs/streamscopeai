use proptest::prelude::*;

use super::*;

fn tools() -> IsTool {
    Arc::new(|name| name.starts_with("t_"))
}

fn begin(source: &str) -> Step {
    start(source, tools())
}

fn waits(step: Step) -> (Vec<Call>, Waiting) {
    match step {
        Step::Waits { calls, program } => (calls, program),
        Step::Ended(ended) => panic!("ended: {ended:?}"),
    }
}

fn ended(step: Step) -> Ended {
    match step {
        Step::Ended(ended) => ended,
        Step::Waits { calls, .. } => panic!("waits for {calls:?}"),
    }
}

fn result(step: Step) -> String {
    ended(step).result.expect("the program succeeds").text
}

fn raised(step: Step) -> String {
    match ended(step).result {
        Err(Fault::Raised(message)) => message,
        other => panic!("expected an error of the program, got {other:?}"),
    }
}

fn ok(call: &Call, json: impl Into<String>) -> Answer {
    Answer { id: call.id, outcome: Ok(json.into()) }
}

/// Runs `source` to its end, each call answered by `tool`, a whole batch at a time.
fn finish(source: &str, mut tool: impl FnMut(&Call) -> Result<String, String>) -> Ended {
    let mut step = begin(source);
    loop {
        let (calls, program) = match step {
            Step::Ended(ended) => return ended,
            Step::Waits { calls, program } => (calls, program),
        };
        step = program.resume(calls.iter().map(|c| Answer { id: c.id, outcome: tool(c) }).collect());
    }
}

const FOUR: &str = "import asyncio\nr = await asyncio.gather(*[t_page(n=n) for n in range(4)])\n";

#[test]
fn a_program_without_tools_ends_at_once() {
    let end = ended(begin("print('a', 1)\nprint('b')\n[1, 2.5, None, True, 'é', (1,), {'k': 2 ** 70}]"));
    assert_eq!(end.result.unwrap().text, r#"[1,2.5,null,true,"é",[1],{"k":1180591620717411303424}]"#);
    assert_eq!(end.printed, Cut { text: "a 1\nb\n".to_owned(), left_out: 0 });
    assert_eq!(end.not_made, 0);
    assert_eq!(result(begin("x = 1")), "null");
}

#[test]
fn calls_of_a_batch_come_together_and_answers_in_any_order() {
    let (calls, program) = waits(begin(&format!("{FOUR}r")));
    let seen: Vec<_> = calls.iter().map(|c| (c.tool.as_str(), c.arguments.as_str())).collect();
    assert_eq!(seen, [("t_page", r#"{"n":0}"#), ("t_page", r#"{"n":1}"#), ("t_page", r#"{"n":2}"#), ("t_page", r#"{"n":3}"#)]);
    let answers = calls.iter().enumerate().rev().map(|(n, c)| ok(c, format!("{{\"v\":{n}}}"))).collect();
    assert_eq!(result(program.resume(answers)), r#"[{"v":0},{"v":1},{"v":2},{"v":3}]"#);
}

#[test]
fn a_program_goes_on_with_some_of_its_answers() {
    let (calls, program) = waits(begin(&format!("{FOUR}r")));
    let (none, program) = waits(program.resume(vec![ok(&calls[2], "2")]));
    assert_eq!(none, []);
    let (none, program) = waits(program.resume(vec![]));
    assert_eq!(none, []);
    let rest = [0, 1, 3].map(|n| ok(&calls[n], n.to_string())).to_vec();
    assert_eq!(result(program.resume(rest)), "[0,1,2,3]");
}

/// Answers are read one at a time, so the first starts one task's next call before the second
/// starts the other's: both calls reach the caller.
#[test]
fn every_call_reaches_the_caller_once() {
    let source = "import asyncio
async def chain(n):
    a = await t_first(n=n)
    b = await t_second(n=a)
    return await t_third(n=b)
await asyncio.gather(*[chain(n) for n in range(5)])";
    let mut seen = Vec::new();
    let end = finish(source, |call| {
        seen.push(format!("{} {}", call.tool, call.arguments));
        Ok(call.arguments[5..call.arguments.len() - 1].to_owned())
    });
    assert_eq!(end.result.unwrap().text, "[0,1,2,3,4]");
    let expected: Vec<_> =
        ["t_first", "t_second", "t_third"].iter().flat_map(|t| (0..5).map(move |n| format!("{t} {{\"n\":{n}}}"))).collect();
    assert_eq!(seen, expected);
}

#[test]
fn everything_a_program_holds_survives_a_wait() {
    let source = "import re, json, datetime
class Box:
    def __init__(self, v): self.v = v
b, s, d = Box([1, 2]), {3, 4}, datetime.date(2026, 12, 22)
def twice(x): return x * 2
print('before')
one = await t_one()
print('after')
[one, b.v, sorted(s), d.isoformat(), twice(4), re.findall('[a-z]', 'a1b'), json.dumps({'a': 1})]";
    let end = finish(source, |_| Ok("18446744073709551615".to_owned()));
    assert_eq!(
        end.result.unwrap().text,
        r#"[18446744073709551615,[1,2],[3,4],"2026-12-22",8,["a","b"],"{\"a\": 1}"]"#
    );
    assert_eq!(end.printed.text, "before\nafter\n");
}

#[test]
fn a_failed_call_is_an_error_the_program_can_catch() {
    let caught = "try:\n    await t_x()\nexcept RuntimeError as e:\n    r = 'caught ' + str(e)\nr";
    assert_eq!(finish(caught, |_| Err("no such page".to_owned())).result.unwrap().text, r#""caught no such page""#);
    let Err(Fault::Raised(message)) = finish("await t_x()", |_| Err("no such page".to_owned())).result else { panic!() };
    assert!(message.contains("RuntimeError: no such page") && message.contains("line 1"), "{message}");
}

/// The answers after the one that ended the program would replace its error with their own.
#[test]
fn the_error_told_is_the_one_that_ended_the_program() {
    let (calls, program) = waits(begin(FOUR));
    let answers = vec![ok(&calls[0], "0"), Answer { id: calls[1].id, outcome: Err("the real one".to_owned()) }, ok(&calls[2], "2"), ok(&calls[3], "3")];
    let message = raised(program.resume(answers));
    assert!(message.contains("the real one"), "{message}");
}

#[test]
fn an_answer_that_is_not_json_is_an_error_and_not_a_crash() {
    for bad in ["", "{", "nan", "[1] 2", &"[".repeat(100_000)] {
        let end = finish("try:\n    await t_x()\nexcept ValueError as e:\n    r = str(e)\nr", |_| Ok(bad.to_owned()));
        let text = end.result.unwrap().text;
        assert!(text.contains("cannot be read"), "{text}");
    }
}

#[test]
fn an_unknown_answer_ends_the_program() {
    let (calls, program) = waits(begin("await t_x()"));
    assert!(raised(program.resume(vec![Answer { id: calls[0].id + 1, outcome: Ok("1".to_owned()) }])).contains("unknown call_id"));
    let (calls, program) = waits(begin(FOUR));
    assert!(raised(program.resume(vec![ok(&calls[0], "1"), ok(&calls[0], "1")])).contains("unknown call_id"), "twice");
}

#[test]
fn only_a_tool_is_a_function_and_only_by_name() {
    let message = raised(begin("await other(n=1)"));
    assert!(message.contains("NameError") && message.contains("other"), "{message}");
    let message = raised(begin("await t_x(1)"));
    assert!(message.contains("TypeError") && message.contains("named arguments"), "{message}");
}

/// Python as models write it: the parallel forms, the modules used without an import.
#[test]
fn tools_are_called_in_every_way_a_coroutine_is() {
    for parallel in [
        "await asyncio.gather(*(t_x(n=n) for n in range(3)))",
        "await asyncio.gather(*[t_x(n=n) for n in range(3)])",
        "await asyncio.gather(*map(lambda n: t_x(n=n), range(3)))",
        "calls = (t_x(n=n) for n in range(3))\nawait asyncio.gather(*calls)",
        "calls = [asyncio.create_task(t_x(n=n)) for n in range(3)]\n[await c for c in calls]",
        "from asyncio import gather\nasync def one(n): return await t_x(n=n)\nawait gather(*(one(n) for n in range(3)))",
        "async def main(): return await asyncio.gather(*(t_x(n=n) for n in range(3)))\nawait main()",
        "async def main(): return await asyncio.gather(*(t_x(n=n) for n in range(3)))\nasyncio.run(main())",
    ] {
        let (calls, program) = waits(begin(parallel));
        let asked: Vec<&str> = calls.iter().map(|c| c.arguments.as_str()).collect();
        assert_eq!(asked, [r#"{"n":0}"#, r#"{"n":1}"#, r#"{"n":2}"#], "{parallel}");
        let end = ended(program.resume(calls.iter().map(|c| ok(c, c.id.to_string())).collect()));
        let want = format!("[{}]", calls.iter().map(|c| c.id.to_string()).collect::<Vec<_>>().join(","));
        assert_eq!((end.result.unwrap().text.replace(' ', ""), end.not_made), (want, 0), "{parallel}");
    }
    for module in ["collections.Counter('a')['a']", "math.floor(1.5)", "len(json.dumps(1))", "len(re.findall('a', 'a'))"] {
        assert_eq!(result(begin(module)), "1", "{module}");
    }
}

/// A traceback shows the program's own lines, not those that define its tools.
#[test]
fn an_error_points_at_the_program_alone() {
    let (calls, program) = waits(begin("x = 1\nawait t_x(n=x)"));
    let message = raised(program.resume(vec![Answer { id: calls[0].id, outcome: Err("no such thing".to_owned()) }]));
    assert!(message.contains("\"program.py\", line 2") && message.contains("RuntimeError: no such thing"), "{message}");
    assert!(!message.contains("_tool") && !message.contains("python-input"), "{message}");
    assert!(raised(begin("x = (")).contains("\"program.py\", line 1"));
}

/// A word that is a tool's name in a text or a comment changes nothing.
#[test]
fn a_program_can_name_its_own_what_a_tool_is_named() {
    assert_eq!(result(begin("# t_x\ndef t_x(n): return n + 1\nt_x(1)")), "2");
    assert_eq!(result(begin("'t_x and t_y'")), r#""t_x and t_y""#);
}

#[test]
fn an_argument_json_cannot_hold_is_an_error_that_names_it() {
    for (value, named) in [("{1, 2}", "set"), ("{1: 2}", "int"), ("b'x'", "bytes"), ("float('nan')", "nan"), ("float('inf')", "infinity")] {
        let message = raised(begin(&format!("await t_x(v={value})")));
        assert!(message.contains("TypeError") && message.contains(named), "{value}: {message}");
    }
    let nested = |lists: usize| format!("v = 1\nfor _ in range({lists}): v = [v]\nawait t_x(v=v)");
    // The arguments' own object is the first level.
    assert_eq!(waits(begin(&nested(63))).0.len(), 1);
    assert!(raised(begin(&nested(64))).contains("nested too deeply"));
}

#[test]
fn a_result_json_cannot_hold_is_shown_as_python_shows_it() {
    assert_eq!(result(begin("{1}")), r#""{1}""#);
    assert_eq!(result(begin("{1: 'a'}")), r#""{1: 'a'}""#);
}

#[test]
fn a_call_not_waited_for_is_counted_and_not_made() {
    let end = ended(begin("t_delete(id=1)\nt_delete(id=2)\n'done'"));
    assert_eq!((end.result.unwrap().text.as_str(), end.not_made), (r#""done""#, 2));
    let end = ended(begin("t_delete(id=1)\nraise ValueError('x')"));
    assert_eq!(end.not_made, 1);
    // Nor with a call the program did wait for: a coroutine nobody awaits never starts.
    let (calls, program) = waits(begin("t_a()\nawait t_b()"));
    assert_eq!(calls.iter().map(|c| c.tool.as_str()).collect::<Vec<_>>(), ["t_b"]);
    assert_eq!(ended(program.resume(vec![ok(&calls[0], "1")])).not_made, 1);
    // The count is the program's to overwrite, and then nothing is said.
    assert_eq!(ended(begin("t_a()\n_tools_called = 'x'")).not_made, 0);
}

#[test]
fn a_program_makes_its_calls_and_not_one_more() {
    let source = |n: u32| format!("import asyncio\nfor i in range({n}): await t_x(i=i)\n'done'");
    let mut made = 0;
    let end = finish(&source(MAX_CALLS), |_| { made += 1; Ok("1".to_owned()) });
    assert_eq!((end.result.unwrap().text.as_str(), made), (r#""done""#, MAX_CALLS));
    let mut made = 0;
    let end = finish(&source(MAX_CALLS + 1), |_| { made += 1; Ok("1".to_owned()) });
    let Err(Fault::Raised(message)) = end.result else { panic!("{end:?}") };
    assert!(message.contains("all the calls it may make"), "{message}");
    assert_eq!(made, MAX_CALLS);
    // At once: none is made, for the program never came to wait.
    assert_eq!(ended(begin("import asyncio\nawait asyncio.gather(*[t_x(i=i) for i in range(101)])")).not_made, MAX_CALLS);
}

fn text_answer(bytes: usize) -> String {
    format!("\"{}\"", "x".repeat(bytes - 2))
}

#[test]
fn an_answer_is_read_up_to_its_limit() {
    let source = "try:\n    r = len(await t_x())\nexcept RuntimeError as e:\n    r = str(e)\nr";
    let at = |bytes: usize| finish(source, |_| Ok(text_answer(bytes))).result.unwrap().text;
    assert_eq!(at(MAX_ANSWER_BYTES), (MAX_ANSWER_BYTES - 2).to_string());
    assert!(at(MAX_ANSWER_BYTES + 1).contains("over 1 MB"));
}

#[test]
fn the_answers_of_a_program_have_a_limit_together() {
    let source = "read = 0\ntry:\n    while True:\n        await t_x()\n        read += 1\nexcept RuntimeError as e:\n    r = [read, str(e)]\nr";
    let text = finish(source, |_| Ok(text_answer(MAX_ANSWER_BYTES))).result.unwrap().text;
    assert_eq!(text, r#"[16,"the answers of this program are over 16 MB together"]"#);
}

/// Records, the costliest shape in memory: four answers of the largest size at once.
#[test]
fn a_batch_of_the_largest_answers_fits() {
    let record = r#"{"id":1234,"name":"a record of some kind","tags":["a","b"],"ok":true},"#;
    let mut answer = format!("[{}", record.repeat((MAX_ANSWER_BYTES - 2) / record.len()));
    answer.pop();
    answer.push(']');
    let end = finish(&format!("{FOUR}sum(len(x) for x in r)"), |_| Ok(answer.clone()));
    assert_eq!(end.result.unwrap().text, (4 * ((MAX_ANSWER_BYTES - 2) / record.len())).to_string());
}

#[test]
fn a_program_keeps_so_much_while_it_waits_and_no_more() {
    let keeps = |bytes: usize| begin(&format!("s = 'x' * {bytes}\nawait t_x()\nlen(s)"));
    let (calls, program) = waits(keeps(MAX_SAVED_BYTES - (64 << 10)));
    assert!(program.bytes() <= MAX_SAVED_BYTES);
    assert_eq!(result(program.resume(vec![ok(&calls[0], "1")])), (MAX_SAVED_BYTES - (64 << 10)).to_string());
    assert_eq!(ended(keeps(MAX_SAVED_BYTES)).result, Err(Fault::KeepsTooMuch));
}

/// Far past the limit too: a loop that still holds its last batch of records when it calls again.
#[test]
fn a_program_that_keeps_its_records_is_told_so_and_does_not_crash() {
    let record = r#"{"id":1234,"name":"a record of some kind","tags":["a","b"],"ok":true},"#;
    let mut answer = format!("[{}", record.repeat(900_000 / record.len()));
    answer.pop();
    answer.push(']');
    let end = finish(&format!("{FOUR}await t_x()\nlen(r)"), |_| Ok(answer.clone()));
    assert_eq!(end.result, Err(Fault::KeepsTooMuch));
}

#[test]
fn a_small_program_is_small_while_it_waits() {
    let (_, program) = waits(begin("await t_x()"));
    assert!(program.bytes() < 64 << 10, "{}", program.bytes());
}

#[test]
fn the_source_has_a_limit() {
    let source = |bytes: usize| format!("1{}", " ".repeat(bytes - 1));
    assert_eq!(result(begin(&source(MAX_SOURCE_BYTES))), "1");
    assert_eq!(ended(begin(&source(MAX_SOURCE_BYTES + 1))).result, Err(Fault::TooLong));
    assert!(raised(begin("def f(:\n  pass")).contains("SyntaxError"));
}

#[test]
fn what_is_told_to_the_model_is_cut() {
    let of = |bytes: usize| ended(begin(&format!("'x' * {}", bytes - 2))).result.unwrap();
    assert_eq!((of(MAX_RESULT_BYTES).text.len(), of(MAX_RESULT_BYTES).left_out), (MAX_RESULT_BYTES, 0));
    assert_eq!((of(MAX_RESULT_BYTES + 1).text.len(), of(MAX_RESULT_BYTES + 1).left_out), (MAX_RESULT_BYTES, 1));

    let printed = |code: &str| ended(begin(code)).printed;
    assert_eq!(printed("print('x' * 16383)"), Cut { text: format!("{}\n", "x".repeat(16383)), left_out: 0 });
    assert_eq!(printed("print('x' * 16384)"), Cut { text: "x".repeat(16384), left_out: 1 });
    // Once something is left out, nothing later is kept: the text has no hole.
    assert_eq!(printed("print('x' * 16380 + 'é' * 9, end='')\nprint('a', end='')").text, format!("{}éé", "x".repeat(16380)));

    let message = raised(begin("raise ValueError('y' * 100000)"));
    assert!(message.len() < MAX_ERROR_BYTES + 100 && message.starts_with("Traceback"), "{}", message.len());
}

#[test]
fn a_cut_never_splits_a_character() {
    assert_eq!(cut("aé".as_bytes(), 2), Cut { text: "a".to_owned(), left_out: 2 });
    assert_eq!(cut("aé".as_bytes(), 3), Cut { text: "aé".to_owned(), left_out: 0 });
    assert_eq!(cut(b"", 3), Cut { text: String::new(), left_out: 0 });
}

#[test]
fn work_and_time_are_counted_over_the_whole_program() {
    // Each step is far below the limit; together they are over it.
    let source = "for i in range(100):\n    await t_x()\n    n = 0\n    for k in range(1500000): n += k\n'done'";
    let mut steps = 0;
    let end = finish(source, |_| { steps += 1; Ok("1".to_owned()) });
    assert!(matches!(end.result, Err(Fault::TooMuchWork | Fault::TooSlow)), "{end:?}");
    assert!((2..100).contains(&steps), "{steps}");
    // What a step used is not given back.
    let (calls, program) = waits(begin("n = 0\nfor k in range(200000): n += k\nawait t_x()"));
    let first = program.left;
    assert!(first.fuel < FUEL && first.time < TIME && first.calls == MAX_CALLS - 1);
    drop((calls, program));
}

#[test]
fn a_program_without_end_is_stopped() {
    let short = Left { fuel: FUEL / 20, time: Duration::from_secs(60), ..WHOLE };
    for source in ["while True: pass", "while True:\n    try:\n        while True: pass\n    except BaseException: pass"] {
        assert_eq!(ended(start_with(source, tools(), short)).result, Err(Fault::TooMuchWork), "{source}");
    }
    let quick = Left { fuel: u64::MAX / 2, time: Duration::from_millis(50), ..WHOLE };
    assert_eq!(ended(start_with("while True: pass", tools(), quick)).result, Err(Fault::TooSlow));
    let spent = Left { time: Duration::from_millis(5), ..WHOLE };
    assert_eq!(ended(start_with("1", tools(), spent)).result, Err(Fault::TooSlow));
}

#[test]
fn a_program_that_waits_for_nothing_ends() {
    let source = "import asyncio\nasync def f(): return 1\nawait asyncio.gather(f(), f())";
    assert_eq!(result(begin(source)), "[1,1]");
    assert!(raised(begin("import asyncio\nawait asyncio.sleep(1)")).contains("not available"));
}

#[test]
fn a_program_reaches_nothing_of_the_host() {
    for source in ["open('/etc/passwd').read()", "import os\nos.getenv('PATH') or 'nothing'", "import socket", "import subprocess", "redact_pii('x')"] {
        raised(begin(source));
    }
    assert!(matches!(ended(begin("a = []\nwhile True: a.append('x' * 100000 + str(len(a)))")).result, Err(Fault::Crashed | Fault::TooMuchWork | Fault::Raised(_))));
    assert_eq!(result(begin("'still here'")), r#""still here""#);
}

#[test]
fn programs_do_not_see_each_other() {
    let (a_calls, a) = waits(begin("me = 'a'\nawait t_x()\nme"));
    let (b_calls, b) = waits(begin("me = 'b'\nawait t_x()\nme"));
    assert!(raised(begin("me")).contains("NameError"));
    assert_eq!(result(b.resume(vec![ok(&b_calls[0], "1")])), r#""b""#);
    assert_eq!(result(a.resume(vec![ok(&a_calls[0], "1")])), r#""a""#);
}

/// Many wait at once while only [`places`] run.
#[test]
fn a_waiting_program_holds_no_place() {
    let waiting: Vec<_> = (0..places() * 4 + 8).map(|n| waits(begin(&format!("await t_x()\n{n}")))).collect();
    for (n, (calls, program)) in waiting.into_iter().enumerate() {
        assert_eq!(result(program.resume(vec![ok(&calls[0], "1")])), n.to_string());
    }
}

proptest! {
    /// Claims: any bytes are read as calls or refused, never a panic, and what is read is all there was.
    /// Does not claim that a call read is one the program made: the caller checks names and arguments.
    #[test]
    fn any_bytes_are_calls_or_refused(made in prop::collection::vec((any::<u32>(), ".{0,8}", ".{0,8}"), 0..5), tail in any::<Vec<u8>>()) {
        let mut bytes = Vec::new();
        for (id, tool, arguments) in &made {
            bytes.extend_from_slice(&id.to_le_bytes());
            for text in [tool, arguments] {
                bytes.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
                bytes.extend_from_slice(text.as_bytes());
            }
        }
        let expected: Vec<_> = made.into_iter().map(|(id, tool, arguments)| Call { id, tool, arguments }).collect();
        prop_assert_eq!(calls(&bytes), Some(expected.clone()));
        if !bytes.is_empty() {
            prop_assert_ne!(calls(&bytes[..bytes.len() - 1]), Some(expected.clone()));
        }
        bytes.extend_from_slice(&tail);
        if let Some(read) = calls(&bytes) {
            prop_assert_eq!(&read[..expected.len()], &expected[..]);
            prop_assert_eq!(read.iter().map(|c| 12 + c.tool.len() + c.arguments.len()).sum::<usize>(), bytes.len());
        }
    }
}
