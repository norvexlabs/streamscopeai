use std::sync::atomic::AtomicUsize;

use streamscope_core::config::mcp::McpVirtualServer;
use streamscope_sandbox::program::Cut;

use uuid::Uuid;

use super::*;

const MIB: u64 = 1 << 20;
/// The programs' share of 1 GiB.
const ONE_GIB: u64 = (1 << 30) / 100 * 20;
const WAIT: Duration = Duration::from_millis(20);

fn server(slug: &str) -> McpVirtualServer {
    McpVirtualServer {
        id: Uuid::new_v4(),
        tenant_id: Uuid::nil(),
        slug: slug.into(),
        name: slug.into(),
        description: None,
        display_title: None,
        website_url: None,
        enabled: true,
        oauth_enabled: false,
        sampling_intercept: None,
        merged: None,
    }
}

fn named(row: &McpVirtualServer) -> Server<'_> {
    super::super::tool_search::named(vec![(row, &[])]).remove(0)
}

/// The tools `names` of the server `git-hub`, each with a parameter `from`.
fn tools(names: &[&str]) -> Tools {
    let row = server("git-hub");
    let server = named(&row);
    let schema = json!({"properties": {"from": {"type": "integer"}, "n": {"type": "integer"}}});
    let found: Vec<_> = names.iter().map(|n| Found { server: &server, tool: json!({"name": n, "inputSchema": schema}), built_in: false }).collect();
    Tools::new(&found, Missing { servers: vec!["jira: sign in first".into()], tools: Vec::new() })
}

fn cut_text(text: &str) -> Cut {
    Cut { text: text.into(), left_out: 0 }
}

fn end(result: Result<&str, Fault>, printed: &str, not_made: u32) -> End {
    End::Ended(Ended { result: result.map(cut_text), printed: cut_text(printed), not_made })
}

fn made(tool: &str, outcome: Option<Result<(), &str>>) -> Made {
    Made { tool: tool.into(), called: None, arguments: "{\"n\":1}".into(), outcome: outcome.map(|o| o.map_err(str::to_owned)), stop: Stop::default() }
}

/// What the model is told of a program that made `made`.
fn told(end: &End, made: &[Made], unavailable: &[String]) -> Result<String, String> {
    let made = made.iter().map(|m| Made { tool: m.tool.clone(), called: m.called.clone(), arguments: m.arguments.clone(), outcome: m.outcome.clone(), stop: Stop::default() });
    super::told(end, &Journal { made: made.collect(), unsent: 0, missing: Missing { servers: unavailable.to_vec(), tools: Vec::new() } })
}

/// A program of one person, on a gateway of its own.
async fn run_on<F>(capacity: &Capacity, source: &str, names: &[&str], call: impl Fn(String, Map<String, Value>) -> F) -> (Ended, Vec<Made>)
where
    F: Future<Output = Result<String, String>>,
{
    let place = capacity.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::nil())), WAIT).await.map_err(|_| "busy").unwrap();
    let journal = Mutex::default();
    match drive(capacity, &place, source.into(), async { tools(names) }, call, &journal).await {
        Ok(End::Ended(ended)) => (ended, journal.into_inner().unwrap().made),
        _ => panic!("the program did not end by itself"),
    }
}

fn capacity() -> Capacity {
    Capacity::new(ONE_GIB, 1).expect("enough memory")
}

#[test]
fn a_gateway_offers_programs_from_one_gibibyte_and_as_many_as_fit() {
    assert!(Capacity::new(memory::LEAST - 1, 1).is_none());
    assert_eq!(Capacity::new(ONE_GIB, 1).unwrap().count, 128);
    assert_eq!(Capacity::new(MEMORY_PER_PLACE * (MOST_PLACES as u64 - 1), 1).unwrap().count, MOST_PLACES - 1);
    assert_eq!(Capacity::new(MEMORY_PER_PLACE * MOST_PLACES as u64, 1).unwrap().count, MOST_PLACES);
    assert_eq!(Capacity::new(u64::MAX, 1).unwrap().count, MOST_PLACES);
}

#[tokio::test]
async fn a_person_takes_their_part_of_the_places_and_no_more() {
    let gateway = capacity();
    let id = |n: u128| (TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(n)));
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(gateway.place(id(1), WAIT).await.map_err(|_| "busy").unwrap());
    }
    assert!(gateway.place(id(1), WAIT).await.err().unwrap().contains("you have 16 programs"));
    // Another person is not held back.
    assert!(gateway.place(id(2), WAIT).await.is_ok());
    held.pop();
    assert!(gateway.place(id(1), WAIT).await.is_ok());
    // The same person in another tenant is another person.
    held.push(gateway.place(id(1), WAIT).await.map_err(|_| "busy").unwrap());
    assert!(gateway.place((TenantId::from_config(Uuid::from_u128(9)), McpAccount::new(Uuid::from_u128(1))), WAIT).await.is_ok());
}

#[tokio::test]
async fn a_person_who_leaves_while_a_program_computes_is_still_the_same_person() {
    let gateway = capacity();
    let id = (TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(1)));
    let place = gateway.place(id, WAIT).await.map_err(|_| "busy").unwrap();
    let person = Arc::downgrade(&place.person);
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let step = move || {
        let _ = ended.recv();
        Step::Ended(Ended::failed(Fault::BadOutput))
    };
    assert!(tokio::time::timeout(Duration::from_millis(100), gateway.compute(&place.person, step)).await.is_err());
    drop(place);
    let again = gateway.person(id);
    assert!(std::ptr::eq(Arc::as_ptr(&again), person.as_ptr()));
    assert_eq!(again.computes.available_permits(), 0, "their thread is still taken");
    end.send(()).unwrap();
    let step = || Step::Ended(Ended::failed(Fault::BadOutput));
    assert!(tokio::time::timeout(Duration::from_secs(10), gateway.compute(&again, step)).await.unwrap().is_some());
}

#[tokio::test]
async fn a_full_gateway_says_so_and_forgets_who_left() {
    let gateway = capacity();
    let mut held = Vec::new();
    for n in 0..128 {
        held.push(gateway.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(n / 16))), WAIT).await.map_err(|_| "busy").unwrap());
    }
    assert!(gateway.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(99))), WAIT).await.err().unwrap().contains("too many programs"));
    held.clear();
    assert!(gateway.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(99))), WAIT).await.is_ok());
    assert!(gateway.people.lock().unwrap().len() <= 2);
}

#[tokio::test]
async fn what_a_program_keeps_and_reads_is_counted_and_given_back() {
    let gateway = capacity();
    let held = AtomicUsize::new(0);
    let source = "kept = 'x' * (3 << 20)\na = await git_hub__x()\nb = await git_hub__x()\nlen(kept) + len(a) + len(b)";
    let (ended, _) = run_on(&gateway, source, &["x"], |_, _| async {
        held.store(gateway.memory.held_bytes(0) as usize, Ordering::SeqCst);
        Ok(format!("\"{}\"", "y".repeat(1000)))
    })
    .await;
    assert_eq!(ended.result.unwrap().text, ((3 << 20) + 2000).to_string());
    let held = held.into_inner() as u64;
    assert!((3 * MIB..5 * MIB).contains(&held), "{held}");
    assert_eq!(gateway.memory.held_bytes(0), 0, "all given back");
}

#[tokio::test]
async fn a_program_is_stopped_or_told_where_the_memory_is_full() {
    let gateway = capacity();
    let id = (TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::nil()));
    // The same person's other work leaves 1 MiB of their part.
    let person = gateway.person(id);
    let other = gateway.memory.share(&person.memory);
    other.grow_to(person.memory.limit_bytes() - MIB).unwrap();
    // An answer that does not fit is an error the program can catch.
    let source = "try:\n    await git_hub__x()\nexcept RuntimeError as e:\n    print(e)";
    let (ended, made) = run_on(&gateway, source, &["x"], |_, _| async { Ok(format!("\"{}\"", "y".repeat(1 << 20))) }).await;
    assert_eq!(ended.printed.text.trim_end(), NO_MEMORY);
    assert!(matches!(&made[0].outcome, Some(Err(why)) if why.contains("no memory free")));
    // What it would keep and cannot stops it, before its call is made.
    let place = gateway.place(id, WAIT).await.map_err(|_| "busy").unwrap();
    let source = "kept = 'x' * (2 << 20)\nawait git_hub__x()\nlen(kept)".to_owned();
    let journal = Mutex::default();
    let end = drive(&gateway, &place, source, async { tools(&["x"]) }, |_, _| async { Ok("1".into()) }, &journal).await;
    assert!(end.is_err() && journal.into_inner().unwrap().made.is_empty());
    assert_eq!(result(&End::NoMemory), "memory");
    assert!(told(&End::NoMemory, &[], &[]).unwrap_err().contains(NO_MEMORY));
    drop(place);
    // Nor does one start with nothing left, and another person's does.
    other.grow_to(person.memory.limit_bytes()).unwrap();
    assert!(gateway.place(id, WAIT).await.err().unwrap().contains("No call was made"));
    assert!(gateway.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::from_u128(1))), WAIT).await.is_ok());
}

#[tokio::test]
async fn a_program_calls_a_tool_by_its_own_names() {
    let source = "a = await git_hub__get_page(from_=1, n=2)\na['n'] + 1";
    let (ended, made) = run_on(&capacity(), source, &["get-page"], |name, arguments| async move {
        assert_eq!((name.as_str(), Value::Object(arguments)), ("git_hub__get-page", json!({"from": 1, "n": 2})));
        Ok("{\"n\": 41}".into())
    })
    .await;
    assert_eq!(ended.result.unwrap().text, "42");
    assert_eq!(made.len(), 1);
}

#[tokio::test]
async fn calls_run_a_few_at_a_time() {
    let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let source = "import asyncio\nlen(await asyncio.gather(*[git_hub__x(n=n) for n in range(12)]))";
    let (ended, made) = run_on(&capacity(), source, &["x"], |_, _| async {
        most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(5)).await;
        now.fetch_sub(1, Ordering::SeqCst);
        Ok("1".into())
    })
    .await;
    assert_eq!(ended.result.unwrap().text, "12");
    assert_eq!((made.len(), most.into_inner()), (12, AT_ONCE));
}

/// A call that waited for its turn when the program was stopped was not made, and is not said to be.
#[tokio::test]
async fn a_stopped_program_names_the_calls_it_made_and_counts_the_others() {
    let gateway = capacity();
    let place = gateway.place((TenantId::from_config(Uuid::nil()), McpAccount::new(Uuid::nil())), WAIT).await.map_err(|_| "busy").unwrap();
    let source = "await asyncio.gather(*[git_hub__get_page(from_=n) for n in range(12)])".to_owned();
    let (journal, sent) = (Mutex::default(), AtomicUsize::new(0));
    let call = |_, _| {
        sent.fetch_add(1, Ordering::SeqCst);
        std::future::pending()
    };
    let stopped = tokio::time::timeout(Duration::from_secs(2), drive(&gateway, &place, source, async { tools(&["get-page"]) }, call, &journal)).await;
    assert!(stopped.is_err());
    let journal = journal.into_inner().unwrap();
    assert_eq!((journal.made.len(), journal.unsent, sent.into_inner()), (AT_ONCE, 12 - AT_ONCE, AT_ONCE));
    let why = super::told(&End::OutOfTime, &journal).unwrap_err();
    // With the names `call` takes, where Python has others.
    assert!(why.contains("Calls made: 4.") && why.contains("8 more calls were not made"), "{why}");
    assert!(why.contains("- git_hub__get_page (for `call`: \"git_hub__get-page\"): 4 without an answer"), "{why}");
    assert!(why.contains("{\"from\":0}; {\"from\":1}"), "{why}");
}

#[tokio::test]
async fn a_program_reaches_the_tools_it_was_given_and_nothing_else() {
    for name in ["search", "call", "run_code", "git_hub__other", "jira__x"] {
        let (ended, made) = run_on(&capacity(), &format!("await {name}(n=1)"), &["x"], |_, _| async { panic!("called") }).await;
        let Err(Fault::Raised(why)) = ended.result else { panic!("{name}: {ended:?}") };
        assert!(why.contains("NameError") && made.is_empty(), "{name}: {why}");
    }
}

#[tokio::test]
async fn a_failed_call_is_an_error_the_program_can_catch() {
    let source = "try:\n    await git_hub__x()\nexcept RuntimeError as e:\n    r = str(e)\nr";
    let (ended, made) = run_on(&capacity(), source, &["x"], |_, _| async { Err("blocked by a rule".into()) }).await;
    assert_eq!(ended.result.unwrap().text, "\"blocked by a rule\"");
    assert_eq!(made[0].outcome, Some(Err("blocked by a rule".into())));
}

/// The number the guardrail found is told to nobody again; the arguments of a call that failed for
/// another reason are.
#[tokio::test]
async fn the_arguments_the_guardrail_refused_are_not_shown() {
    let source = "for n in [4111, 5500]:\n    try:\n        await git_hub__x(n=n)\n    except RuntimeError:\n        pass";
    let (_, made) = run_on(&capacity(), source, &["x"], |_, arguments| async move {
        // As the guardrail's gate does; the answer need not be its own words.
        let stop = Stop::current();
        stop.hide_arguments(true);
        if arguments["n"] != 4111 {
            stop.hide_arguments(false);
        }
        Err("no such page".into())
    })
    .await;
    let journal = Journal { made, unsent: 0, missing: Missing::default() };
    let why = super::told(&End::OutOfTime, &journal).unwrap_err();
    assert!(!why.contains("4111"), "{why}");
    assert!(why.contains(&format!("failed: {NOT_SHOWN}; {{\"n\":5500}}")), "{why}");
}

/// A number too large for JSON's reader fails the call before any check reads it. The value is put
/// together by the program: its failure quotes the line it wrote.
#[tokio::test]
async fn arguments_nothing_could_read_are_not_shown() {
    let source = "await git_hub__x(card=' '.join(['4111'] * 2), n=10**400)";
    let (ended, made) = run_on(&capacity(), source, &["x"], |_, _| async { panic!("called") }).await;
    let why = super::told(&End::Ended(ended), &Journal { made, unsent: 0, missing: Missing::default() }).unwrap_err();
    assert!(why.contains("malformed") && why.contains(NOT_SHOWN) && !why.contains("4111 4111"), "{why}");
}

#[test]
fn only_the_servers_a_program_names_are_asked_for_their_tools() {
    let rows = [server("git"), server("git-hub"), server("jira")];
    let servers: Vec<_> = rows.iter().map(named).collect();
    let asked = |source: &str| -> Vec<String> { servers_named(source, &servers).into_iter().map(|s| s.name).collect() };
    assert_eq!(asked("await git_hub__x()"), ["git_hub"]);
    assert_eq!(asked("await git__x(); await jira__y()"), ["git", "jira"]);
    assert!(asked("1 + 1").is_empty());
}

#[test]
fn a_result_is_told_as_it_is() {
    assert_eq!(told(&end(Ok("{\"a\":1}"), "", 0), &[], &[]), Ok("{\"a\":1}".into()));
    assert_eq!(told(&end(Ok("\"a\\nb\""), "", 0), &[], &[]), Ok("a\nb".into()));
    assert_eq!(told(&end(Ok("null"), "seen\n", 0), &[], &[]), Ok("seen".into()));
    assert_eq!(told(&end(Ok("1"), "seen\n", 0), &[], &[]), Ok("1\n\nPrinted:\nseen".into()));
    // Calls that all answered need no word.
    assert_eq!(told(&end(Ok("1"), "", 0), &[made("t", Some(Ok(())))], &["jira: sign in".into()]), Ok("1".into()));
    let long = End::Ended(Ended { result: Ok(Cut { text: "[1".into(), left_out: 9 }), printed: cut_text(""), not_made: 0 });
    assert_eq!(told(&long, &[], &[]), Ok("[1\n[... 9 more bytes left out. Return less: only what you need.]".into()));
}

#[test]
fn a_program_that_gives_nothing_back_is_a_failure() {
    let why = told(&end(Ok("null"), "", 2), &[], &[]).unwrap_err();
    assert!(why.contains("gave nothing back") && why.contains("2 calls were not made"), "{why}");
}

#[test]
fn a_failure_says_which_calls_were_made_and_which_servers_are_missing() {
    let calls = [made("a", Some(Ok(()))), made("b", Some(Err("no such id"))), made("a", None), made("a", Some(Ok(())))];
    assert_eq!(
        told(&end(Err(Fault::Raised("NameError: jira__x".into())), "", 0), &calls, &["jira: sign in at https://x".into()]),
        Err("The program failed.\nNameError: jira__x\n\n\
             Calls made: 4. They are not undone.\n- a: 2 answered, 1 without an answer: it may have run\n  answered: {\"n\":1}; {\"n\":1}\n  \
             without an answer: {\"n\":1}\n- b: 1 failed (no such id)\n  failed: {\"n\":1}\n\n\
             These servers have no tools for you now:\n- jira: sign in at https://x\n\n\
             Do only what is left, with a corrected program or one by one with `call`. Before you repeat a call that changes \
             something, check whether it was done."
            .into())
    );
    for stopped in [End::OutOfTime, End::Restarting] {
        assert!(told(&stopped, &calls, &[]).unwrap_err().contains("Calls made: 4. They are not undone."));
    }
    // A server read in part has tools, and is not said to have none.
    let missing = Missing { servers: Vec::new(), tools: vec!["github: it has more".into()] };
    let failed = end(Err(Fault::Raised("TypeError".into())), "", 0);
    let why = super::told(&failed, &Journal { made: Vec::new(), unsent: 0, missing }).unwrap_err();
    assert!(why.contains("These servers have more tools than were found here:\n- github: it has more"), "{why}");
    assert!(!why.contains("have no tools"), "{why}");
    // A program that caught a failure succeeds, and still says it.
    assert!(told(&end(Ok("1"), "", 0), &calls[..2], &[]).unwrap().contains("- b: 1 failed (no such id)"));
}

/// Whatever stops a program, the model reads how to go on without one.
#[test]
fn every_failure_says_that_call_goes_on() {
    let faults = || {
        [
            Fault::Raised("x".into()), Fault::TooLong, Fault::TooMuchWork, Fault::TooSlow, Fault::Crashed, Fault::KeepsTooMuch,
            Fault::BadOutput, Fault::Unavailable("x".into()),
        ]
        .map(|f| end(Err(f), "", 0))
        .into_iter()
        .chain([end(Ok("null"), "", 0), End::OutOfTime, End::NoMemory, End::Restarting])
    };
    for (n, end) in faults().enumerate() {
        let (none, some) = (told(&end, &[], &[]).unwrap_err(), told(&end, &[made("t", Some(Ok(())))], &[]).unwrap_err());
        assert!(none.ends_with("one by one with `call`."), "{n}: {none}");
        assert!(some.contains("Do only what is left") && some.ends_with("check whether it was done."), "{n}: {some}");
        // A gateway that cannot run it is not asked again.
        let again = !matches!(n, 6 | 7 | 10 | 11);
        assert_eq!((none.contains("Correct the program"), some.contains("a corrected program")), (again, again), "{n}");
    }
}

#[test]
fn the_arguments_of_the_calls_made_are_shown_up_to_a_size() {
    let calls: Vec<_> = (0..100)
        .map(|n| Made { tool: "t".into(), called: None, arguments: format!("{{\"n\":{n},\"text\":\"{}\"}}", "x".repeat(80)), outcome: Some(Ok(())), stop: Stop::default() })
        .collect();
    let why = told(&End::OutOfTime, &calls, &[]).unwrap_err();
    assert!(why.contains("- t: 100 answered\n  answered: {\"n\":0,") && why.contains(" more\n\nDo only"), "{why}");
    assert!((ALL_ARGUMENTS_SHOWN - 200..ALL_ARGUMENTS_SHOWN + 800).contains(&why.len()), "{}", why.len());
    // A success needs none.
    let failed = [made("t", Some(Err("no")))];
    assert_eq!(told(&end(Ok("1"), "", 0), &failed, &[]), Ok("1\n\nCalls made: 1.\n- t: 1 failed (no)".into()));
}

#[test]
fn every_end_has_a_result_the_metric_knows() {
    let faults = [
        Fault::Raised(String::new()), Fault::TooLong, Fault::TooMuchWork, Fault::TooSlow, Fault::Crashed, Fault::KeepsTooMuch,
        Fault::BadOutput, Fault::Unavailable(String::new()),
    ];
    let ends = faults.into_iter().map(|f| end(Err(f), "", 0)).chain([end(Ok("1"), "", 0), End::OutOfTime, End::Restarting]);
    for result in ends.map(|e| super::result(&e)).chain(["client_left", "busy"]) {
        assert!(MCP_PROGRAM_RESULTS.contains(&result), "{result}");
    }
}
