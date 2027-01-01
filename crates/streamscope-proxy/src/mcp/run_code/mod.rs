//! `run_code`: a program that calls the tools of a workspace's merged connection.
//!
//! The program runs in the Python sandbox (`streamscope_sandbox::program`); this module decides
//! when it runs, makes its calls and tells the model what came of it.
//!
//! Invariants:
//! - **A call is made by the request handler alone**, as the `call` a client would have sent
//!   (`handler::program_call`): its rules, limits, guardrail and audit row are that call's own.
//! - **A program can only call what [`Tools`] holds**, the tools of the servers behind the
//!   connection: never `search`, `call` or `run_code`.
//! - **What programs hold together is bounded** ([`memory`]): a share of this gateway's memory of
//!   their own, which nothing of a program is kept outside of. A gateway too small for it offers no
//!   `run_code`.
//! - **Python runs on threads of its own**, below the priority of the threads that serve requests,
//!   and one person has one of them at most.
//! - **Whatever ends a program, the model can go on without it**: it reads a tool result, never a
//!   protocol error, which says which calls were made (they are not undone), with what arguments,
//!   and that `call` makes those that are left.
//! - **Arguments the guardrail refused are not repeated**: what is told of a program goes to the
//!   model and into the program's audit row, and neither may hold the number that was found.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::Duration;

use futures::StreamExt;
use serde_json::{Map, Value, json};
use streamscope_core::audit::ErrorCategory;
use streamscope_core::memory_budget::MemoryBudget;
use streamscope_core::metrics::catalog::MCP_PROGRAM_RESULTS;
use streamscope_sandbox::program::{self, Answer, Ended, Fault, Step};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use streamscope_core::config::TenantId;
use streamscope_core::ids::McpAccount;

use super::left_row::{Stop, Why};
use super::tool_search::{Found, Missing, Server, signature};

mod memory;
pub mod names;
mod reply;

#[cfg(test)]
pub(super) use memory::with_room;
pub(super) use memory::{NO_MEMORY, answers_share};
use memory::{EACH, Memory, NoMemory, Share, answer_in};

pub(super) use reply::read as read_reply;

pub(super) const RUN_CODE: &str = streamscope_core::config::tool_names::MERGED_RUN_CODE;

/// A whole program, its calls included. With [`WAIT_FOR_PLACE`], under the minute after which
/// clients give up.
const WHOLE: Duration = Duration::from_secs(45);
const WAIT_FOR_PLACE: Duration = Duration::from_secs(5);
/// Calls of one program made at the same time.
const AT_ONCE: usize = 4;

/// The programs' memory for each program there may be: 128 of them with the default share of 1 GiB.
/// Most hold far less; the few that hold more take what the others leave.
const MEMORY_PER_PLACE: u64 = 1638 << 10;
const MOST_PLACES: usize = 1024;
/// Characters of a call's arguments that a failure shows, and bytes of all of them together.
const ARGUMENTS_SHOWN: usize = 120;
const ALL_ARGUMENTS_SHOWN: usize = 3 << 10;
/// In place of the arguments of a call that an enforcing guardrail did not read whole and let go
/// as the program wrote them: refused, rewritten by a rule, or not read. And of one whose arguments
/// are malformed, which is never sent.
const NOT_SHOWN: &str = "(arguments not shown: they were not checked, or did not pass a check)";
/// The part of the places one person may take: one in this many.
const PERSONS_PART: usize = 8;

/// The programs this gateway can hold.
struct Capacity {
    memory: Memory,
    places: Arc<Semaphore>,
    count: usize,
    threads: Arc<Semaphore>,
    /// Those with a program now. A person's own is dropped with their last one.
    people: Mutex<HashMap<(TenantId, McpAccount), Weak<Person>>>,
}

struct Person {
    memory: MemoryBudget,
    places: Arc<Semaphore>,
    /// One step at a time: whatever the number of their programs, one waits for a thread.
    computes: Arc<Semaphore>,
}

/// Held by a program from its start to its end.
struct Place {
    person: Arc<Person>,
    /// What the program itself holds; its answers have their own.
    share: Share,
    _persons: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
}

impl Capacity {
    fn new(memory: u64, threads: usize) -> Option<Self> {
        let count = usize::try_from(memory / MEMORY_PER_PLACE).unwrap_or(MOST_PLACES).min(MOST_PLACES);
        let memory = Memory::new(memory, threads)?;
        Some(Self {
            places: Arc::new(Semaphore::new(count)),
            count,
            threads: Arc::new(Semaphore::new(memory.threads)),
            memory,
            people: Mutex::default(),
        })
    }

    fn person(&self, id: (TenantId, McpAccount)) -> Arc<Person> {
        let mut people = self.people.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(person) = people.get(&id).and_then(Weak::upgrade) {
            return person;
        }
        people.retain(|_, person| person.strong_count() > 0);
        let person = Arc::new(Person {
            memory: self.memory.persons(),
            places: Arc::new(Semaphore::new(self.count / PERSONS_PART)),
            computes: Arc::new(Semaphore::new(1)),
        });
        people.insert(id, Arc::downgrade(&person));
        person
    }

    /// A place, or what the model is told when none came free in time.
    async fn place(&self, id: (TenantId, McpAccount), wait: Duration) -> Result<Place, String> {
        let person = self.person(id);
        let until = tokio::time::Instant::now() + wait;
        // The person's own first: while they wait for it they hold no place of the gateway's.
        let Ok(Ok(persons)) = tokio::time::timeout_at(until, Arc::clone(&person.places).acquire_owned()).await else {
            return Err(format!(
                "Busy: you have {} programs running, the most one person can. No call was made. Wait for them, or use `call`.",
                self.count / PERSONS_PART
            ));
        };
        let Ok(Ok(place)) = tokio::time::timeout_at(until, Arc::clone(&self.places).acquire_owned()).await else {
            return Err("Busy: too many programs are running now. No call was made. Use `call`, or try again later.".into());
        };
        let share = self.memory.share(&person.memory);
        if share.grow_to(EACH).is_err() {
            return Err(format!("Busy: {NO_MEMORY}. No call was made. You can use `call`."));
        }
        Ok(Place { person, share, _persons: persons, _place: place })
    }

    /// Runs a step of a program on a thread of its own. `None` when it could not run.
    async fn compute(&self, person: &Arc<Person>, step: impl FnOnce() -> Step + Send + 'static) -> Option<Step> {
        let own = Arc::clone(&person.computes).acquire_owned().await.ok()?;
        let turn = Arc::clone(&self.threads).acquire_owned().await.ok()?;
        let person = Arc::clone(person);
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("mcp-program".into())
            .spawn(move || {
                // Held until the step ends, also when nobody waits for it any more. The person too:
                // forgotten before, they would come back as another, with a thread and a part anew.
                let _held = (own, turn, person);
                // Serving a request goes first. On Linux this is the thread's own priority.
                if let Err(e) = rustix::process::setpriority_process(None, 10) {
                    tracing::debug!(error = %e, "a program runs at the priority of the requests");
                }
                let _ = tx.send(step());
            })
            .inspect_err(|e| tracing::error!(error = %e, "no thread for a program"))
            .ok()?;
        rx.await.ok()
    }
}

static CAPACITY: LazyLock<Option<Capacity>> = LazyLock::new(|| {
    let memory = crate::settings::proxy_settings().mcp_program_memory_bytes();
    let capacity = Capacity::new(memory, program::places());
    match &capacity {
        Some(c) => tracing::info!(memory_mib = memory >> 20, programs = c.count, computing = c.memory.threads, "memory for models' programs"),
        None => tracing::warn!(
            memory_mib = memory >> 20,
            needed_mib = memory::LEAST >> 20,
            "this gateway has too little memory for models' programs: `run_code` is not offered"
        ),
    }
    capacity
});

/// Whether this gateway runs programs at all.
pub(super) fn offered() -> bool {
    CAPACITY.is_some()
}

static RESULTS: [AtomicU64; MCP_PROGRAM_RESULTS.len()] = [const { AtomicU64::new(0) }; MCP_PROGRAM_RESULTS.len()];

/// What this gateway's programs came to, for its metrics.
pub struct Counts {
    /// In the order of [`MCP_PROGRAM_RESULTS`].
    pub results: [u64; MCP_PROGRAM_RESULTS.len()],
    pub running: u64,
    pub memory_held: u64,
    pub memory_limit: u64,
}

impl Counts {
    /// The programs this gateway had no room for: no place came free, or the
    /// memory for programs was full.
    pub fn limited(&self) -> u64 {
        MCP_PROGRAM_RESULTS.iter().zip(self.results).filter(|(r, _)| matches!(**r, "busy" | "memory")).map(|(_, n)| n).sum()
    }
}

pub fn counts() -> Counts {
    let places = CAPACITY.as_ref().map_or(0, |c| c.count);
    let free = CAPACITY.as_ref().map_or(0, |c| c.places.available_permits());
    Counts {
        results: std::array::from_fn(|i| RESULTS[i].load(Ordering::Relaxed)),
        running: places.saturating_sub(free) as u64,
        memory_held: CAPACITY.as_ref().map_or(0, |c| {
            c.memory.held_bytes(c.memory.threads.saturating_sub(c.threads.available_permits()))
        }),
        memory_limit: CAPACITY.as_ref().map_or(0, |c| c.memory.limit_bytes()),
    }
}

/// Counts a program once, when dropped: one whose client left has no other end.
struct Counted(&'static str);

impl Drop for Counted {
    fn drop(&mut self) {
        if let Some(count) = MCP_PROGRAM_RESULTS.iter().position(|r| *r == self.0).and_then(|i| RESULTS.get(i)) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The tools a program may call, by their Python names.
#[derive(Default)]
pub(super) struct Tools {
    by_name: HashMap<String, Tool>,
    /// What the servers it names did not list, and why.
    missing: Missing,
}

struct Tool {
    /// The name `call` takes.
    name: String,
    /// The parameters with another name in Python: Python's, then the tool's.
    renamed: HashMap<String, String>,
}

impl Tools {
    pub(super) fn new(found: &[Found<'_>], missing: Missing) -> Self {
        let by_name = python_names(found)
            .into_iter()
            .zip(found)
            .map(|(python, tool)| {
                let renamed = signature::renamed_parameters(tool.tool.get("inputSchema"));
                (python, Tool { name: tool.name(), renamed })
            })
            .collect();
        Self { by_name, missing }
    }
}

/// The Python name of each tool. `found` holds whole servers, each one's tools together: a name
/// depends on the others of its server.
pub(super) fn python_names(found: &[Found<'_>]) -> Vec<String> {
    found
        .chunk_by(|a, b| a.server.name == b.server.name)
        .flat_map(|of_server| {
            let tools: Vec<&str> = of_server.iter().map(|t| t.text("name")).collect();
            names::tools(&of_server[0].server.name, &tools)
        })
        .collect()
}

/// The servers whose tools `source` can call: the others are not asked for their lists.
pub(super) fn servers_named<'a>(source: &str, servers: &[Server<'a>]) -> Vec<Server<'a>> {
    servers.iter().filter(|s| source.contains(&format!("{}__", names::server(&s.name)))).cloned().collect()
}

impl Tool {
    /// The arguments as the tool names them.
    fn arguments(&self, written: &str) -> Result<Map<String, Value>, String> {
        let written: Map<String, Value> = serde_json::from_str(written).map_err(|e| format!("the arguments are malformed: {e}"))?;
        Ok(written.into_iter().map(|(name, value)| (self.renamed.get(&name).cloned().unwrap_or(name), value)).collect())
    }
}

/// A call a program made.
struct Made {
    /// Its tool's Python name, as the program wrote it.
    tool: String,
    /// The name `call` takes, where it is another.
    called: Option<String>,
    /// The start of its arguments, by the names `call` takes: read through [`Self::shown`].
    arguments: String,
    /// `None` while there is no answer.
    outcome: Option<Result<(), String>>,
    /// Tells its audit row why the gateway stopped it.
    stop: Stop,
}

impl Made {
    /// Its arguments, unless the guardrail keeps them from being told.
    fn shown(&self) -> &str {
        if self.stop.hides_arguments() { NOT_SHOWN } else { &self.arguments }
    }
}

/// What a program did so far.
#[derive(Default)]
struct Journal {
    /// The calls sent, in their order.
    made: Vec<Made>,
    /// Those it waits for that are not sent yet: only a few are at the same time.
    unsent: usize,
    /// What the servers it names did not list, and why.
    missing: Missing,
}

/// What the row of a call says when its program is stopped while it has no answer.
const LATE: Why = Why { status: 504, category: ErrorCategory::Timeout, detail: "the program that made the call reached its time limit" };
const RESTART: Why = Why { status: 503, category: ErrorCategory::Internal, detail: "the gateway restarted while the program that made the call ran" };

/// And of one whose answer the programs' memory has no room for.
pub(super) const NO_ROOM: Why = Why { status: 503, category: ErrorCategory::Capacity, detail: NO_MEMORY };

/// Says why, before the calls under way are dropped with their program.
fn stopping(journal: &Mutex<Journal>, why: Why) {
    for made in &journal.lock().unwrap_or_else(PoisonError::into_inner).made {
        made.stop.because(why);
    }
}

/// How a program came to its end.
enum End {
    Ended(Ended),
    OutOfTime,
    NoMemory,
    Restarting,
}

/// Runs `source` and says what the model is told: `Err` for a failure.
///
/// `tools` lists what it may call, once it has a place; `call` makes one call, by the name `call`
/// takes, and gives the answer's JSON or why there is none.
pub(super) async fn run<F>(
    person: (TenantId, McpAccount),
    source: String,
    tools: impl Future<Output = Tools>,
    call: impl Fn(String, Map<String, Value>) -> F,
    shutdown: &CancellationToken,
) -> Result<String, String>
where
    F: Future<Output = Result<String, String>>,
{
    let mut counted = Counted("client_left");
    let Some(capacity) = CAPACITY.as_ref() else {
        counted.0 = "unavailable";
        return Err(UNAVAILABLE.into());
    };
    let place = match capacity.place(person, WAIT_FOR_PLACE).await {
        Ok(place) => place,
        Err(busy) => {
            counted.0 = "busy";
            return Err(busy);
        }
    };
    let journal = Mutex::default();
    // `select!` drops the program before it runs the arm that won: the reason is given in the arm's future.
    let end = tokio::select! {
        ended = drive(capacity, &place, source, tools, call, &journal) => ended.unwrap_or(End::NoMemory),
        () = async { tokio::time::sleep(WHOLE).await; stopping(&journal, LATE) } => End::OutOfTime,
        () = async { shutdown.cancelled().await; stopping(&journal, RESTART) } => End::Restarting,
    };
    drop(place);
    counted.0 = result(&end);
    told(&end, &journal.into_inner().unwrap_or_else(PoisonError::into_inner))
}

const UNAVAILABLE: &str = "This gateway does not run programs. Use `call`.";

/// The program's metric result.
fn result(end: &End) -> &'static str {
    match end {
        End::Ended(ended) => match &ended.result {
            Ok(_) => "ok",
            Err(Fault::Raised(_)) => "program_error",
            Err(Fault::BadOutput | Fault::Unavailable(_)) => "unavailable",
            Err(_) => "limit",
        },
        End::OutOfTime => "timeout",
        End::NoMemory => "memory",
        End::Restarting => "restarting",
    }
}

async fn drive<F>(
    capacity: &Capacity,
    place: &Place,
    source: String,
    tools: impl Future<Output = Tools>,
    call: impl Fn(String, Map<String, Value>) -> F,
    journal: &Mutex<Journal>,
) -> Result<End, NoMemory>
where
    F: Future<Output = Result<String, String>>,
{
    let journal = || journal.lock().unwrap_or_else(PoisonError::into_inner);
    let mut tools = tools.await;
    journal().missing = std::mem::take(&mut tools.missing);
    let tools = Arc::new(tools);
    let callable = Arc::clone(&tools);
    let is_tool: program::IsTool = Arc::new(move |name| callable.by_name.contains_key(name));
    let mut step = capacity.compute(&place.person, move || program::start(&source, is_tool)).await;
    loop {
        let (calls, program) = match step {
            None => return Ok(End::Ended(Ended::failed(Fault::Unavailable("it could not run".into())))),
            Some(Step::Ended(ended)) => return Ok(End::Ended(ended)),
            Some(Step::Waits { calls, program }) => (calls, program),
        };
        if calls.is_empty() {
            // Every call made was answered, so nothing is left to wait for.
            return Ok(End::Ended(Ended::failed(Fault::BadOutput)));
        }
        // The arguments are held as the program wrote them, parsed, and in the request.
        let arguments: usize = calls.iter().map(|c| c.arguments.len()).sum();
        place.share.set(EACH + program.bytes() as u64 + 3 * arguments as u64)?;
        journal().unsent = calls.len();
        // Run for a call when its turn comes, which is when it is made.
        let answers = calls.into_iter().map(|asked| {
            // The sandbox asked `is_tool`; its word is not taken for it.
            let tool = tools.by_name.get(&asked.tool);
            let arguments = match tool {
                Some(tool) => tool.arguments(&asked.arguments),
                None => Err("no such tool".to_owned()),
            };
            let shown = arguments.as_ref().map_or_else(|_| asked.arguments.clone(), |a| json!(a).to_string());
            let stop = Stop::default();
            // Never sent, so no check reads them: what they hold is not known.
            stop.hide_arguments(arguments.is_err());
            let i = {
                let mut journal = journal();
                journal.unsent = journal.unsent.saturating_sub(1);
                journal.made.push(Made {
                    called: tool.map(|t| t.name.clone()).filter(|name| *name != asked.tool),
                    tool: asked.tool,
                    arguments: signature::one_line(&shown, ARGUMENTS_SHOWN),
                    outcome: None,
                    stop: stop.clone(),
                });
                journal.made.len() - 1
            };
            let answer = arguments.map(|arguments| call(tool.map(|t| t.name.clone()).unwrap_or_default(), arguments));
            let share = Arc::new(capacity.memory.share(&place.person.memory));
            async move {
                let mut outcome = match answer {
                    Ok(answer) => stop.over(answer_in(Arc::clone(&share), answer)).await,
                    Err(why) => Err(why),
                };
                let kept = outcome.as_ref().map_or_else(String::len, String::len);
                if share.set(kept as u64).is_err() {
                    outcome = Err(NO_MEMORY.into());
                }
                (i, Answer { id: asked.id, outcome }, share)
            }
        });
        let mut answers = futures::stream::iter(answers).buffer_unordered(AT_ONCE);
        let (mut answered, mut held) = (Vec::new(), Vec::new());
        while let Some((i, answer, share)) = answers.next().await {
            if let Some(made) = journal().made.get_mut(i) {
                made.outcome = Some(answer.outcome.as_ref().map(|_| ()).map_err(|why| signature::one_line(why, 300)));
            }
            answered.push(answer);
            held.push(share);
        }
        drop(answers);
        let resume = move || {
            let _until_read = held;
            program.resume(answered)
        };
        step = capacity.compute(&place.person, resume).await;
    }
}

/// What the model is told of a program.
fn told(end: &End, Journal { made, unsent, missing }: &Journal) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    let mut failed = true;
    let mut printed = None;
    match end {
        End::OutOfTime => parts.push(format!(
            "The program was stopped after {} seconds, its tools' time included. Do less in one program, or make calls at the \
             same time with asyncio.gather.",
            WHOLE.as_secs()
        )),
        End::NoMemory => parts.push(format!("The program was stopped: {NO_MEMORY}.")),
        End::Restarting => parts.push("The program was stopped: the gateway is restarting. Try again in a moment.".into()),
        End::Ended(ended) => {
            printed = (!ended.printed.text.is_empty()).then_some(&ended.printed);
            match &ended.result {
                Err(why) => parts.push(format!("The program failed.\n{why}")),
                Ok(result) if result.text != "null" => {
                    failed = false;
                    // A text is shown as it is, not as JSON; a cut one no longer reads as JSON.
                    let text = serde_json::from_str::<String>(&result.text).unwrap_or_else(|_| result.text.clone());
                    parts.push(cut(text, result.left_out, "Return less: only what you need."));
                }
                Ok(_) if printed.is_some() => failed = false,
                Ok(_) => parts.push(
                    "The program ended and gave nothing back. End it with the value you want, or print it. If you define \
                     `async def main()`, end with `await main()`."
                        .into(),
                ),
            }
            if ended.not_made > 0 {
                parts.push(format!("{} calls were not made: the program did not await them.", ended.not_made));
            }
        }
    }
    if let Some(printed) = printed {
        let text = cut(printed.text.trim_end().to_owned(), printed.left_out, "Print less.");
        // Alone, it is the answer.
        parts.push(if parts.is_empty() { text } else { format!("Printed:\n{text}") });
    }
    let bad = made.iter().any(|m| !matches!(m.outcome, Some(Ok(()))));
    if !made.is_empty() && (failed || bad) {
        let undone = if failed { " They are not undone." } else { "" };
        parts.push(format!("Calls made: {}.{undone}{}", made.len(), calls_made(made, failed)));
    }
    if *unsent > 0 {
        parts.push(format!("{unsent} more calls were not made: the program was stopped first."));
    }
    if failed {
        parts.extend(missing.told("These servers have no tools for you now:"));
        parts.push(go_on(end, !made.is_empty()).into());
    }
    let text = parts.join("\n\n");
    if failed { Err(text) } else { Ok(text) }
}

/// How the model gets its work done after a failure.
fn go_on(end: &End, made: bool) -> &'static str {
    let programs_can = match end {
        End::Ended(ended) => !matches!(ended.result, Err(Fault::BadOutput | Fault::Unavailable(_))),
        End::OutOfTime => true,
        End::NoMemory | End::Restarting => false,
    };
    match (programs_can, made) {
        (true, false) => "Correct the program and run it again, or make the calls one by one with `call`.",
        (true, true) => {
            "Do only what is left, with a corrected program or one by one with `call`. Before you repeat a call that changes \
             something, check whether it was done."
        }
        (false, false) => "Make the calls one by one with `call`.",
        (false, true) => {
            "Do only what is left, one by one with `call`. Before you repeat a call that changes something, check whether it \
             was done."
        }
    }
}

fn cut(mut text: String, left_out: u64, advice: &str) -> String {
    if left_out > 0 {
        let _ = write!(text, "\n[... {left_out} more bytes left out. {advice}]");
    }
    text
}

/// One line a tool, in the order they were first called; `arguments`: with those of each call, so
/// that what is left can be told from what was done.
fn calls_made(made: &[Made], arguments: bool) -> String {
    #[derive(Default)]
    struct Line<'a> {
        answered: Vec<&'a str>,
        failed: Vec<&'a str>,
        unknown: Vec<&'a str>,
        why: Option<&'a str>,
    }
    let mut lines: Vec<(&Made, Line<'_>)> = Vec::new();
    for m in made {
        let at = lines.iter().position(|(first, _)| first.tool == m.tool).unwrap_or_else(|| {
            lines.push((m, Line::default()));
            lines.len() - 1
        });
        let line = &mut lines[at].1;
        match &m.outcome {
            Some(Ok(())) => line.answered.push(m.shown()),
            Some(Err(why)) => {
                line.failed.push(m.shown());
                line.why.get_or_insert(why);
            }
            None => line.unknown.push(m.shown()),
        }
    }
    let (mut out, mut left) = (String::new(), ALL_ARGUMENTS_SHOWN);
    for (Made { tool, called, .. }, line) in lines {
        let groups = [(line.answered, "answered"), (line.failed, "failed"), (line.unknown, "without an answer")];
        let counts: Vec<String> = groups
            .iter()
            .filter(|(calls, _)| !calls.is_empty())
            .map(|(calls, what)| format!("{} {what}{}", calls.len(), if *what == "without an answer" { ": it may have run" } else { "" }))
            .collect();
        let _ = write!(out, "\n- {tool}");
        if let Some(called) = called.as_ref().filter(|_| arguments) {
            let _ = write!(out, " (for `call`: {})", Value::String(called.clone()));
        }
        let _ = write!(out, ": {}", counts.join(", "));
        if let Some(why) = line.why {
            let _ = write!(out, " ({why})");
        }
        for (calls, what) in groups.iter().filter(|(calls, _)| arguments && !calls.is_empty()) {
            let fit = calls
                .iter()
                .take_while(|text| {
                    let fits = text.len() + 2 <= left;
                    left -= if fits { text.len() + 2 } else { left };
                    fits
                })
                .count();
            let more = if fit < calls.len() { format!(" and {} more", calls.len() - fit) } else { String::new() };
            let _ = write!(out, "\n  {what}: {}{more}", calls[..fit].join("; "));
        }
    }
    out
}

/// `run_code` in the connection's `tools/list`.
pub(super) fn listed(search: &str, call: &str) -> Value {
    json!({
        "name": RUN_CODE,
        "title": "Run code",
        "description": format!(
            "Run a Python program that calls tools and returns only what you need. Use it for several calls, or to keep a \
             part of a large answer; for one call, use `{call}`.\n\n\
             First find the tools with `{search}`: it shows them as Python functions. They exist in the program and really \
             run. Never define, import or mock them.\n\
             - Await every call, with named arguments: `issue = await git_hub__get_issue(number=7)`.\n\
             - Calls at the same time: `pages = await asyncio.gather(*[git_hub__list_issues(page=n) for n in range(1, 5)])`.\n\
             - An answer is what the tool returns: a dict, a list or a text. If you do not know its shape, run a small \
             program that prints a part of it first.\n\
             - A tool that fails raises RuntimeError. `asyncio.gather` has no `return_exceptions`: catch it with try.\n\
             - The value of the last line is the result; printed text is returned too. If you define `async def main()`, end \
             with `await main()`.\n\
             - asyncio, collections, datetime, fnmatch, functools, itertools, json, math, re and statistics are imported \
             already. No files, no network, no installed packages, no `async with`.\n\
             - Limits: {} calls and {} seconds, tools included. More calls at once than the gateway makes wait their turn. \
             Nothing is kept for the next program.\n\
             - If a program fails, the answer says which calls were made. You can always go on with `{call}`.",
            program::MAX_CALLS,
            WHOLE.as_secs(),
        ),
        "inputSchema": {
            "type": "object",
            "properties": { "code": { "type": "string", "description": "The Python program" } },
            "required": ["code"],
        },
    })
}

#[cfg(test)]
mod tests;
