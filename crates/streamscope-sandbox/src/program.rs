//! Programs that call tools.
//!
//! A program runs until it waits for the tools it called. Then it is saved and its instance is
//! given back, so a waiting program holds its own data and nothing else: no instance, no thread,
//! no place. The caller makes the calls and hands their answers to [`Waiting::resume`].
//!
//! Invariants, beside the crate's own:
//! - **Every limit covers the whole program**: work, running time, calls and answers are carried
//!   from one step to the next, never given again.
//! - **A call reaches the caller once, or is counted as not made** ([`Ended::not_made`]).
//! - **The first answer that ends the program is the last one read**, so its error is the one told.
//! - **A saved program never leaves the process**: the interpreter trusts what it takes back.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::permits::Kind;
use crate::{Error, FUEL_PER_MS, Host, Run, Sandbox, TICK, sandbox, text};

/// Memory of a program while it runs. Four answers of [`MAX_ANSWER_BYTES`], read one at a time, fit.
pub const MEMORY: usize = 64 << 20;
/// The work a whole program may do: about a second on an idle CPU.
const FUEL: u64 = 1000 * FUEL_PER_MS;
/// The time a whole program may run, waiting for the CPU included and for its tools not: as
/// [`crate::RUN_TIME`], ten times its share of work.
const TIME: Duration = Duration::from_secs(10);

pub const MAX_SOURCE_BYTES: usize = 20 << 10;
/// Calls of one program.
pub const MAX_CALLS: u32 = 100;
/// One answer: a larger one is an error the program can catch. A caller reads no more than this.
pub const MAX_ANSWER_BYTES: usize = 1 << 20;
/// All the answers of one program.
pub const MAX_ANSWERS_BYTES: usize = 16 << 20;
/// What a program may keep while it waits.
pub const MAX_SAVED_BYTES: usize = 8 << 20;
/// A result's text: what comes after is cut.
pub const MAX_RESULT_BYTES: usize = 25 << 10;
/// Printed text. The sandbox cuts there too; its word is not taken for it.
const MAX_PRINTED_BYTES: usize = 16 << 10;
/// An error's text: a traceback is short, a message can hold anything.
const MAX_ERROR_BYTES: usize = 8 << 10;

/// Says whether a name is a tool the program may call.
pub type IsTool = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// How many programs run at once: a quarter of the CPUs, at least one. A caller needs no more
/// threads than this.
pub fn places() -> usize {
    std::thread::available_parallelism().map_or(1, |n| (n.get() / 4).max(1))
}

/// A tool call the program made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub id: u32,
    pub tool: String,
    /// A JSON object, as the sandbox wrote it: whoever parses it checks it.
    pub arguments: String,
}

/// The answer to a [`Call`].
#[derive(Debug, Clone)]
pub struct Answer {
    pub id: u32,
    /// JSON text, or the message of the `RuntimeError` the program's `await` raises.
    pub outcome: Result<String, String>,
}

/// Text cut to a limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub text: String,
    /// Bytes past the limit, which `text` does not hold.
    pub left_out: u64,
}

#[derive(Debug)]
pub enum Step {
    /// The program waits. `calls` are those it made since the last step: none when it still waits
    /// for earlier ones.
    Waits { calls: Vec<Call>, program: Waiting },
    Ended(Ended),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Ended {
    /// The value of the last expression as JSON, or as Python shows it in a JSON string when JSON
    /// has no form for it.
    pub result: Result<Cut, Fault>,
    pub printed: Cut,
    /// Calls the program made and did not wait for: no tool was called for them.
    pub not_made: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The program does not compile, or it raised. The text is Python's own.
    #[error("{0}")]
    Raised(String),
    #[error("the program is longer than {} KB", MAX_SOURCE_BYTES >> 10)]
    TooLong,
    #[error("the program did more work than one program may")]
    TooMuchWork,
    #[error("the program ran longer than {} s, the time of its tools not counted", TIME.as_secs())]
    TooSlow,
    #[error("the program crashed: it used more than {} MB of memory, or recursed too deeply", MEMORY >> 20)]
    Crashed,
    #[error("the program keeps more than {} MB while it waits for a tool: keep only what it needs", MAX_SAVED_BYTES >> 20)]
    KeepsTooMuch,
    #[error("the program's output is malformed")]
    BadOutput,
    #[error("the program sandbox is unavailable: {0}")]
    Unavailable(String),
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        match e {
            Error::Compile(text) | Error::Script(text) => Self::Raised(text),
            Error::TooMuchWork | Error::ChainSpent => Self::TooMuchWork,
            Error::TooLong(_) => Self::TooSlow,
            Error::Crashed => Self::Crashed,
            Error::BadResult => Self::BadOutput,
            Error::Unavailable(why) => Self::Unavailable(why),
        }
    }
}

/// What is left of a program's limits.
#[derive(Debug, Clone, Copy)]
struct Left {
    fuel: u64,
    time: Duration,
    calls: u32,
    answers: usize,
}

const WHOLE: Left = Left { fuel: FUEL, time: TIME, calls: MAX_CALLS, answers: MAX_ANSWERS_BYTES };

/// A program saved while it waits.
pub struct Waiting {
    saved: Box<[u8]>,
    left: Left,
    is_tool: IsTool,
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiting").field("bytes", &self.saved.len()).field("left", &self.left).finish_non_exhaustive()
    }
}

/// Starts `source` on this thread, which it holds until the program waits or ends.
pub fn start(source: &str, is_tool: IsTool) -> Step {
    start_with(source, is_tool, WHOLE)
}

fn start_with(source: &str, is_tool: IsTool, left: Left) -> Step {
    if source.len() > MAX_SOURCE_BYTES {
        return Step::Ended(Ended::failed(Fault::TooLong));
    }
    step(is_tool, left, |run, left| {
        let (ptr, len) = run.put(source.as_bytes())?;
        run.call("program_start", (ptr, len, left.calls))
    })
}

impl Waiting {
    /// The memory it holds.
    pub fn bytes(&self) -> usize {
        self.saved.len()
    }

    /// Goes on with the answers to some or all of the calls it waits for, on this thread.
    pub fn resume(self, answers: Vec<Answer>) -> Step {
        let Self { saved, left, is_tool } = self;
        step(is_tool, left, |run, left| {
            let (ptr, len) = run.put(&saved)?;
            drop(saved);
            run.call::<_, ()>("program_restore", (ptr, len))?;
            // One at a time, each freed before the next: together they would not fit.
            for Answer { id, outcome } in answers {
                let outcome = outcome.and_then(|json| left.take_answer(json));
                let (ok, text) = match &outcome {
                    Ok(json) => (1, json),
                    Err(message) => (0, message),
                };
                let (ptr, len) = run.put(text.as_bytes())?;
                run.call::<_, ()>("program_answer", (id, ok, ptr, len))?;
                if !waits(run)? {
                    break;
                }
            }
            Ok(())
        })
    }
}

impl Left {
    fn take_answer(&mut self, json: String) -> Result<String, String> {
        if json.len() > MAX_ANSWER_BYTES {
            return Err(format!("the tool's answer is over {} MB: ask it for less", MAX_ANSWER_BYTES >> 20));
        }
        let Some(left) = self.answers.checked_sub(json.len()) else {
            return Err(format!("the answers of this program are over {} MB together", MAX_ANSWERS_BYTES >> 20));
        };
        self.answers = left;
        Ok(json)
    }
}

impl Ended {
    /// A program that ended with `fault` and printed nothing.
    pub fn failed(fault: Fault) -> Self {
        Self { result: Err(fault), printed: Cut { text: String::new(), left_out: 0 }, not_made: 0 }
    }
}

fn waits(run: &mut Run) -> Result<bool, Error> {
    Ok(run.call::<_, i32>("program_waits", ())? != 0)
}

/// Runs one step in a fresh instance, and charges it to `left`.
fn step(is_tool: IsTool, mut left: Left, body: impl FnOnce(&mut Run, &mut Left) -> Result<(), Error>) -> Step {
    let sandbox = match sandbox() {
        Ok(sandbox) => sandbox,
        Err(e) => return Step::Ended(Ended::failed(e.into())),
    };
    let _place = sandbox.places.take(Kind::Program);
    if left.time < TICK {
        return Step::Ended(Ended::failed(Fault::TooSlow));
    }
    step_in(sandbox, is_tool, &mut left, body).unwrap_or_else(|fault| Step::Ended(Ended::failed(fault)))
}

fn step_in(
    sandbox: &Sandbox,
    is_tool: IsTool,
    left: &mut Left,
    body: impl FnOnce(&mut Run, &mut Left) -> Result<(), Error>,
) -> Result<Step, Fault> {
    let started = Instant::now();
    let host = Host::new(MEMORY, |_| String::new(), Some(Arc::clone(&is_tool)));
    let mut run = Run::open(sandbox, left.fuel, left.time, host)?;
    body(&mut run, left)?;
    if !waits(&mut run)? {
        return Ok(Step::Ended(ended(&mut run)?));
    }
    run.call::<_, ()>("program_calls", ())?;
    let calls = calls(run.output()?.map_err(|_| Fault::BadOutput)?).ok_or(Fault::BadOutput)?;
    left.calls = u32::try_from(calls.len()).ok().and_then(|n| left.calls.checked_sub(n)).ok_or(Fault::BadOutput)?;
    run.call::<_, ()>("program_save", ())?;
    let saved = run.output()?.map_err(|_| Fault::KeepsTooMuch)?;
    if saved.len() > MAX_SAVED_BYTES {
        return Err(Fault::KeepsTooMuch);
    }
    let saved = Box::from(saved);
    left.fuel = run.store.get_fuel().unwrap_or(0);
    left.time = left.time.saturating_sub(started.elapsed());
    Ok(Step::Waits { calls, program: Waiting { saved, left: *left, is_tool } })
}

fn ended(run: &mut Run) -> Result<Ended, Error> {
    let result = match run.output()? {
        Ok(json) => Ok(cut(json, MAX_RESULT_BYTES)),
        Err(message) => Err(Fault::Raised(middle_cut(message, MAX_ERROR_BYTES))),
    };
    let not_made = run.call("program_not_made", ())?;
    let left_out: u64 = run.call("program_printed_left_out", ())?;
    run.call::<_, ()>("program_printed", ())?;
    let mut printed = cut(run.output()?.map_err(|_| Error::BadResult)?, MAX_PRINTED_BYTES);
    printed.left_out = printed.left_out.saturating_add(left_out);
    Ok(Ended { result, printed, not_made })
}

/// The first `limit` bytes of a text, or fewer: never part of a character.
fn cut(bytes: &[u8], limit: usize) -> Cut {
    let head = &bytes[..bytes.len().min(limit)];
    let head = match str::from_utf8(head) {
        // Ends inside a character the limit cut.
        Err(e) if e.error_len().is_none() => &head[..e.valid_up_to()],
        _ => head,
    };
    Cut { text: text(head), left_out: (bytes.len() - head.len()) as u64 }
}

/// A long error without its middle: where it was raised is at its head, what it is near its end.
fn middle_cut(message: &[u8], limit: usize) -> String {
    if message.len() <= limit {
        return text(message);
    }
    let (head, tail) = (&message[..limit / 4], &message[message.len() - limit * 3 / 4..]);
    format!("{}\n[...]\n{}", text(head), text(tail))
}

/// Reads the calls the sandbox wrote: id, then name and arguments, each with its length. `None`
/// for anything malformed.
fn calls(mut rest: &[u8]) -> Option<Vec<Call>> {
    fn number(rest: &mut &[u8]) -> Option<u32> {
        let (head, tail) = rest.split_first_chunk::<4>()?;
        *rest = tail;
        Some(u32::from_le_bytes(*head))
    }
    fn string(rest: &mut &[u8]) -> Option<String> {
        let len = number(rest)? as usize;
        let (head, tail) = rest.split_at_checked(len)?;
        *rest = tail;
        Some(str::from_utf8(head).ok()?.to_owned())
    }
    let mut calls = Vec::new();
    while !rest.is_empty() {
        calls.push(Call { id: number(&mut rest)?, tool: string(&mut rest)?, arguments: string(&mut rest)? });
    }
    Some(calls)
}

#[cfg(test)]
mod tests;
