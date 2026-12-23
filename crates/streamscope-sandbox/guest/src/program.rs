//! A program that calls tools: it runs until it waits for them, is saved, and goes on in another
//! instance with their answers.
//!
//! A tool is an `async` function taking named arguments, as Python makes one: calling it makes a
//! coroutine, and awaiting that makes the call. The interpreter cannot stop for a call inside a
//! generator or a `map`, where `asyncio.gather` is mostly given them; a coroutine asks for no stop.
//! The functions are Python, defined before the program ([`prelude`]), in the same session.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::Serialize as _;

use monty::{MontyRepl, ReplProgress, ReplResolveFutures, ReplStartError};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, MontyException, MontyObject, NameLookupResult, OsFunctionCall,
    PrintWriter, PrintWriterCallback, ResourceLimits, ResourceTracker,
};

use crate::{MAX_RECURSION_DEPTH, finish, json, raised, taken};

/// Printed text kept. What comes after is counted, not kept, and the program goes on: the calls it
/// made are not lost to a loop that prints too much.
const MAX_PRINTED: usize = 16 << 10;
/// Bytes of a saved program: the host's own limit, which it checks too.
const MAX_SAVED: usize = 8 << 20;

#[link(wasm_import_module = "host")]
unsafe extern "C" {
    /// Whether the name at `ptr` is a tool's.
    fn is_tool(ptr: *const u8, len: usize) -> i32;
}

fn tool(name: &str) -> bool {
    unsafe { is_tool(name.as_ptr(), name.len()) != 0 }
}

/// What the interpreter stops for: the tool's name behind this.
const CALLED: &str = "_tool_";
/// Where the session's first and second inputs say they are, in a traceback.
const PRELUDE_FILE: &str = "<python-input-0>";
const PROGRAM_FILE: &str = "<python-input-1>";

/// Python run before the program: the modules a program can use without importing them, and the
/// tools it names. `_tools_called` counts the coroutines nobody awaited.
fn prelude(tools: &BTreeSet<&str>) -> String {
    let mut code = String::from(
        "import asyncio, collections, datetime, fnmatch, functools, itertools, json, math, re, statistics
_tools_called = [0]
async def _tool_call(tool, args, named):
    _tools_called[0] -= 1
    return await tool(*args, **named)
",
    );
    for name in tools {
        let _ = write!(
            code,
            "def {name}(*args, **named):
    _tools_called[0] += 1
    return _tool_call({CALLED}{name}, args, named)
"
        );
    }
    code
}

/// The tools the program names: any word of it that is a tool's name.
fn tools_named(source: &str) -> BTreeSet<&str> {
    let words = source.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let words: BTreeSet<&str> = words.filter(|word| word.starts_with(|c: char| !c.is_ascii_digit())).collect();
    words.into_iter().filter(|word| tool(word)).collect()
}

/// An error as Python prints it, with the program's own lines only.
fn shown(error: &MontyException) -> String {
    let frames = error.traceback().iter().filter(|frame| frame.filename != PRELUDE_FILE).cloned().map(|mut frame| {
        if frame.filename == PROGRAM_FILE {
            "program.py".clone_into(&mut frame.filename);
        }
        frame
    });
    MontyException::with_traceback(error.exc_type(), error.message().map(str::to_owned), frames.collect()).to_string()
}

/// The coroutines of tools that the ended program never awaited. It can overwrite the count: then
/// nothing is said of them.
fn not_awaited(session: &mut MontyRepl) -> u32 {
    let count = session.feed_run("_tools_called[0]", vec![], PrintWriter::Disabled);
    count.ok().and_then(|n| json::write(n.as_ref()).ok()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// What the program is told ended it.
fn failed(state: &mut State, error: Box<ReplStartError>) -> String {
    let ReplStartError { mut repl, error } = *error;
    state.not_awaited = not_awaited(&mut repl);
    shown(&error)
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Printed {
    text: String,
    left_out: u64,
}

impl Printed {
    fn add(&mut self, text: &str) {
        let room = if self.left_out == 0 { MAX_PRINTED - self.text.len() } else { 0 };
        let kept = text.floor_char_boundary(room);
        self.text.push_str(&text[..kept]);
        self.left_out += (text.len() - kept) as u64;
    }
}

impl PrintWriterCallback for Printed {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.add(&output);
        Ok(())
    }

    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        self.add(end.encode_utf8(&mut [0; 4]));
        Ok(())
    }
}

#[derive(Default)]
struct State {
    waiting: Option<ReplResolveFutures>,
    printed: Printed,
    /// Calls the program may still make.
    calls_left: u32,
    /// The calls made since the host last took them, encoded: id, name and arguments.
    calls: Vec<u8>,
    /// How many `calls` holds.
    made: u32,
    /// The calls of an ended program that it never awaited.
    not_awaited: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// Compiles and starts the program at `ptr`, which may make `calls` calls.
#[unsafe(no_mangle)]
extern "C" fn program_start(ptr: *mut u8, len: usize, calls: u32) {
    let source = unsafe { taken(ptr, len) };
    STATE.with_borrow_mut(|state| {
        state.calls_left = calls;
        let limits = ResourceLimits { max_recursion_depth: MAX_RECURSION_DEPTH, ..ResourceLimits::default() };
        let progress = String::from_utf8(source).map_err(|e| e.to_string()).and_then(|source| {
            let tools = tools_named(&source);
            let functions: Vec<(String, MontyObject)> = tools
                .iter()
                .map(|name| format!("{CALLED}{name}"))
                .map(|name| (name.clone(), MontyObject::async_function(name, None)))
                .collect();
            let session = MontyRepl::new("program.py", ResourceTracker::new(limits), CompileOptions::default());
            let ready = session.feed_start(&prelude(&tools), functions, PrintWriter::Disabled).map_err(|e| shown(&e.error))?;
            let (session, _) = ready.into_complete().ok_or("the program's functions are not ready")?;
            session.feed_start(&source, vec![], PrintWriter::Callback(&mut state.printed)).map_err(|e| failed(state, e))
        });
        go_on(state, progress);
    });
}

/// Whether the program waits for answers. When it does not, it has ended: the output is its result.
#[unsafe(no_mangle)]
extern "C" fn program_waits() -> i32 {
    STATE.with_borrow(|state| state.waiting.is_some().into())
}

/// The answer to one call: a JSON value, or why there is none.
#[unsafe(no_mangle)]
extern "C" fn program_answer(id: u32, ok: i32, ptr: *mut u8, len: usize) {
    let text = unsafe { taken(ptr, len) };
    STATE.with_borrow_mut(|state| {
        let answer = if ok == 0 {
            raised(ExcType::RuntimeError, &String::from_utf8_lossy(&text))
        } else {
            match json::read(&text) {
                Ok(value) => ExtFunctionResult::Return(value),
                Err(e) => raised(ExcType::ValueError, &format!("the tool's answer cannot be read: {e}")),
            }
        };
        drop(text);
        let waiting = state.waiting.take().expect("the host answers a program that waits");
        let progress = waiting.resume(vec![(id, answer)], PrintWriter::Callback(&mut state.printed)).map_err(|e| failed(state, e));
        go_on(state, progress);
    });
}

/// Outputs the calls made since the last time.
#[unsafe(no_mangle)]
extern "C" fn program_calls() {
    STATE.with_borrow_mut(|state| {
        state.made = 0;
        finish(Ok(std::mem::take(&mut state.calls)));
    });
}

/// How many calls the program did not wait for: it ended before the host took them, or never awaited them.
#[unsafe(no_mangle)]
extern "C" fn program_not_made() -> u32 {
    STATE.with_borrow(|state| state.made + state.not_awaited)
}

/// Outputs what was printed.
#[unsafe(no_mangle)]
extern "C" fn program_printed() {
    STATE.with_borrow_mut(|state| finish(Ok(std::mem::take(&mut state.printed.text).into_bytes())));
}

/// The bytes printed past what is kept.
#[unsafe(no_mangle)]
extern "C" fn program_printed_left_out() -> u64 {
    STATE.with_borrow(|state| state.printed.left_out)
}

/// A saved program's bytes, up to [`MAX_SAVED`]: one that keeps more is told so, where writing it
/// all could take the instance past its memory and end as a crash.
#[derive(Default)]
struct Saved(Vec<u8>);

#[derive(Debug)]
struct TooMuch;

impl std::fmt::Display for TooMuch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the program keeps too much")
    }
}

impl std::error::Error for TooMuch {}

impl minicbor::encode::Write for Saved {
    type Error = TooMuch;

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), TooMuch> {
        if self.0.len() + bytes.len() > MAX_SAVED {
            return Err(TooMuch);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// Outputs the waiting program, or an error when it keeps too much. The instance is done with after
/// it.
#[unsafe(no_mangle)]
extern "C" fn program_save() {
    STATE.with_borrow_mut(|state| {
        let mut saved = Saved::default();
        let written = (&state.waiting, &state.printed, state.calls_left).serialize(&mut minicbor_serde::Serializer::new(&mut saved));
        finish(written.map(|()| saved.0).map_err(|e| e.to_string()));
    });
}

/// Takes back what [`program_save`] output. The host kept it: a malformed one is a trap.
#[unsafe(no_mangle)]
extern "C" fn program_restore(ptr: *mut u8, len: usize) {
    let saved = unsafe { taken(ptr, len) };
    let (waiting, printed, calls_left) = minicbor_serde::from_slice(&saved).expect("a saved program");
    STATE.set(State { waiting, printed, calls_left, ..State::default() });
}

/// Runs until the program waits or ends. Calls add to those the host has not taken yet: one
/// answer can start a call, and so can the next.
fn go_on(state: &mut State, progress: Result<ReplProgress, String>) {
    match steps(state, progress) {
        Ok(Some(result)) => finish(Ok(result.into_bytes())),
        Ok(None) => {}
        Err(message) => finish(Err(message)),
    }
}

fn steps(state: &mut State, progress: Result<ReplProgress, String>) -> Result<Option<String>, String> {
    let mut progress = progress?;
    loop {
        progress = match progress {
            ReplProgress::Complete { mut repl, value } => {
                state.not_awaited = not_awaited(&mut repl);
                // Shown as Python shows it when JSON has no form for it: a result is only read.
                let value = value.as_ref();
                return Ok(Some(json::write(value).or_else(|_| serde_json::to_string(&value.py_repr()).map_err(|e| e.to_string()))?));
            }
            ReplProgress::ResolveFutures(waiting) => {
                if waiting.pending_call_ids().is_empty() {
                    return Err("the program waits for something that never comes".to_owned());
                }
                state.waiting = Some(waiting);
                return Ok(None);
            }
            ReplProgress::NameLookup(lookup) => {
                lookup.resume(NameLookupResult::Undefined, PrintWriter::Callback(&mut state.printed))
            }
            ReplProgress::FunctionCall(call) => {
                let Some(name) = call.function_name.strip_prefix(CALLED).filter(|name| tool(name)).map(str::to_owned) else {
                    // An unknown name that is called at once comes here, never to `NameLookup`.
                    let message = format!("name '{}' is not defined", call.function_name);
                    progress = call
                        .resume(raised(ExcType::NameError, &message), PrintWriter::Callback(&mut state.printed))
                        .map_err(|e| failed(state, e))?;
                    continue;
                };
                let arguments = if call.args.args().len() > 0 {
                    Err(format!("{name}() takes named arguments only"))
                } else {
                    json::write_object(call.args.kwargs()).map_err(|e| format!("{name}(): {e}"))
                };
                match arguments {
                    Err(message) => call.resume(raised(ExcType::TypeError, &message), PrintWriter::Callback(&mut state.printed)),
                    Ok(_) if state.calls_left == 0 => {
                        let message = "this program has made all the calls it may make: return what you have, and go on in another program";
                        call.resume(raised(ExcType::RuntimeError, message), PrintWriter::Callback(&mut state.printed))
                    }
                    Ok(arguments) => {
                        state.calls_left -= 1;
                        state.made += 1;
                        state.calls.extend_from_slice(&call.call_id.to_le_bytes());
                        for text in [&name, &arguments] {
                            let len = u32::try_from(text.len()).expect("a 32-bit memory");
                            state.calls.extend_from_slice(&len.to_le_bytes());
                            state.calls.extend_from_slice(text.as_bytes());
                        }
                        call.resume_pending(PrintWriter::Callback(&mut state.printed))
                    }
                }
            }
            ReplProgress::OsCall(call) => {
                let answer = match &call.function_call {
                    OsFunctionCall::Import(args) => {
                        raised(ExcType::ModuleNotFoundError, &format!("No module named '{}' in a program", args.module))
                    }
                    _ => raised(ExcType::RuntimeError, "files, the environment and waiting are not available in a program"),
                };
                call.resume(answer, PrintWriter::Callback(&mut state.printed))
            }
        }
        .map_err(|e| failed(state, e))?;
    }
}
