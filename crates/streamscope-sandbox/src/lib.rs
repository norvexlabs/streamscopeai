//! Runs tenant-written Python over a value, isolated from the process.
//!
//! The interpreter is a WebAssembly module embedded in the binary. It reaches nothing of the
//! host: no file, environment or network, only a clock and the helpers below.
//!
//! Invariants:
//! - **One fresh instance per call**: nothing a script writes is seen by another.
//! - **The host bounds it**: memory by the instance's limit, time by interruption, which a script
//!   cannot catch. Either ends the call with an error and discards the instance.
//! - **Its output is untrusted**: every pointer, length and value is checked ([`wire`]).
//! - **It runs on the thread that asks**, as any other work of a request does: the threads serving
//!   requests bound how many run, so a script never waits for a place there and is never refused
//!   for lack of one. A [`program`], which calls tools, has places of its own: it never takes a
//!   script's.

mod engine_config;
mod permits;
pub mod program;
pub mod wire;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use wasmtime::{
    Caller, Engine, Extern, InstanceAllocationStrategy, InstancePre, Linker, Memory, Module, PoolingAllocationConfig,
    Store, StoreLimits, StoreLimitsBuilder, Trap, TypedFunc, WasmParams, WasmResults,
};

use permits::{Kind, Places};
pub use wire::{Input, Value};

/// The interpreter, compiled ahead of time from `guest/`.
static MODULE: &[u8] = include_bytes!(env!("STREAMSCOPE_SANDBOX_MODULE_PATH"));

/// Memory of one run, a ceiling and not a reservation. A 256K-token conversation takes about 12 MiB.
const MEMORY: usize = 32 << 20;
/// The work one run may do, in instructions of the module: about 100 ms on an idle CPU. Counted,
/// not timed, so a run on a busy host gets the same share as on an idle one.
const RUN_FUEL: u64 = 100 * FUEL_PER_MS;
/// The work compiling may do, about 500 ms: it happens once per source.
const COMPILE_FUEL: u64 = 500 * FUEL_PER_MS;
/// Instructions of the module an idle CPU runs in a millisecond, measured by
/// `fuel_is_about_the_time_it_names`: 8 million for JSON, 22 million for a plain loop, 26 million
/// for big numbers. The fastest is taken, so no script gets less than its time; the slowest kind
/// gets about three times it, inside [`RUN_TIME`].
const FUEL_PER_MS: u64 = 25_000_000;
/// The time after which a run ends whatever work it did, waiting for the CPU included: ten times
/// its share of work, for the work the count prices low (a bulk copy is one instruction).
const RUN_TIME: Duration = Duration::from_secs(1);
/// The same for compiling.
const COMPILE_TIME: Duration = Duration::from_secs(5);
/// How often running scripts are checked against their time.
const TICK: Duration = Duration::from_millis(10);
/// The work all the runs of one chain may do together: ten runs' share. The text a request
/// carries decides how many runs a chain makes (a span script runs once per few hundred matches),
/// so a run's own limit alone does not bound the time a request holds its thread.
const CHAIN_FUEL: u64 = 10 * RUN_FUEL;
/// The time all the runs of one chain may take together, waiting for the CPU included. Only running
/// counts: compiling, and waiting for a place or for another caller's compile, do not.
const CHAIN_TIME: Duration = Duration::from_secs(2);
/// What one byte given to `redact_pii` costs of a run's work: the host does that work, outside the
/// module's instructions, so it is charged before it starts. `redact_pii_time_per_byte`
/// (streamscope-core) measures 1.5 ns a byte of prose and 58 ns a byte of text that is all personal
/// information: at [`FUEL_PER_MS`], 500 lets a run redact about 5 MB, the worst of it in about three
/// times the run's share, as the slowest kind of the module's own work.
const HELPER_FUEL_PER_BYTE: u64 = 500;
/// Bytes of compiled programs kept: past it, the cache starts again empty.
const MAX_COMPILED_BYTES: usize = 64 << 20;

/// Instances at once: twice the CPUs, at least 4. A service runs scripts on its worker threads, one
/// per CPU, so it never waits for a place (see [`permits`]).
fn places() -> usize {
    std::thread::available_parallelism().map_or(4, |n| (2 * n.get()).max(4))
}

/// How a script is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// `transform(input)`.
    Once,
    /// `transform(item)` for every item of an input list, in one run; the result is the list of answers.
    Each,
}

impl Mode {
    fn call(self) -> &'static str {
        match self {
            Self::Once => "transform(ctx)",
            Self::Each => "[transform(m) for m in ctx]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The source does not compile. The text is Python's own message.
    #[error("{0}")]
    Compile(String),
    /// The script raised. The text is Python's own traceback.
    #[error("{0}")]
    Script(String),
    #[error("the script did more work than one run allows")]
    TooMuchWork,
    /// The chain's [`Budget`] is spent: this run, and every later one of the chain, is refused.
    #[error("the scripts of this request did more work, or took longer, than one request allows")]
    ChainSpent,
    #[error("the script ran longer than {} ms", .0.as_millis())]
    TooLong(Duration),
    #[error("the script crashed: it used more than {} MiB of memory, or recursed too deeply", MEMORY >> 20)]
    Crashed,
    #[error("the script's result is malformed or too large")]
    BadResult,
    #[error("the script sandbox is unavailable: {0}")]
    Unavailable(String),
}

/// What a script may ask the host for.
pub type RedactPii = fn(&str) -> String;

struct Host {
    limits: StoreLimits,
    started: Instant,
    redact_pii: RedactPii,
    reply: String,
    /// A program's tools. A script has none.
    is_tool: Option<program::IsTool>,
}

impl Host {
    fn new(memory: usize, redact_pii: RedactPii, is_tool: Option<program::IsTool>) -> Self {
        let limits = StoreLimitsBuilder::new().memory_size(memory).build();
        Self { limits, started: Instant::now(), redact_pii, reply: String::new(), is_tool }
    }
}

/// Every program compiled, by key, so a test can count them.
#[cfg(test)]
static COMPILED: Mutex<Vec<[u8; 32]>> = Mutex::new(Vec::new());

/// A compiled program, or why its source does not compile.
type Compiled = Result<Arc<[u8]>, Error>;

struct Sandbox {
    engine: Engine,
    instances: InstancePre<Host>,
    places: Arc<Places>,
    compiled: Mutex<CompiledCache>,
    /// A turn per program being compiled, so it is compiled once (see [`Sandbox::compile`]).
    compiling: Mutex<HashMap<[u8; 32], Arc<Mutex<()>>>>,
}

/// Programs compiled for running, by the hash of their source.
#[derive(Default)]
struct CompiledCache {
    programs: HashMap<[u8; 32], Compiled>,
    bytes: usize,
}

impl CompiledCache {
    /// Keeps `program`, starting again empty when it would take the cache past `limit` bytes.
    fn insert(&mut self, key: [u8; 32], program: Compiled, limit: usize) {
        let size = match &program {
            Ok(bytes) => bytes.len(),
            Err(e) => e.to_string().len(),
        };
        if self.bytes + size > limit {
            *self = Self::default();
        }
        if self.programs.insert(key, program).is_none() {
            self.bytes += size;
        }
    }
}

static SANDBOX: LazyLock<Result<Sandbox, String>> = LazyLock::new(|| Sandbox::new().map_err(|e| format!("{e:#}")));

fn sandbox() -> Result<&'static Sandbox, Error> {
    SANDBOX.as_ref().map_err(|e| Error::Unavailable(e.clone()))
}

/// Loads the interpreter. A service calls it at startup, so a machine that cannot run it says so then.
pub fn init() -> Result<(), Error> {
    sandbox().map(|_| ())
}

/// Checks that `source` compiles. What it compiles is not kept: a draft is checked once.
pub fn check(source: &str) -> Result<(), Error> {
    sandbox()?.compile(source, Mode::Once, Keep::No).map(|_| ())
}

/// What the runs of one chain may still do together. A caller makes one for every chain it runs
/// and hands it to each [`run`] of that chain.
#[derive(Debug)]
pub struct Budget {
    fuel: u64,
    time: Duration,
}

impl Budget {
    pub fn new() -> Self {
        Self { fuel: CHAIN_FUEL, time: CHAIN_TIME }
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs `source` over `input`, on this thread, within its own limits and what `budget` has left.
pub fn run(source: &str, mode: Mode, input: &Input<'_>, redact_pii: RedactPii, budget: &mut Budget) -> Result<Value, Error> {
    let sandbox = sandbox()?;
    let program = sandbox.compile(source, mode, Keep::Yes)?;
    let _place = sandbox.places.take(Kind::Script);
    if budget.fuel == 0 || budget.time < TICK {
        return Err(Error::ChainSpent);
    }
    let (fuel, time) = (budget.fuel.min(RUN_FUEL), budget.time.min(RUN_TIME));
    let started = Instant::now();
    let mut run = Run::new(sandbox, fuel, time, redact_pii)?;
    let outcome = (|| {
        let (program, program_len) = run.put(&program)?;
        let (data, data_len) = run.put(&input.encoded())?;
        run.call::<_, ()>("run", (program, program_len, data, data_len))
    })();
    budget.fuel -= fuel - run.store.get_fuel().unwrap_or(0);
    budget.time = budget.time.saturating_sub(started.elapsed());
    match outcome {
        // Stopped by what the chain had left, not by the run's own limit.
        Err(Error::TooMuchWork) if fuel < RUN_FUEL => return Err(Error::ChainSpent),
        Err(Error::TooLong(_)) if time < RUN_TIME => return Err(Error::ChainSpent),
        other => other?,
    }
    let output = run.output()?.map_err(|e| Error::Script(text(e)))?;
    input.decode(output).ok_or(Error::BadResult)
}

/// Whether a compiled program is kept for the next call.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    Yes,
    No,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl Sandbox {
    fn new() -> wasmtime::Result<Self> {
        let mut pool = PoolingAllocationConfig::default();
        // One pool for both kinds: two engines could not share the module. Each run's own limit is
        // its instance's; the pool's is only the larger of them.
        let (scripts, programs) = (places(), program::places());
        let count = u32::try_from(scripts + programs)?;
        pool.total_core_instances(count).total_memories(count).total_tables(count).max_memory_size(program::MEMORY.max(MEMORY));
        let mut config = engine_config::engine_config();
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
        let engine = Engine::new(&config)?;
        // SAFETY: the bytes are the ones this binary was built with, made by `builder/`.
        let module = unsafe { Module::deserialize(&engine, MODULE)? };
        let instances = linker(&engine)?.instantiate_pre(&module)?;
        let places = Arc::new(Places::new(scripts, programs));
        std::thread::Builder::new().name("script-clock".to_owned()).spawn({
            let (engine, places) = (engine.clone(), Arc::clone(&places));
            move || loop {
                places.wait_until_busy();
                std::thread::sleep(TICK);
                engine.increment_epoch();
            }
        })?;
        Ok(Self { engine, instances, places, compiled: Mutex::default(), compiling: Mutex::default() })
    }

    /// The compiled program, or the compiler's refusal. With [`Keep::Yes`] both are kept, under the
    /// source itself, so a program is compiled once whoever runs it and an edited one is never
    /// confused with it.
    ///
    /// A kept program is compiled by one caller: others asking for it meanwhile wait for that
    /// result instead of compiling it again each (after a restart or an edit, every worker asks at
    /// once).
    fn compile(&self, source: &str, mode: Mode, keep: Keep) -> Compiled {
        let source = format!("{source}\n{}\n", mode.call());
        let key: [u8; 32] = Sha256::digest(source.as_bytes()).into();
        let kept = || self.compiled.lock().unwrap_or_else(PoisonError::into_inner).programs.get(&key).cloned();
        if let Some(found) = kept() {
            return found;
        }
        let gate = (keep == Keep::Yes)
            .then(|| Arc::clone(self.compiling.lock().unwrap_or_else(PoisonError::into_inner).entry(key).or_default()));
        let _turn = gate.as_deref().map(|g| g.lock().unwrap_or_else(PoisonError::into_inner));
        // Every way out takes the turn away: a caller that missed the program just before it was
        // kept makes a new turn after the compile took its own away.
        let done = || self.compiling.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
        if let Some(found) = kept() {
            done();
            return found;
        }
        let program = self.compile_now(&source);
        if keep == Keep::Yes {
            // Only what the source itself decides is kept: a sandbox that could not run, or a
            // compile cut short by a busy host, is tried again by the next caller.
            if matches!(program, Ok(_) | Err(Error::Compile(_))) {
                self.compiled.lock().unwrap_or_else(PoisonError::into_inner).insert(key, program.clone(), MAX_COMPILED_BYTES);
            }
            done();
        }
        program
    }

    fn compile_now(&self, source: &str) -> Compiled {
        #[cfg(test)]
        COMPILED.lock().unwrap_or_else(PoisonError::into_inner).push(Sha256::digest(source.as_bytes()).into());
        let _place = self.places.take(Kind::Script);
        let mut run = Run::new(self, COMPILE_FUEL, COMPILE_TIME, |_| String::new())?;
        let (ptr, len) = run.put(source.as_bytes())?;
        run.call::<_, ()>("compile", (ptr, len))?;
        run.output()?.map(Arc::from).map_err(|e| Error::Compile(text(e)))
    }
}

/// One call's instance.
struct Run {
    store: Store<Host>,
    instance: wasmtime::Instance,
    memory: Memory,
    time: Duration,
}

impl Run {
    fn new(sandbox: &Sandbox, fuel: u64, time: Duration, redact_pii: RedactPii) -> Result<Self, Error> {
        Self::open(sandbox, fuel, time, Host::new(MEMORY, redact_pii, None))
    }

    fn open(sandbox: &Sandbox, fuel: u64, time: Duration, host: Host) -> Result<Self, Error> {
        let mut store = Store::new(&sandbox.engine, host);
        store.limiter(|host| &mut host.limits);
        store.set_epoch_deadline(u64::try_from(time.as_millis() / TICK.as_millis()).unwrap_or(u64::MAX));
        let unavailable = |e: wasmtime::Error| Error::Unavailable(format!("{e:#}"));
        store.set_fuel(fuel).map_err(unavailable)?;
        let instance = sandbox.instances.instantiate(&mut store).map_err(unavailable)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| Error::Unavailable("the module exports no memory".to_owned()))?;
        Ok(Self { store, instance, memory, time })
    }

    fn call<P: WasmParams, R: WasmResults>(&mut self, name: &str, params: P) -> Result<R, Error> {
        let function: TypedFunc<P, R> = self
            .instance
            .get_typed_func(&mut self.store, name)
            .map_err(|e| Error::Unavailable(format!("{e:#}")))?;
        function.call(&mut self.store, params).map_err(|e| match e.downcast_ref::<Trap>() {
            Some(Trap::OutOfFuel) => Error::TooMuchWork,
            Some(Trap::Interrupt) => Error::TooLong(self.time),
            _ => Error::Crashed,
        })
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(u32, u32), Error> {
        let len = u32::try_from(bytes.len()).map_err(|_| Error::Crashed)?;
        let ptr: u32 = self.call("alloc", (len,))?;
        self.memory.write(&mut self.store, ptr as usize, bytes).map_err(|_| Error::Crashed)?;
        Ok((ptr, len))
    }

    /// The last call's output: what it made, or its message when it failed.
    fn output(&mut self) -> Result<Result<&[u8], &[u8]>, Error> {
        let ptr: u32 = self.call("output_ptr", ())?;
        let len: u32 = self.call("output_len", ())?;
        let failed: i32 = self.call("failed", ())?;
        let bytes = slice(self.memory.data(&self.store), ptr, len).ok_or(Error::BadResult)?;
        Ok(if failed == 0 { Ok(bytes) } else { Err(bytes) })
    }
}

fn slice(memory: &[u8], ptr: u32, len: u32) -> Option<&[u8]> {
    memory.get(ptr as usize..)?.get(..len as usize)
}

fn memory(caller: &mut Caller<'_, Host>) -> wasmtime::Result<Memory> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::msg("the module exports no memory"))
}

fn write(caller: &mut Caller<'_, Host>, ptr: u32, bytes: &[u8]) -> wasmtime::Result<()> {
    Ok(memory(caller)?.write(caller, ptr as usize, bytes)?)
}

/// Everything the interpreter can call. A system call that is not here does not exist for it.
fn linker(engine: &Engine) -> wasmtime::Result<Linker<Host>> {
    let mut linker = Linker::new(engine);
    linker.func_wrap("host", "redact_pii", |mut caller: Caller<'_, Host>, ptr: u32, len: u32| -> wasmtime::Result<i32> {
        let cost = u64::from(len).saturating_mul(HELPER_FUEL_PER_BYTE);
        let left = caller.get_fuel()?;
        if cost > left {
            return Err(Trap::OutOfFuel.into());
        }
        caller.set_fuel(left - cost)?;
        let memory = memory(&mut caller)?;
        let Some(Ok(text)) = slice(memory.data(&caller), ptr, len).map(str::from_utf8) else { return Ok(-1) };
        let reply = (caller.data().redact_pii)(text);
        let len = i32::try_from(reply.len()).unwrap_or(-1);
        caller.data_mut().reply = reply;
        Ok(len)
    })?;
    linker.func_wrap("host", "reply", |mut caller: Caller<'_, Host>, ptr: u32| {
        let reply = std::mem::take(&mut caller.data_mut().reply);
        write(&mut caller, ptr, reply.as_bytes())
    })?;
    linker.func_wrap("host", "is_tool", |mut caller: Caller<'_, Host>, ptr: u32, len: u32| -> wasmtime::Result<i32> {
        let memory = memory(&mut caller)?;
        let Some(Ok(name)) = slice(memory.data(&caller), ptr, len).map(str::from_utf8) else { return Ok(0) };
        Ok(caller.data().is_tool.as_ref().is_some_and(|is_tool| is_tool(name)).into())
    })?;

    let wasi = "wasi_snapshot_preview1";
    linker.func_wrap(wasi, "clock_time_get", |mut caller: Caller<'_, Host>, clock: i32, _: i64, ptr: u32| {
        let now = match clock {
            0 => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
            _ => caller.data().started.elapsed(),
        };
        let now = u64::try_from(now.as_nanos()).unwrap_or(u64::MAX);
        write(&mut caller, ptr, &now.to_le_bytes()).map(|()| 0_i32)
    })?;
    // Fixed bytes: they seed the interpreter's own Rust tables, so a run's work is the same every
    // time. Python's `hash()` takes no seed from here (the interpreter fixes its own), so a random
    // one would protect no dictionary a script builds.
    linker.func_wrap(wasi, "random_get", |mut caller: Caller<'_, Host>, ptr: u32, len: u32| {
        // In pieces: the length is the module's, and only its own memory bounds it.
        let piece = [7_u8; 256];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(256);
            let at = ptr.checked_add(done).ok_or_else(|| wasmtime::Error::msg("out of bounds"))?;
            write(&mut caller, at, &piece[..n as usize])?;
            done += n;
        }
        Ok(0_i32)
    })?;
    linker.func_wrap(wasi, "environ_get", |_: i32, _: i32| 0_i32)?;
    linker.func_wrap(wasi, "environ_sizes_get", |mut caller: Caller<'_, Host>, count: u32, size: u32| {
        write(&mut caller, count, &[0; 4])?;
        write(&mut caller, size, &[0; 4]).map(|()| 0_i32)
    })?;
    // 8 is EBADF: there is no file to write to.
    linker.func_wrap(wasi, "fd_write", |_: i32, _: i32, _: i32, _: i32| 8_i32)?;
    linker.func_wrap(wasi, "proc_exit", |_: i32| -> wasmtime::Result<()> { Err(wasmtime::Error::msg("the interpreter exited")) })?;
    Ok(linker)
}

#[cfg(test)]
mod tests;
