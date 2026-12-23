//! The sandbox's inside: Python compiled and run over values the host hands in.
//!
//! The host treats everything this module writes as untrusted. A panic here is a
//! trap that ends this one run.

mod json;
mod program;
mod values;

use std::cell::{Cell, RefCell};

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, MontyException, MontyObject, NameLookupResult, OsFunctionCall,
    PrintWriter, ResourceLimits, ResourceTracker,
};

/// Python call depth. Below what the module's 1 MiB stack holds for the costliest frames.
const MAX_RECURSION_DEPTH: usize = 200;

#[link(wasm_import_module = "host")]
unsafe extern "C" {
    /// Masks personal information in the text at `ptr`. Returns the result's length, or -1 when refused.
    /// Its work is charged to the run's own: a run without enough left ends there.
    fn redact_pii(ptr: *const u8, len: usize) -> i32;
    /// Copies the last result to `ptr`.
    fn reply(ptr: *mut u8);
}

thread_local! {
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static FAILED: Cell<bool> = const { Cell::new(false) };
}

fn finish(result: Result<Vec<u8>, String>) {
    FAILED.set(result.is_err());
    OUTPUT.set(result.unwrap_or_else(String::into_bytes));
}

/// Takes back a buffer the host filled after [`alloc`].
///
/// # Safety
/// `ptr` and `len` are those of one earlier `alloc(len)`, given once.
unsafe fn taken(ptr: *mut u8, len: usize) -> Vec<u8> {
    unsafe { Vec::from_raw_parts(ptr, len, len) }
}

#[unsafe(no_mangle)]
extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0_u8; len].into_boxed_slice()).cast()
}

#[unsafe(no_mangle)]
extern "C" fn output_ptr() -> *const u8 {
    OUTPUT.with_borrow(Vec::as_ptr)
}

#[unsafe(no_mangle)]
extern "C" fn output_len() -> usize {
    OUTPUT.with_borrow(Vec::len)
}

#[unsafe(no_mangle)]
extern "C" fn failed() -> i32 {
    FAILED.get().into()
}

/// Compiles the source at `ptr`; the output is the program [`run`] takes.
#[unsafe(no_mangle)]
extern "C" fn compile(ptr: *mut u8, len: usize) {
    let source = unsafe { taken(ptr, len) };
    finish(String::from_utf8(source).map_err(|e| e.to_string()).and_then(|source| {
        let program = MontyRun::new(source, "script.py", vec!["ctx".to_owned()], CompileOptions::default())
            .map_err(|e| e.to_string())?;
        minicbor_serde::to_vec(&program).map_err(|e| e.to_string())
    }));
}

/// Runs a compiled program with `ctx` set to the value at `input`.
#[unsafe(no_mangle)]
extern "C" fn run(program: *mut u8, program_len: usize, input: *mut u8, input_len: usize) {
    let (program, input) = unsafe { (taken(program, program_len), taken(input, input_len)) };
    finish(execute(&program, &input));
}

fn execute(program: &[u8], input: &[u8]) -> Result<Vec<u8>, String> {
    let program: MontyRun = minicbor_serde::from_slice(program).map_err(|e| e.to_string())?;
    let (ctx, texts) = values::read(input);
    // Time and memory are the host's to bound; only the depth is counted here.
    let limits = ResourceLimits { max_recursion_depth: MAX_RECURSION_DEPTH, ..ResourceLimits::default() };
    let mut progress = program
        .start(vec![ctx], ResourceTracker::new(limits), PrintWriter::Disabled)
        .map_err(|e| e.to_string())?;
    loop {
        progress = match progress {
            RunProgress::Complete(value) => return values::write(value.as_ref(), &texts),
            RunProgress::NameLookup(lookup) => {
                let value = if lookup.name == "redact_pii" {
                    NameLookupResult::Value(MontyObject::function("redact_pii", None))
                } else {
                    NameLookupResult::Undefined
                };
                lookup.resume(value, PrintWriter::Disabled)
            }
            RunProgress::FunctionCall(call) => {
                let answer = match (call.function_name.as_str(), call.args.arg(0).and_then(|a| a.as_str())) {
                    ("redact_pii", Some(text)) => redacted(text),
                    ("redact_pii", None) => raised(ExcType::TypeError, "redact_pii() takes one string"),
                    (name, _) => ExtFunctionResult::NotFound(name.to_owned()),
                };
                call.resume(answer, PrintWriter::Disabled)
            }
            RunProgress::OsCall(call) => {
                let answer = match &call.function_call {
                    OsFunctionCall::Import(args) => raised(
                        ExcType::ModuleNotFoundError,
                        &format!("No module named '{}' in a script", args.module),
                    ),
                    _ => raised(ExcType::RuntimeError, "files, the environment and waiting are not available in a script"),
                };
                call.resume(answer, PrintWriter::Disabled)
            }
            RunProgress::ResolveFutures(_) => return Err("a script cannot wait".to_owned()),
        }
        .map_err(|e| e.to_string())?;
    }
}

fn raised(kind: ExcType, message: &str) -> ExtFunctionResult {
    ExtFunctionResult::Error(MontyException::new(kind, Some(message.to_owned())))
}

fn redacted(text: &str) -> ExtFunctionResult {
    let len = unsafe { redact_pii(text.as_ptr(), text.len()) };
    let Ok(len) = usize::try_from(len) else {
        return raised(ExcType::ValueError, "redact_pii(): the text was refused");
    };
    let mut result = vec![0_u8; len];
    unsafe { reply(result.as_mut_ptr()) };
    match String::from_utf8(result) {
        Ok(result) => ExtFunctionResult::Return(MontyObject::string(result)),
        Err(_) => raised(ExcType::RuntimeError, "redact_pii() failed"),
    }
}
