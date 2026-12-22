//! `builder <guest.wasm> <target triple> <out>`: compiles the guest ahead of time.

#[path = "../../src/engine_config.rs"]
mod engine_config;

fn main() -> wasmtime::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [wasm, target, out] = args.as_slice() else {
        return Err(wasmtime::Error::msg("usage: builder <guest.wasm> <target triple> <out>"));
    };
    let mut config = engine_config::engine_config();
    // An explicit target means its baseline CPU, never this machine's extras.
    config.target(target)?;
    let module = wasmtime::Engine::new(&config)?.precompile_module(&std::fs::read(wasm)?)?;
    std::fs::write(out, module)?;
    Ok(())
}
