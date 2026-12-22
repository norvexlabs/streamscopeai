/// The engine settings the module's code depends on. The module builder includes
/// this same file: a module compiled under other settings does not load.
pub fn engine_config() -> wasmtime::Config {
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    config.consume_fuel(true);
    config.max_wasm_stack(1 << 20);
    config
}
