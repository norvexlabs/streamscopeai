#!/bin/sh
# Builds module/python.cwasm, the sandboxed Python the crate embeds: the guest to
# WebAssembly, then to native code for this machine's architecture at its baseline
# CPU, so a module built on one host loads on any other.
# Needs rustup and the network; OUT names another output file.
set -eu
cd "$(dirname "$0")"
out="${OUT:-$PWD/module/python.cwasm}"
rustup target add wasm32-wasip1
cargo build --locked --release --manifest-path guest/Cargo.toml --target wasm32-wasip1
wasm="${CARGO_TARGET_DIR:-guest/target}/wasm32-wasip1/release/streamscope_sandbox_guest.wasm"
cargo run --locked --release --manifest-path builder/Cargo.toml -- "$wasm" "$(uname -m)-unknown-linux-musl" "$out"
