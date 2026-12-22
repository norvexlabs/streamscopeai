//! The native module is built from `guest/` by `builder/`, before any cargo run here.
//!
//! `STREAMSCOPE_SANDBOX_MODULE` names another `python.cwasm` to embed: tools that build a copy of the
//! tree without its ignored files (mutation testing, coverage) point it at the source tree's module.
//! Unset, the module is `module/python.cwasm` beside this file.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=STREAMSCOPE_SANDBOX_MODULE");
    let module = match std::env::var_os("STREAMSCOPE_SANDBOX_MODULE") {
        Some(path) => PathBuf::from(path),
        None => {
            let dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
            PathBuf::from(dir).join("module").join("python.cwasm")
        }
    };
    assert!(module.is_absolute(), "STREAMSCOPE_SANDBOX_MODULE must be an absolute path, not {}", module.display());
    assert!(
        module.exists(),
        "{} is missing: build it with crates/streamscope-sandbox/build-module.sh",
        module.display()
    );
    println!("cargo:rerun-if-changed={}", module.display());
    println!("cargo:rustc-env=STREAMSCOPE_SANDBOX_MODULE_PATH={}", module.display());
}
