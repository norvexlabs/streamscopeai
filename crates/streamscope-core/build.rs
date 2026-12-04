//! Extract the current version from `CHANGELOG.md` and expose it as
//! `STREAMSCOPE_VERSION` at compile time.  This is the single source of truth
//! for the application version — no manual Cargo.toml bumps required.

use std::fs;
use std::path::Path;

fn main() {
    // Read where cargo runs the script, never `env!` (where it was compiled):
    // cargo reuses a compiled build script across a checkout moved under the
    // same target directory, and a baked-in path then names the old checkout.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR for a build script");
    let changelog = Path::new(&manifest_dir).join("../../CHANGELOG.md");

    println!("cargo:rerun-if-changed={}", changelog.display());

    let content = fs::read_to_string(&changelog)
        .expect("failed to read CHANGELOG.md");

    // First `## [X.Y.Z]` heading is the current version.
    let version = content
        .lines()
        .find_map(|line| {
            let line = line.trim();
            if line.starts_with("## [") {
                line.strip_prefix("## [")
                    .and_then(|s| s.split(']').next())
            } else {
                None
            }
        })
        .expect("no version found in CHANGELOG.md");

    println!("cargo:rustc-env=STREAMSCOPE_VERSION={version}");
}
