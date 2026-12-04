//! Extract the current version from `CHANGELOG.md` and expose it as
//! `STREAMSCOPE_VERSION` at compile time — same contract as
//! `streamscope-core/build.rs` (kept separate so the CLI tree stays free of
//! the server crates).

use std::fs;
use std::path::Path;

fn main() {
    // Read where cargo runs the script, never `env!` (where it was compiled):
    // cargo reuses a compiled build script across a checkout moved under the
    // same target directory, and a baked-in path then names the old checkout.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR for a build script");
    let changelog = Path::new(&manifest_dir).join("../../CHANGELOG.md");

    println!("cargo:rerun-if-changed={}", changelog.display());

    let content = fs::read_to_string(&changelog).expect("failed to read CHANGELOG.md");

    // First `## [X.Y.Z]` heading is the current version.
    let version = content
        .lines()
        .find_map(|line| {
            let line = line.trim();
            if line.starts_with("## [") {
                line.strip_prefix("## [").and_then(|s| s.split(']').next())
            } else {
                None
            }
        })
        .expect("no version found in CHANGELOG.md");

    println!("cargo:rustc-env=STREAMSCOPE_VERSION={version}");

    // The third-party licence list `ssai licenses` prints: the file
    // SSAI_THIRD_PARTY_LICENSES names (a release build generates it with
    // cargo-about), else a note that this build was made without one.
    println!("cargo:rerun-if-env-changed=SSAI_THIRD_PARTY_LICENSES");
    let text = match std::env::var("SSAI_THIRD_PARTY_LICENSES") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            fs::read_to_string(&path).expect("failed to read SSAI_THIRD_PARTY_LICENSES")
        }
        Err(_) => "This build of ssai was made without its third-party licence list.\n".to_string(),
    };
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("THIRD_PARTY_LICENSES");
    fs::write(out, text).expect("failed to write the third-party licence list");

    // The seeded client profiles as a `&[(file, text)]` expression, embedded
    // for the tests that check each against the CLI's path table, so a test
    // binary run on another machine carries them. Empty where the tree has no
    // seeds (a dependency-cache build); those tests then fail on the count.
    let seeds = Path::new(&manifest_dir).join("../../seeds/client_profiles");
    println!("cargo:rerun-if-changed={}", seeds.display());
    let mut files: Vec<_> = fs::read_dir(&seeds)
        .map(|dir| {
            dir.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let mut list = String::from("&[\n");
    for f in &files {
        let abs = f.canonicalize().expect("canonical seed path");
        let name = f.file_name().and_then(|n| n.to_str()).expect("seed file name");
        list.push_str(&format!("    ({name:?}, include_str!({:?})),\n", abs.display().to_string()));
    }
    list.push_str("]\n");
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("seed_client_profiles.rs");
    fs::write(out, list).expect("failed to write the seed client profile list");
}
