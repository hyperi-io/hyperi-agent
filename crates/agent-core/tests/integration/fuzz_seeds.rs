// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/fuzz_seeds.rs
// Purpose:   Replays the fuzz seeds, so every run checks them without a fuzzer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every file in `fuzz/seeds/<target>` goes through the entry point its cargo-fuzz target calls.
//! An input that once crashed a parser is kept there as a seed. The definitions the agent ships
//! are seeds of `definition` where they are, in `catalogue/`.

use std::fs;
use std::panic::catch_unwind;
use std::path::Path;

use agent_core::fuzz;

type Entry = fn(&[u8]);

const TARGETS: &[(&str, Entry)] = &[
    ("dns", fuzz::dns),
    ("container", fuzz::container),
    ("position", fuzz::position),
    ("cursor_file", fuzz::cursor_file),
    ("lines", fuzz::lines),
    ("fields", fuzz::fields),
    ("config", fuzz::config),
    ("definition", fuzz::definition),
    ("conf", fuzz::conf),
    ("tls_answer", fuzz::tls_answer),
    ("status_page", |data| {
        fuzz::status_page(data);
    }),
];

/// The targets of the other crates, each replayed by a test of its own.
const ELSEWHERE: &[&str] = &["event", "journal", "spool", "unified_log"];

/// The files of the repo's folder `dir`.
fn files(dir: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(dir);
    let found: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(&path).unwrap(),
            )
        })
        .collect();
    assert!(!found.is_empty(), "{} is empty", dir.display());
    found
}

fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let mut found = files(&format!("fuzz/seeds/{target}"));
    if target == "definition" {
        found.extend(files("catalogue/linux"));
        found.extend(files("catalogue/windows"));
    }
    found
}

#[test]
fn each_status_page_seed_is_a_page_with_points() {
    for (name, bytes) in seeds("status_page") {
        assert_ne!(fuzz::status_page(&bytes), 0, "{name}");
    }
}

#[test]
fn every_seed_passes_its_fuzz_target() {
    let mut failed = Vec::new();
    for (target, entry) in TARGETS {
        for (name, bytes) in seeds(target) {
            if catch_unwind(|| entry(&bytes)).is_err() {
                failed.push(format!("{target}/{name}"));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "seeds that fail their target: {failed:?}"
    );
}

#[test]
fn every_fuzz_target_has_its_seeds_replayed() {
    let mut targets: Vec<String> = files("fuzz/fuzz_targets")
        .into_iter()
        .map(|(name, _)| name.trim_end_matches(".rs").to_owned())
        .collect();
    let here = TARGETS.iter().map(|(name, _)| *name);
    let mut replayed: Vec<&str> = here.chain(ELSEWHERE.iter().copied()).collect();
    targets.sort_unstable();
    replayed.sort_unstable();
    assert_eq!(targets, replayed);
}
