// Project:   hyperi-agent
// File:      crates/agent-windows/tests/fuzz_seeds.rs
// Purpose:   Replays the Event Log fuzz seeds, so every run checks them without a fuzzer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every file in `fuzz/seeds/event` goes through the entry point the `event` cargo-fuzz target
//! calls. An input that once crashed the parser is kept there as a seed.

use std::fs;
use std::panic::catch_unwind;
use std::path::Path;

use agent_windows::fuzz::event;

#[test]
fn every_event_seed_passes_the_fuzz_target() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/event");
    let mut seeds = 0;
    let mut failed = Vec::new();
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        seeds += 1;
        if catch_unwind(|| event(&bytes)).is_err() {
            failed.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert!(seeds > 0, "event has no seeds");
    assert!(failed.is_empty(), "seeds that fail the target: {failed:?}");
}
