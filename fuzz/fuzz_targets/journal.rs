// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/journal.rs
// Purpose:   Fuzz target for the journal's entries
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_linux::journald::fuzz::journal(data);
});
