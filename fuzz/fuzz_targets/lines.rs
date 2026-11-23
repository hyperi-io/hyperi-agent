// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/lines.rs
// Purpose:   Fuzz target for a tailed file's bytes split into lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_core::fuzz::lines(data);
});
