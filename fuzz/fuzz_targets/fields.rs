// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/fields.rs
// Purpose:   Fuzz target for W3C and CSV lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_core::fuzz::fields(data);
});
