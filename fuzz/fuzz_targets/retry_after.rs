// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/retry_after.rs
// Purpose:   Fuzz target for a Retry-After header
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_core::fuzz::retry_after(data);
});
