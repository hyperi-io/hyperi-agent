// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/spool.rs
// Purpose:   Fuzz target for the audit spool's lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_macos::audit_spool::fuzz::spool(data);
});
