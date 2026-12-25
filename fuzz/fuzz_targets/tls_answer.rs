// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/tls_answer.rs
// Purpose:   Fuzz target for what a service answers the live test's ClientHello with
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_core::fuzz::tls_answer(data);
});
