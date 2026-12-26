// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/unified_log.rs
// Purpose:   Fuzz target for the unified log's lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_macos::unified_log::fuzz::unified_log(data);
});
