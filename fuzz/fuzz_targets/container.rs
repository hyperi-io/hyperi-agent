// Project:   hyperi-agent
// File:      fuzz/fuzz_targets/container.rs
// Purpose:   Fuzz target for a container log line and a kubelet log path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agent_core::fuzz::container(data);
});
