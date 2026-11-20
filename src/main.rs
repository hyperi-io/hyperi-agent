// Project:   hyperi-agent
// File:      src/main.rs
// Purpose:   Binary entry point
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! hyperi-agent: collects a host's logs and ships them over HTTPS.

#![forbid(unsafe_code)]

use clap::Parser;

#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(name = "hyperi-agent", version = agent_core::VERSION, about)]
struct Args {}

fn main() {
    let _args: Args = Args::parse();
}
