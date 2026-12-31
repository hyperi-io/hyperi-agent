// Project:   hyperi-agent
// File:      crates/agent-core/src/lib.rs
// Purpose:   Platform-independent core of the agent
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Platform-independent core of hyperi-agent: the pipeline, the source and sink contracts,
//! and the sources and sinks every OS shares.

#![forbid(unsafe_code)]

// A panic must stop one record or one source, which only unwinding allows. Kani always aborts.
#[cfg(all(panic = "abort", not(kani)))]
compile_error!("hyperi-agent needs panic = \"unwind\"");

pub mod attack;
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
pub mod catalogue;
pub mod cert_health;
pub mod checks;
pub mod child;
pub mod config;
pub mod cursor;
pub mod discover;
pub mod dns;
pub mod file_sink;
pub mod file_tail;
pub mod filter;
#[cfg(feature = "fips")]
pub mod fips;
#[doc(hidden)]
pub mod fuzz;
pub mod grpc_sink;
pub mod hashes;
pub mod heartbeat;
pub mod host;
pub mod http_sink;
pub mod level;
pub mod lines;
pub mod memory;
pub mod metrics;
pub mod otlp_sink;
pub mod own_events;
pub mod parse_guard;
pub mod pass;
pub mod pipeline;
pub mod platform;
pub mod product;
pub mod profiles;
pub mod record;
pub mod reload;
pub mod route;
pub mod rules;
pub mod scrub;
pub mod secret;
pub mod secret_files;
pub mod service_metrics;
pub mod sink;
pub mod source;
pub mod source_stats;
pub mod spool;
pub mod syslog_sink;
pub mod tags;
pub mod tap;
mod throttle;
pub mod udp_sink;
pub mod unit_journals;

/// The agent's version, from the workspace manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Waits up to a second for the log lines written so far to reach stderr, before a process that
/// ends right after takes stderr away.
pub fn flush_log() {
    scalo::logger::flush();
}
