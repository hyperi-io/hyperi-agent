// Project:   hyperi-agent
// File:      crates/agent-core/src/lib.rs
// Purpose:   Platform-independent core of the agent
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Platform-independent core of hyperi-agent.
//!
//! OS crates supply sources and service hosting. Everything they share lives here.

#![forbid(unsafe_code)]

/// The agent's version, from the workspace manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
