// Project:   hyperi-agent
// File:      crates/agent-core/src/memory.rs
// Purpose:   Opt-in memory ceiling: tells the pipeline when to stop reading
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Opt-in memory ceiling: tells the pipeline when to stop reading.
//!
//! Wraps scalo's [`MemoryGuard`], which reads the cgroup's working set on Linux and
//! `VmRSS` where there is no cgroup. Elsewhere the guard has no usage reading, so
//! the ceiling never trips there and [`MemoryGate::new`] logs that.

use scalo::memory::{MemoryGuard, MemoryGuardConfig};

/// Reading stops at this fraction of the limit.
const PAUSE_AT: f64 = 1.0;

/// Reading resumes below this fraction, so usage hovering at the limit doesn't flap.
const RESUME_BELOW: f64 = 0.9;

const MIB: u64 = 1 << 20;

/// A memory limit the pipeline checks before it takes another envelope.
pub struct MemoryGate {
    guard: MemoryGuard,
}

impl std::fmt::Debug for MemoryGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryGate")
            .field("limit_bytes", &self.guard.limit_bytes())
            .finish_non_exhaustive()
    }
}

impl MemoryGate {
    /// A gate that pauses reading at `limit_mb` MiB of process memory.
    #[must_use]
    pub fn new(limit_mb: u64) -> Self {
        let guard = MemoryGuard::new(MemoryGuardConfig {
            limit_bytes: limit_mb.saturating_mul(MIB),
            pressure_threshold: PAUSE_AT,
            ..MemoryGuardConfig::default()
        });
        if guard.usage_source() == "reservations" {
            tracing::warn!(
                limit_mb,
                "pipeline.memory_limit_mb is set but this host has no readable memory usage, so it never pauses"
            );
        }
        Self { guard }
    }

    /// A gate over a guard already built.
    #[must_use]
    pub const fn with_guard(guard: MemoryGuard) -> Self {
        Self { guard }
    }

    /// Whether reading should be paused, given whether it is paused now.
    #[must_use]
    pub fn paused(&self, was_paused: bool) -> bool {
        next_paused(was_paused, self.guard.pressure_ratio())
    }

    /// The limit in MiB.
    #[must_use]
    pub fn limit_mb(&self) -> u64 {
        self.guard.limit_bytes() / MIB
    }

    /// Current usage in MiB.
    #[must_use]
    pub fn used_mb(&self) -> u64 {
        self.guard.current_bytes() / MIB
    }
}

/// Pause at the limit, resume once usage is back under 90% of it.
fn next_paused(was_paused: bool, ratio: f64) -> bool {
    if was_paused {
        ratio >= RESUME_BELOW
    } else {
        ratio >= PAUSE_AT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_pauses_at_the_limit_and_resumes_below_ninety_percent() {
        let cases = [
            (false, 0.0, false),
            (false, 0.99, false),
            (false, 1.0, true),
            (false, 1.5, true),
            (true, 1.0, true),
            (true, 0.95, true),
            (true, 0.9, true),
            (true, 0.89, false),
            (true, 0.0, false),
        ];
        for (was, ratio, want) in cases {
            assert_eq!(next_paused(was, ratio), want, "paused={was} ratio={ratio}");
        }
    }
}
