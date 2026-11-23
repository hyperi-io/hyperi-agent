// Project:   hyperi-agent
// File:      crates/agent-core/src/throttle.rs
// Purpose:   Paces one source's events to a cap per second
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A cap on the events one source sends each second.
//!
//! The source takes a token before each event and waits until one is due. It slows reading
//! and drops nothing, so a cursor never moves past an event that was not sent.

use std::num::NonZeroU32;
use std::time::Duration;

use ratelimit::{Ratelimiter, TryWaitError};
use tokio_util::sync::CancellationToken;

/// The longest a wait sleeps before it looks at the shutdown token again.
const SHUTDOWN_POLL: Duration = Duration::from_millis(100);

/// A token bucket that refills at the cap and holds one second of events. It starts empty,
/// so a restart does not send a second's worth at once.
#[derive(Debug)]
pub struct Throttle(Ratelimiter);

impl Throttle {
    pub fn new(per_sec: NonZeroU32) -> Self {
        Self(Ratelimiter::new(u64::from(per_sec.get())))
    }

    /// Takes a token, sleeping until one is due. Returns `false` when shutdown came first.
    pub fn wait(&self, shutdown: &CancellationToken) -> bool {
        loop {
            match self.0.try_wait() {
                Err(TryWaitError::Insufficient(due)) => {
                    if shutdown.is_cancelled() {
                        return false;
                    }
                    std::thread::sleep(due.min(SHUTDOWN_POLL));
                }
                // `ExceedsCapacity` needs a bucket under one token, and the rate is at least 1.
                Ok(()) | Err(_) => return true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn throttle(per_sec: u32) -> Throttle {
        Throttle::new(NonZeroU32::new(per_sec).unwrap())
    }

    #[test]
    fn events_over_the_cap_wait_for_the_refill() {
        // 200 a second is one every 5 ms: from empty, 21 events take 100 ms or more.
        let bucket = throttle(200);
        let shutdown = CancellationToken::new();
        let started = Instant::now();
        for n in 0..21 {
            assert!(bucket.wait(&shutdown), "event {n}");
        }
        assert!(started.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn a_wait_ends_at_once_on_shutdown() {
        // From empty at 1 a second, the first event is a second away.
        let bucket = throttle(1);
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let started = Instant::now();
        assert!(!bucket.wait(&shutdown));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
