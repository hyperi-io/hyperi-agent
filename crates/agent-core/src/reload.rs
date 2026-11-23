// Project:   hyperi-agent
// File:      crates/agent-core/src/reload.rs
// Purpose:   A request to re-read the config, from a signal or the service manager
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A request to re-read the config, from a signal or the service manager.

use std::sync::Arc;

use tokio::sync::Notify;

/// Asks a running agent to re-read its config. Requests made before the agent next waits are
/// kept as one, so a burst of signals reloads once.
#[derive(Debug, Clone, Default)]
pub struct ReloadRequest(Arc<Notify>);

impl ReloadRequest {
    /// Asks for a reload. Callable from any thread.
    pub fn request(&self) {
        self.0.notify_one();
    }

    /// Waits until a reload is asked for.
    pub async fn requested(&self) {
        self.0.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_burst_of_requests_made_before_the_wait_is_one() {
        let reload = ReloadRequest::default();
        reload.clone().request();
        reload.request();
        tokio::time::timeout(Duration::from_secs(5), reload.requested())
            .await
            .expect("the kept request wakes the wait");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), reload.requested())
                .await
                .is_err(),
            "the burst was one request"
        );
    }
}
