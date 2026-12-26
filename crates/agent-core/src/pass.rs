// Project:   hyperi-agent
// File:      crates/agent-core/src/pass.rs
// Purpose:   A job on a thread of its own, for reads that can hang
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A job on a thread of its own, for reads that can hang.

use tokio::sync::oneshot;

/// One job, which a read of a dead mount can hold for ever.
///
/// The thread is a plain `std::thread` and never tokio's blocking pool, because a runtime waits
/// for its blocking threads when it drops, and a stuck read would then hold the agent at stop. A
/// thread still stuck at exit is left behind.
pub struct Pass {
    done: oneshot::Receiver<()>,
}

impl Pass {
    /// Starts `work` on a thread called `name`.
    pub fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> Self {
        let (finished, done) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                work();
                let _ = finished.send(());
            });
        if let Err(e) = thread {
            // The job and its sender are dropped, so the pass reads as finished.
            tracing::warn!(error = %e, job = name, "skipped: no thread to run it on");
        }
        Self { done }
    }

    /// True until the job has returned.
    pub fn running(&mut self) -> bool {
        matches!(
            self.done.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        )
    }

    /// Waits for the job to return.
    pub async fn finished(self) {
        let _ = self.done.await;
    }
}
