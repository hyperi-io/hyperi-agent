// Project:   hyperi-agent
// File:      crates/agent-core/src/child.rs
// Purpose:   A program a source reads the output of, killed at shutdown
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A program a source reads the output of, such as `journalctl` or macOS's `log`.

use std::io::{self, BufReader, Read};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

/// How much of a child's stderr is kept for an error message.
const STDERR_KEEP: u64 = 2048;

/// A running child, killed at shutdown.
pub struct Running {
    child: Arc<Mutex<Child>>,
    /// What the child writes.
    pub stdout: BufReader<ChildStdout>,
    diagnostics: thread::JoinHandle<String>,
    done: tokio::sync::oneshot::Sender<()>,
    watcher: thread::JoinHandle<()>,
}

/// How a child ended.
pub struct Ended {
    /// It exited with status 0.
    pub success: bool,
    /// Its status, with the start of its stderr.
    pub text: String,
}

impl Running {
    /// Starts `command` with its stdout and stderr piped and no stdin, killed when `shutdown`
    /// is cancelled.
    ///
    /// # Errors
    ///
    /// Why the child didn't start, or that it gave no output pipe.
    pub fn spawn(
        command: &mut Command,
        shutdown: &CancellationToken,
        handle: &Handle,
    ) -> io::Result<Self> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("the child gave no output pipe"));
        };
        let diagnostics = thread::spawn(move || keep_stderr(stderr));
        let child = Arc::new(Mutex::new(child));
        // A thread of its own, not a runtime task: a runtime that is shutting down drops its
        // tasks, and the child must still be killed so its reader can end.
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        let watcher = {
            let (child, shutdown, handle) = (Arc::clone(&child), shutdown.clone(), handle.clone());
            thread::spawn(move || {
                handle.block_on(async move {
                    tokio::select! {
                        () = shutdown.cancelled() => kill(&child),
                        _ = finished => {}
                    }
                });
            })
        };
        Ok(Self {
            child,
            stdout: BufReader::with_capacity(64 << 10, stdout),
            diagnostics,
            done,
            watcher,
        })
    }

    /// Stops the child and says how it ended.
    #[must_use]
    pub fn finish(self) -> Ended {
        let _ = self.done.send(());
        let _ = self.watcher.join();
        kill(&self.child);
        let status = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wait();
        let stderr = self.diagnostics.join().unwrap_or_default();
        let success = status.as_ref().is_ok_and(ExitStatus::success);
        let status = status.map_or_else(
            |e| format!("could not be waited on: {e}"),
            |status| status.to_string(),
        );
        let text = if stderr.is_empty() {
            status
        } else {
            format!("{status}: {stderr}")
        };
        Ended { success, text }
    }
}

fn kill(child: &Mutex<Child>) {
    let _ = child.lock().unwrap_or_else(PoisonError::into_inner).kill();
}

/// The first [`STDERR_KEEP`] bytes of what the child wrote. The rest is read and thrown away,
/// so the child never blocks on a full pipe.
fn keep_stderr(mut stderr: ChildStderr) -> String {
    let mut kept = Vec::new();
    let _ = (&mut stderr).take(STDERR_KEEP).read_to_end(&mut kept);
    let _ = io::copy(&mut stderr, &mut io::sink());
    String::from_utf8_lossy(&kept).trim().to_owned()
}
