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
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

/// How much of a child's stderr is kept for an error message.
const STDERR_KEEP: u64 = 2048;

/// How long a child that has closed its output has to exit with a status of its own.
const EXIT_WAIT: Duration = Duration::from_secs(5);

/// A running child, killed at shutdown or when this is dropped.
pub struct Running {
    child: Arc<Mutex<Child>>,
    diagnostics: thread::JoinHandle<String>,
    done: tokio::sync::oneshot::Sender<()>,
    watcher: thread::JoinHandle<()>,
}

/// How a child ended.
pub struct Ended {
    /// It exited with status 0.
    pub success: bool,
    /// The status it exited with, or `None` where a signal ended it.
    pub code: Option<i32>,
    /// Its status, with the start of its stderr.
    pub text: String,
}

impl Running {
    /// Starts `command` with its stdout and stderr piped and no stdin, killed when `shutdown`
    /// is cancelled. Returns it with what it writes.
    ///
    /// # Errors
    ///
    /// Why the child or a thread for it didn't start, or that it gave no output pipe.
    pub fn spawn(
        command: &mut Command,
        shutdown: &CancellationToken,
        handle: &Handle,
    ) -> io::Result<(Self, BufReader<ChildStdout>)> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(end(
                &mut child,
                io::Error::other("the child gave no output pipe"),
            ));
        };
        let diagnostics = thread::Builder::new()
            .spawn(move || keep_stderr(stderr))
            .map_err(|e| end(&mut child, e))?;
        let child = Arc::new(Mutex::new(child));
        // A thread of its own, not a runtime task: a runtime that is shutting down drops its
        // tasks, and the child must still be killed so its reader can end.
        let (done, mut finished) = tokio::sync::oneshot::channel::<()>();
        let watcher = {
            let (child, shutdown, handle) = (Arc::clone(&child), shutdown.clone(), handle.clone());
            thread::Builder::new().spawn(move || {
                handle.block_on(async move {
                    let ended = tokio::select! {
                        () = shutdown.cancelled() => {
                            kill(&child);
                            finished.await
                        }
                        ended = &mut finished => ended,
                    };
                    // Dropped with no `finish`, so nothing else ends the child or collects it.
                    if ended.is_err() {
                        kill(&child);
                        let _ = child.lock().unwrap_or_else(PoisonError::into_inner).wait();
                    }
                });
            })
        };
        let watcher = watcher
            .map_err(|e| end(&mut child.lock().unwrap_or_else(PoisonError::into_inner), e))?;
        let running = Self {
            child,
            diagnostics,
            done,
            watcher,
        };
        Ok((running, BufReader::with_capacity(64 << 10, stdout)))
    }

    /// Says how a child that has closed its output ended. A shutdown, or [`EXIT_WAIT`], stops it.
    #[must_use]
    pub fn ended(self) -> Ended {
        let until = Instant::now() + EXIT_WAIT;
        let is_running = || {
            let mut child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
            matches!(child.try_wait(), Ok(None))
        };
        while is_running() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        self.finish()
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
        let code = status.as_ref().ok().and_then(ExitStatus::code);
        let status = status.map_or_else(
            |e| format!("could not be waited on: {e}"),
            |status| status.to_string(),
        );
        let text = if stderr.is_empty() {
            status
        } else {
            format!("{status}: {stderr}")
        };
        Ended {
            success,
            code,
            text,
        }
    }
}

/// Kills and collects a child that can't be used because of `why`.
fn end(child: &mut Child, why: io::Error) -> io::Error {
    let _ = child.kill();
    let _ = child.wait();
    why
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_child_that_closed_its_output_first_still_gives_its_status() {
        let mut command = Command::new("sh");
        command.args(["-c", "exec >&-; sleep 0.2; exit 64"]);
        let stop = CancellationToken::new();
        let (running, mut stdout) =
            Running::spawn(&mut command, &stop, &Handle::current()).unwrap();
        let ended = tokio::task::spawn_blocking(move || {
            stdout.read_to_end(&mut Vec::new()).unwrap();
            running.ended()
        });
        assert_eq!(ended.await.unwrap().code, Some(64));
    }

    #[tokio::test]
    async fn a_child_dropped_without_a_finish_is_killed_and_collected() {
        let mut command = Command::new("sleep");
        let stop = CancellationToken::new();
        let (running, mut stdout) =
            Running::spawn(command.arg("60"), &stop, &Handle::current()).unwrap();
        let id = running.child.lock().unwrap().id().to_string();
        drop(running);
        let read = tokio::task::spawn_blocking(move || stdout.read_to_end(&mut Vec::new()));
        let read = tokio::time::timeout(Duration::from_secs(30), read).await;
        assert_eq!(read.expect("the child still runs").unwrap().unwrap(), 0);
        let is_listed = || {
            let listed = Command::new("ps").args(["-p", &id]).output().unwrap();
            listed.status.success()
        };
        let collected = async {
            while is_listed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let collected = tokio::time::timeout(Duration::from_secs(30), collected).await;
        assert!(collected.is_ok(), "the child is left as a zombie");
    }
}
