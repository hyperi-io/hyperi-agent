// Project:   hyperi-agent
// File:      crates/agent-macos/src/service_log.rs
// Purpose:   Copies the daemon's stderr into a size-rotated log file
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `LaunchDaemon`'s log file.
//!
//! launchd appends whatever a daemon writes to one file and never rotates it, so the agent
//! points its own stderr, where the logger writes, at a pipe and writes the pipe's lines to a
//! file it rotates.

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use agent_core::file_sink::{NdjsonFile, Rotation};

/// The log file: 30 MB at most, the oldest rotated file dropped first.
const ROTATION: Rotation = Rotation {
    max_bytes: 10 << 20,
    keep: 2,
};

/// Where the installed daemon's log is.
#[must_use]
pub fn path() -> PathBuf {
    PathBuf::from("/Library/Logs/HyperI/agent.log")
}

/// The thread writing stderr's lines to the log file.
///
/// Dropping it points stderr at `/dev/null` and waits for the thread to write every line it was
/// given, so the last lines before the process exits reach the file.
pub struct ServiceLog {
    thread: Option<JoinHandle<()>>,
}

impl Drop for ServiceLog {
    fn drop(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        let detached = File::options()
            .write(true)
            .open("/dev/null")
            .and_then(|null| point_stderr_at(null.as_fd()));
        // With stderr still on the pipe the thread never sees the end, so it isn't waited for.
        if detached.is_ok() {
            let _ = thread.join();
        }
    }
}

/// Copies what is written to stderr from now on into `path`.
///
/// The file rotates at 10 MB with two files kept. Lines it can't take go with the reason to the
/// stderr the process started with, which launchd keeps, 10 MB of them at most.
///
/// # Errors
///
/// Returns the error from making the pipe or the thread, or from pointing stderr at the pipe.
pub fn copy_stderr_to_file(path: &Path) -> io::Result<ServiceLog> {
    copy_stderr(path, ROTATION)
}

fn copy_stderr(path: &Path, rotation: Rotation) -> io::Result<ServiceLog> {
    let mut original = File::from(io::stderr().as_fd().try_clone_to_owned()?);
    let (reader, writer) = io::pipe()?;
    let file = NdjsonFile::new(path, rotation);
    let thread = thread::Builder::new()
        .name("service-log".into())
        .spawn(move || {
            let mut reported = false;
            // launchd never rotates its file, so what earlier runs left there counts too.
            let used = original.metadata().map_or(0, |file| file.len());
            let mut room = rotation.max_bytes.saturating_sub(used);
            // The agent's log goes to the pipe this thread alone empties, so a line about the file
            // written there would block it or come round for ever.
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::new(), || {
                file.copy_lines(reader, |e, line| {
                    if !reported {
                        reported = true;
                        let _ = writeln!(original, "cannot write {}: {e}", file.path().display());
                    }
                    let bytes = u64::try_from(line.len()).unwrap_or(u64::MAX);
                    if let Some(left) = room.checked_sub(bytes) {
                        room = left;
                        let _ = original.write_all(line);
                    }
                });
            });
        })?;
    let pointed = point_stderr_at(writer.as_fd());
    drop(writer);
    if let Err(e) = pointed {
        let _ = thread.join();
        return Err(e);
    }
    Ok(ServiceLog {
        thread: Some(thread),
    })
}

/// Makes file descriptor 2 a copy of `fd`.
fn point_stderr_at(fd: BorrowedFd<'_>) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: both descriptors are open for the call, and dup2 closes descriptor 2 before it
    // points it at `fd`.
    let status = unsafe { libc::dup2(fd.as_raw_fd(), libc::STDERR_FILENO) };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run with `cargo nextest`, which gives each test its own process: this moves the
    /// process's stderr.
    #[test]
    fn stderr_lines_land_in_the_file_until_the_log_is_dropped_and_the_file_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.log");
        let rotation = Rotation {
            max_bytes: 64,
            keep: 1,
        };
        let log = copy_stderr(&file, rotation).unwrap();
        for n in 0..8 {
            let line = format!("line {n} of the agent's log, long enough to rotate\n");
            io::stderr().write_all(line.as_bytes()).unwrap();
            // Lines that come together are written together, and so rotate the file once at most.
            while !std::fs::read_to_string(&file).is_ok_and(|text| text.ends_with(&line)) {
                thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        drop(log);
        writeln!(io::stderr(), "after the drop").unwrap();

        let kept = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
        let text = format!("{}{}", kept("agent.log.1"), kept("agent.log"));
        assert!(text.ends_with("line 7 of the agent's log, long enough to rotate\n"));
        assert!(!text.contains("after the drop"));
        assert!(!dir.path().join("agent.log.2").exists());
    }

    #[test]
    fn lines_the_file_cannot_take_go_to_the_first_stderr_until_its_room_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("launchd.log");
        point_stderr_at(File::create(&first).unwrap().as_fd()).unwrap();
        // A folder in the log's place.
        let path = dir.path().join("agent.log");
        std::fs::create_dir(&path).unwrap();
        let rotation = Rotation {
            max_bytes: 20,
            keep: 1,
        };
        let log = copy_stderr(&path, rotation).unwrap();
        // Together or apart, each is judged alone.
        io::stderr()
            .write_all(b"the reason\nmore than there is room for\nshort\n")
            .unwrap();
        drop(log);
        let text = std::fs::read_to_string(&first).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("cannot write "), "{text}");
        assert_eq!(lines[1..], ["the reason", "short"], "{text}");
    }
}
