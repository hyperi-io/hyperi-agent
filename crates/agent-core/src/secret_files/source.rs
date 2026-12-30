// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/source.rs
// Purpose:   Has a child process count the tokens in files once a day
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Has a child process count the tokens in files once a day, and sends what it found.
//!
//! The program is checked first, as the child reads every home on the host.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use super::{HELPER, Order, Request, Status, Summary};
use crate::config::SecretsSection;
use crate::cursor::{Cursor, StreamId};
use crate::platform::Platform;
use crate::record::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id, id_scope};
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::tags;

const NAME: &str = "secrets";
const STREAM: &str = "secrets:files";

/// How long a child has to go once it is killed.
const REAP_LIMIT: Duration = Duration::from_secs(3);
/// The most of a child's answer that is read.
const MOST_ANSWER: u64 = 64 * 1024 * 1024;
/// The longest sleep, so a host that was suspended isn't a day late.
const NAP: Duration = Duration::from_mins(15);

/// A child that was killed and may still be held in the kernel, over a config reload too.
static STUCK: Mutex<Option<Child>> = Mutex::new(None);

/// The child of a count, which goes to [`STUCK`] unless it was seen to end.
struct Running(Option<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        let _ = child.start_kill();
        if !matches!(child.try_wait(), Ok(Some(_))) {
            *STUCK.lock().unwrap_or_else(PoisonError::into_inner) = Some(child);
        }
    }
}

/// What the count runs on.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The config's `secrets` section.
    pub section: SecretsSection,
    /// The file the running config was read from, or None when policy or the environment is the
    /// whole config.
    pub config: Option<PathBuf>,
    /// The program's own file.
    pub program: Option<PathBuf>,
    /// The time between two counts.
    pub every: Duration,
    /// How long after the start the first one waits.
    pub first: Duration,
    /// How long the child process has, which is more than it takes for itself.
    pub limit: Duration,
}

/// Sends the day's counts.
#[derive(Clone)]
pub struct SecretsSource {
    settings: Arc<Settings>,
    platform: Arc<dyn Platform>,
    stamp: Interned<Stamp>,
}

/// When the last count was, and the order of the next one.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Held {
    at: i64,
    order: Order,
}

impl SecretsSource {
    /// Counts on the host `platform` runs on.
    #[must_use]
    pub fn new(
        settings: Settings,
        platform: Arc<dyn Platform>,
        host: Host,
        agent: AgentInfo,
    ) -> Self {
        Self {
            settings: Arc::new(settings),
            platform,
            stamp: Interned::new(Stamp {
                host,
                agent,
                source: SourceInfo {
                    kind: "agent".into(),
                    name: NAME.into(),
                },
            }),
        }
    }

    /// How long until the next count. A clock that went back makes it due.
    fn wait(&self, held: &Held) -> Duration {
        let since = OffsetDateTime::now_utc().unix_timestamp() - held.at;
        let since = u64::try_from(since).map_or(Duration::MAX, Duration::from_secs);
        self.settings.every.saturating_sub(since)
    }

    /// The program, where an administrator alone can change it and the config.
    fn trusted(&self) -> Option<PathBuf> {
        let Settings {
            config, program, ..
        } = &*self.settings;
        let program = program.clone()?;
        for path in config.iter().chain([&program]) {
            if let Err(e) = self.platform.check_admin_only(path) {
                tracing::warn!(path = %path.display(), error = %e.detail, "tokens in files are not counted: an administrator may not control this file alone");
                return None;
            }
        }
        Some(program)
    }

    /// Does one count.
    async fn count(&self, held: &mut Held) -> Value {
        let mut summary = Summary::default();
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            return summary.event(Status::Unsupported);
        }
        if is_stuck() {
            tracing::warn!("tokens in files are not counted: an earlier count is still running");
            return summary.event(Status::Busy);
        }
        let me = self.clone();
        let trusted = tokio::task::spawn_blocking(move || me.trusted()).await;
        let Ok(Some(program)) = trusted else {
            return summary.event(Status::Untrusted);
        };
        let request = Request {
            folders: self.settings.section.folders.clone(),
            order: held.order.clone(),
        };
        if let Err(error) = ask(program, &request, self.settings.limit, &mut summary).await {
            tracing::warn!(%error, "tokens in files are not counted");
            return summary.event(Status::Failed);
        }
        summary.close(&mut held.order);
        summary.event(if summary.is_whole() {
            Status::Done
        } else {
            Status::Partial
        })
    }

    fn record(&self, event: Value) -> Record {
        let now = OffsetDateTime::now_utc();
        Record {
            id: derive_id(&[
                id_scope(&self.stamp.host).as_bytes(),
                STREAM.as_bytes(),
                &now.unix_timestamp_nanos().to_le_bytes(),
            ]),
            time: Some(now),
            collected: now,
            stamp: self.stamp,
            labels: Interned::default(),
            tags: tags::sources().agent_secrets.into(),
            sequence: None,
            threat: None,
            event,
        }
    }
}

impl Source for SecretsSource {
    fn name(&self) -> &'static str {
        NAME
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == STREAM
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let me = self.clone();
        tokio::spawn(async move {
            let stream = StreamId(STREAM.into());
            let held = ctx.cursors.get(&stream);
            let held = held.and_then(|cursor| serde_json::from_slice(&cursor.0).ok());
            let mut held: Held = held.unwrap_or_default();
            let mut wait = me.wait(&held).max(me.settings.first);
            loop {
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(wait.min(NAP)) => {}
                }
                wait = wait.saturating_sub(NAP).min(me.wait(&held));
                if !wait.is_zero() {
                    continue;
                }
                let event = tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    event = me.count(&mut held) => event,
                };
                held.at = OffsetDateTime::now_utc().unix_timestamp();
                wait = me.settings.every;
                let cursor = serde_json::to_vec(&held).unwrap_or_default();
                let envelope = Envelope {
                    stream: stream.clone(),
                    record: Some(me.record(event)),
                    cursor: Cursor(cursor.into()),
                    start_no: ctx.start_no,
                };
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    sent = ctx.out.send(envelope) => if sent.is_err() {
                        return Ok(());
                    },
                }
            }
        })
    }
}

/// Whether a child that was killed is still there.
fn is_stuck() -> bool {
    let mut stuck = STUCK.lock().unwrap_or_else(PoisonError::into_inner);
    if stuck
        .as_mut()
        .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    {
        return true;
    }
    *stuck = None;
    false
}

/// Has the child process at `program` answer `request`, and adds each line to `summary`.
async fn ask(
    program: PathBuf,
    request: &Request,
    limit: Duration,
    summary: &mut Summary,
) -> std::io::Result<()> {
    let child = Command::new(program)
        .arg(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut running = Running(Some(child));
    let Some(child) = running.0.as_mut() else {
        return Ok(());
    };
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(std::io::ErrorKind::BrokenPipe.into());
    };
    let request = serde_json::to_vec(request)?;
    let mut output = BufReader::new(output.take(MOST_ANSWER));
    let reading = async {
        // One that died has said what it could, which is read all the same.
        let _ = input.write_all(&request).await;
        drop(input);
        let mut line = Vec::new();
        while matches!(output.read_until(b'\n', &mut line).await, Ok(1..)) {
            let Ok(told) = serde_json::from_slice(&line) else {
                break;
            };
            summary.add(told);
            line.clear();
        }
    };
    // What came before the time was up still counts.
    let has_ended = tokio::time::timeout(limit, reading).await.is_ok();
    if !has_ended {
        let _ = child.start_kill();
    }
    let ended = tokio::time::timeout(REAP_LIMIT, child.wait()).await;
    if has_ended && !summary.is_finished {
        let how = match ended {
            Ok(Ok(status)) => status.to_string(),
            _ => "it closed its output and went on".to_owned(),
        };
        if summary.homes.is_empty() {
            return Err(std::io::Error::other(how));
        }
        tracing::warn!(%how, "the count of tokens in files ended before it was through");
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_count_that_is_dropped_leaves_its_child_to_be_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("hung");
        std::fs::write(&program, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut summary = Summary::default();
        let request = Request {
            folders: Vec::new(),
            order: Order::default(),
        };
        let counting = ask(program, &request, Duration::from_hours(1), &mut summary);
        let soon = Duration::from_millis(100);
        assert!(tokio::time::timeout(soon, counting).await.is_err());
        assert!(STUCK.lock().unwrap().is_some());
        while is_stuck() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(STUCK.lock().unwrap().is_none());
    }
}
