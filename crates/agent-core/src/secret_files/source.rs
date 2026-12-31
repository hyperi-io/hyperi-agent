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

use std::io::{Error, ErrorKind};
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
        let Some(program) = program.clone() else {
            tracing::warn!(
                "tokens in files are not counted: the OS doesn't say where this program is"
            );
            return None;
        };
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
            let is_busy = error.kind() == ErrorKind::ResourceBusy;
            return summary.event(if is_busy {
                Status::Busy
            } else {
                Status::Failed
            });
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
            let mut wait = me.settings.first;
            let mut is_first = true;
            loop {
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(if is_first { wait } else { wait.min(NAP) }) => {}
                }
                // The clock may be wrong until some time after a boot, so it isn't asked before.
                let by_clock = me.wait(&held);
                wait = if std::mem::take(&mut is_first) {
                    by_clock
                } else {
                    by_clock.min(wait.saturating_sub(NAP))
                };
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

/// Has the child process at `program` answer `request`, and adds each line to `summary`. It is
/// busy while an earlier child is still there.
async fn ask(
    program: PathBuf,
    request: &Request,
    limit: Duration,
    summary: &mut Summary,
) -> std::io::Result<()> {
    if is_stuck() {
        let why = "an earlier count is still running";
        return Err(Error::new(ErrorKind::ResourceBusy, why));
    }
    let child = Command::new(program)
        .arg(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // What stops it is an error with no path or token in it.
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let mut running = Running(Some(child));
    let Some(child) = running.0.as_mut() else {
        return Ok(());
    };
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(ErrorKind::BrokenPipe.into());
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
    if summary.is_finished {
        return Ok(());
    }
    let how = match ended {
        _ if !has_ended => "its time ran out".to_owned(),
        Ok(Ok(status)) => status.to_string(),
        _ => "it closed its output and went on".to_owned(),
    };
    if summary.homes.is_empty() {
        return Err(Error::other(how));
    }
    tracing::warn!(%how, "the count of tokens in files ended before it was through");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_count_that_is_dropped_takes_its_child_along_and_none_joins_one_that_stays() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("hung");
        std::fs::write(&program, "#!/bin/sh\necho $$ > \"$0.pid\"\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut summary = Summary::default();
        let request = Request {
            folders: Vec::new(),
            order: Order::default(),
        };
        let limit = Duration::from_hours(1);
        let mut counting = Box::pin(ask(program.clone(), &request, limit, &mut summary));
        let nap = Duration::from_millis(10);
        let pid = loop {
            assert!(tokio::time::timeout(nap, &mut counting).await.is_err());
            let text = std::fs::read_to_string(dir.path().join("hung.pid")).unwrap_or_default();
            if let Some(pid) = text.strip_suffix('\n') {
                break pid.parse().unwrap();
            }
        };
        drop(counting);
        while is_stuck() {
            tokio::time::sleep(nap).await;
        }
        let pid = rustix::process::Pid::from_raw(pid).unwrap();
        rustix::process::test_kill_process(pid).unwrap_err();

        // Another one doesn't join it while it is there.
        let still = Command::new("sleep").arg("60").spawn().unwrap();
        *STUCK.lock().unwrap() = Some(still);
        let mut summary = Summary::default();
        let refused = ask(program, &request, limit, &mut summary).await;
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::ResourceBusy);
        STUCK
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .start_kill()
            .unwrap();
        while is_stuck() {
            tokio::time::sleep(nap).await;
        }
    }
}
