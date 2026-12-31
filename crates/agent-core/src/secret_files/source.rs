// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/source.rs
// Purpose:   Has a child process count the files that hold tokens once a day
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Has a child process count the files that hold tokens once a day, and sends what it found.
//!
//! The program is checked first, as the child reads every home on the host.

use std::io::{self, Error, ErrorKind};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::runtime::Handle;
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
/// The time between two looks at one that takes longer.
const REAP_NAP: Duration = Duration::from_secs(1);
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
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        *STUCK.lock().unwrap_or_else(PoisonError::into_inner) = Some(child);
        // A config with no `secrets` may be next, and then no count asks after it.
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(async {
                while is_stuck() {
                    tokio::time::sleep(REAP_NAP).await;
                }
            });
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

    /// Returns the record of one count, or of why there was none.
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
                let now = OffsetDateTime::now_utc().unix_timestamp();
                let by_clock = wait_from(held.at, now, me.settings.every);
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

/// How long after `now` a count is due, `every` after the one at `at`. A clock that went back makes
/// it due.
fn wait_from(at: i64, now: i64, every: Duration) -> Duration {
    let since = u64::try_from(now.saturating_sub(at));
    every.saturating_sub(since.map_or(Duration::MAX, Duration::from_secs))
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
) -> io::Result<()> {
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
    let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(ErrorKind::BrokenPipe.into());
    };
    let request = serde_json::to_vec(request)?;
    // What came before it failed still counts.
    let talk = tokio::time::timeout(limit, talk(input, output, &request, summary)).await;
    let talk = talk.unwrap_or_else(|_| Err(Error::other("its time ran out")));
    if talk.is_err() {
        let _ = child.start_kill();
    }
    let ended = tokio::time::timeout(REAP_LIMIT, child.wait()).await;
    if summary.is_finished {
        return Ok(());
    }
    let how = match (talk, ended) {
        (Err(error), _) => error.to_string(),
        (Ok(()), Ok(Ok(status))) => status.to_string(),
        (Ok(()), _) => "it closed its output and went on".to_owned(),
    };
    if summary.homes.is_empty() {
        return Err(Error::other(how));
    }
    tracing::warn!(%how, "the count of tokens in files ended before it was through");
    Ok(())
}

/// Sends `request` to a child, and adds each line of its answer to `summary`.
async fn talk(
    mut input: ChildStdin,
    output: ChildStdout,
    request: &[u8],
    summary: &mut Summary,
) -> io::Result<()> {
    // One that died has said what it could, which is read all the same.
    let _ = input.write_all(request).await;
    drop(input);
    let mut output = BufReader::new(output.take(MOST_ANSWER));
    let mut line = Vec::new();
    let mut number = 0_u64;
    while output.read_until(b'\n', &mut line).await? > 0 {
        number += 1;
        let told = serde_json::from_slice(&line).map_err(|e| {
            // The error's own text can quote the line.
            let (column, kind) = (e.column(), e.classify());
            let why = format!("line {number} of its answer is wrong at column {column}: {kind:?}");
            Error::new(ErrorKind::InvalidData, why)
        })?;
        summary.add(told);
        line.clear();
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use std::path::Path;

    use super::super::{Stage, Told};
    use super::*;

    const TICK: Duration = Duration::from_millis(10);

    /// Waits until `is_so`, and not for ever.
    async fn until(mut is_so: impl FnMut() -> bool) {
        let waiting = async {
            while !is_so() {
                tokio::time::sleep(TICK).await;
            }
        };
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, waiting).await.unwrap();
    }

    fn script(path: &Path, text: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{text}\nexec sleep 60\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_count_is_due_whatever_the_clock_did() {
        let day = Duration::from_hours(24);
        for (at, now, want) in [
            (0, 0, day),
            (100, 3700, Duration::from_hours(23)),
            (0, i64::MAX, Duration::ZERO),
            (1, 0, Duration::ZERO),
            (i64::MIN, i64::MAX, Duration::ZERO),
            (i64::MAX, i64::MIN, Duration::ZERO),
        ] {
            assert_eq!(wait_from(at, now, day), want, "{at} {now}");
        }
    }

    #[tokio::test]
    async fn a_child_that_makes_no_sense_ends_at_once_and_what_it_said_before_counts() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("odd");
        script(&program, "cat \"$0.txt\"");
        let request = Request::default();
        let homes = serde_json::to_string(&Told::Homes(vec!["/home/ann".into()])).unwrap();
        let open = serde_json::to_string(&Told::Started(0, Stage::Open)).unwrap();
        let odd = r#"{"started": "hunter2"}"#;
        for (lines, homes, want) in [
            (
                vec![odd],
                0,
                Some("line 1 of its answer is wrong at column"),
            ),
            (vec![&*homes, &*open, "hunter2"], 1, None),
        ] {
            let answer = dir.path().join("odd.txt");
            std::fs::write(answer, format!("{}\n", lines.join("\n"))).unwrap();
            let mut summary = Summary::default();
            let limit = Duration::from_hours(1);
            let asked = ask(program.clone(), &request, limit, &mut summary);
            let asked = tokio::time::timeout(Duration::from_secs(20), asked).await;
            let error = asked.unwrap().err().map(|error| error.to_string());
            assert_eq!(summary.homes.len(), homes);
            assert_eq!(error.is_some(), want.is_some(), "{error:?}");
            let error = error.unwrap_or_default();
            assert!(error.starts_with(want.unwrap_or_default()), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
            assert!(!is_stuck());
        }
    }

    #[tokio::test]
    async fn a_count_that_is_dropped_takes_its_child_along_and_none_joins_one_that_stays() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("hung");
        script(&program, "echo $$ > \"$0.pid\"");
        let mut summary = Summary::default();
        let request = Request::default();
        let limit = Duration::from_hours(1);
        let mut counting = Box::pin(ask(program.clone(), &request, limit, &mut summary));
        let mut pid = None;
        for _ in 0..2000 {
            assert!(tokio::time::timeout(TICK, &mut counting).await.is_err());
            let text = std::fs::read_to_string(dir.path().join("hung.pid")).unwrap_or_default();
            pid = text.strip_suffix('\n').map(|pid| pid.parse().unwrap());
            if pid.is_some() {
                break;
            }
        }
        let pid = rustix::process::Pid::from_raw(pid.unwrap()).unwrap();
        drop(counting);
        // Nothing here asks after the child, so what reaps it is the count's own doing.
        until(|| rustix::process::test_kill_process(pid).is_err()).await;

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
        until(|| !is_stuck()).await;
    }
}
