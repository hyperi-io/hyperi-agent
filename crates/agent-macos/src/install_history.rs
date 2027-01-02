// Project:   hyperi-agent
// File:      crates/agent-macos/src/install_history.rs
// Purpose:   Source of the packages and apps macOS has installed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source of the packages and apps macOS has installed.
//!
//! macOS keeps its install history in one file it never rotates, which has App Store apps too. Each
//! new row becomes the event the macOS endpoint integration writes. The cursor names every row sent
//! or there at the first read, so a row with an old date, as after the clock steps back, is still
//! sent.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{BufRead, ErrorKind, Read};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent_core::child::Running;
use agent_core::config::InstallHistorySection;
use agent_core::cursor::{Cursor, StreamId};
use agent_core::record::{AgentInfo, Host, Record, derive_id};
use agent_core::source::{Emitter, Halt, Source, SourceCtx, SourceError};
use agent_core::tags;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::tls::local_host_name;

/// Where macOS adds a row for each install.
const HISTORY: &str = "/Library/Receipts/InstallHistory.plist";

/// How often that file is looked at.
const EVERY: Duration = Duration::from_secs(60);

/// The most of the history read. A row takes about 200 bytes.
const MAX_BYTES: u64 = 64 << 20;

/// A cursor's rows follow this, so one with no row isn't empty.
const ROWS_PREFIX: &str = "rows=";

/// How much of a row's digest names it in a cursor.
const ROW_LEN: usize = 16;

/// One install history source's settings.
#[derive(Debug, Clone)]
pub struct InstallHistoryConfig {
    /// The configured source name.
    pub name: String,
    /// The program that prints the history as JSON, and its arguments.
    pub command: Vec<String>,
    /// The file whose change says there is a new row.
    pub file: PathBuf,
    /// How often that file is looked at.
    pub every: Duration,
    /// Each event's `host`: the Mac's `LocalHostName`, as the integration writes it.
    pub event_host: String,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

impl InstallHistoryConfig {
    /// The settings for `section`, reading through `system_profiler`.
    #[must_use]
    pub fn from_section(section: &InstallHistorySection, host: &Host, agent: &AgentInfo) -> Self {
        let command = [
            "/usr/sbin/system_profiler",
            "-timeout",
            "20",
            "-json",
            "SPInstallHistoryDataType",
        ];
        Self {
            name: section.name.clone(),
            command: command.map(str::to_owned).to_vec(),
            file: HISTORY.into(),
            every: EVERY,
            event_host: local_host_name(&host.name),
            host: host.clone(),
            agent: agent.clone(),
        }
    }
}

/// Reads macOS's install history.
#[derive(Debug, Clone)]
pub struct InstallHistorySource {
    config: Arc<InstallHistoryConfig>,
    stream: StreamId,
}

impl InstallHistorySource {
    /// A source for `config`.
    #[must_use]
    pub fn new(config: InstallHistoryConfig) -> Self {
        Self {
            stream: StreamId(format!("install_history:{}", config.name)),
            config: Arc::new(config),
        }
    }
}

impl Source for InstallHistorySource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        *stream == self.stream
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run {
            config: Arc::clone(&self.config),
            emit: Emitter::new(
                "install_history",
                &self.config.name,
                self.stream.clone(),
                tags::sources().macos_packages,
                (&self.config.host, &self.config.agent),
                &ctx,
            ),
            ctx,
        };
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || Halt::end(run.run(&handle), &run.config.name))
    }
}

/// What `system_profiler` prints.
#[derive(Deserialize)]
struct History {
    #[serde(rename = "SPInstallHistoryDataType")]
    rows: Vec<Value>,
}

/// One install.
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Row {
    #[serde(rename = "install_date")]
    installed: String,
    #[serde(rename = "_name")]
    name: String,
    #[serde(rename = "install_version")]
    version: Option<String>,
}

impl Row {
    /// What names the row in a cursor, the same on every host. `before` counts the rows alike ahead of it.
    fn digest(&self, before: usize) -> String {
        let version = self.version.as_deref().unwrap_or_default();
        let before = before.to_string();
        let parts = [&self.installed, &self.name, version, &before];
        let mut digest = derive_id(&parts.map(str::as_bytes));
        digest.truncate(ROW_LEN);
        digest
    }

    /// The event the macOS endpoint integration writes for the row, found at `now`.
    fn event(&self, host: &str, now: &str) -> Value {
        let clean = |text: &str| text.replace(char::is_control, "?");
        let mut event = json!({
            "time": now,
            "host": host,
            "key": "package",
            "event": "package_installed",
            "Package": clean(&self.name),
            "installed": clean(&self.installed),
        });
        if let Some(version) = &self.version {
            event["Version"] = clean(version).into();
        }
        event
    }
}

/// The digests of the rows sent, or there at the first read.
#[derive(Default)]
struct Known(BTreeSet<String>);

impl Known {
    fn encode(&self) -> Cursor {
        let rows: Vec<&str> = self.0.iter().map(String::as_str).collect();
        Cursor(Bytes::from(format!("{ROWS_PREFIX}{}", rows.join(","))))
    }

    /// The rows a stored cursor names, or `None` where it isn't one of ours.
    fn decode(cursor: &Cursor) -> Option<Self> {
        let rows = std::str::from_utf8(&cursor.0)
            .ok()?
            .strip_prefix(ROWS_PREFIX)?;
        let is_digest =
            |row: &str| row.len() == ROW_LEN && row.bytes().all(|byte| byte.is_ascii_hexdigit());
        let rows = rows.split(',').filter(|row| !row.is_empty());
        let known: Option<_> = rows
            .map(|row| is_digest(row).then(|| row.to_owned()))
            .collect();
        known.map(Self)
    }
}

/// The size and time of the history's file, or `None` where there is none.
type Stamp = Option<(u64, Option<SystemTime>)>;

struct Run {
    config: Arc<InstallHistoryConfig>,
    emit: Emitter,
    ctx: SourceCtx,
}

impl Run {
    fn run(&self, handle: &Handle) -> Result<(), Halt> {
        let stored = self.ctx.cursors.get(&self.emit.stream);
        let mut known = stored.and_then(Known::decode);
        let mut is_lost = stored.is_some() && known.is_none();
        let (mut read, mut is_failing): (Option<Stamp>, bool) = (None, false);
        let shutdown = &self.ctx.shutdown;
        while !shutdown.is_cancelled() {
            // Taken first, so a row added during the read is found at the next look.
            let stamp = self.stamp();
            if stamp.is_err() || read != stamp.as_ref().ok().copied() {
                let rows = stamp.and_then(|stamp| Ok((stamp, self.rows(stamp, handle)?)));
                match rows {
                    Ok((stamp, rows)) => {
                        let gap = std::mem::take(&mut is_lost).then(|| self.lost_position(stored));
                        self.send_new(&mut known, rows, gap)?;
                        (read, is_failing) = (Some(stamp), false);
                    }
                    Err(_) if shutdown.is_cancelled() => break,
                    Err(e) => {
                        self.emit.stats.note_error(&e);
                        if !is_failing {
                            tracing::warn!(source = %self.config.name, error = %e, "the install history can't be read, so it's tried again each minute");
                        }
                        is_failing = true;
                    }
                }
            }
            let wait = tokio::time::sleep(self.config.every);
            handle.block_on(shutdown.run_until_cancelled(wait));
        }
        Ok(())
    }

    fn stamp(&self) -> Result<Stamp, String> {
        match std::fs::metadata(&self.config.file) {
            Ok(file) => Ok(Some((file.len(), file.modified().ok()))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", self.config.file.display())),
        }
    }

    /// Every row of the history with what names it, oldest first.
    fn rows(&self, stamp: Stamp, handle: &Handle) -> Result<Vec<(String, Row)>, String> {
        let Some((program, arguments)) = self.config.command.split_first() else {
            return Err("no program to read it with".to_owned());
        };
        let mut command = Command::new(program);
        command.args(arguments).env_clear();
        let (running, stdout) = Running::spawn(&mut command, &self.ctx.shutdown, handle)
            .map_err(|e| format!("`{program}` can't be run: {e}"))?;
        let text = read_up_to(stdout, MAX_BYTES);
        let ended = running.ended();
        let text = text?;
        if !ended.success {
            return Err(format!("`{program}` ended with {}", ended.text));
        }
        let history: History =
            serde_json::from_slice(&text).map_err(|e| format!("`{program}` printed: {e}"))?;
        let (mut rows, mut unread) = (Vec::with_capacity(history.rows.len()), None);
        for row in history.rows {
            match serde_json::from_value::<Row>(row) {
                // One with an empty version and one with none are alike.
                Ok(row) => rows.push(Row {
                    version: row.version.filter(|version| !version.is_empty()),
                    ..row
                }),
                Err(e) => unread = Some(e.to_string()),
            }
        }
        // Taken as read, a history with no row would only mark what is there at the next look.
        if rows.is_empty() && stamp.is_some() {
            let why = unread.map_or_else(String::new, |e| format!(": {e}"));
            return Err(format!("`{program}` gave no row of it{why}"));
        }
        if let Some(e) = unread {
            let text = format!("an install with no name or time in the history isn't sent: {e}");
            self.emit.stats.note_error(&text);
            tracing::warn!(source = %self.config.name, "{text}");
        }
        rows.sort();
        let (mut named, mut alike) = (Vec::<(String, Row)>::with_capacity(rows.len()), 0);
        for row in rows {
            let is_alike = named.last().is_some_and(|(_, last)| *last == row);
            alike = if is_alike { alike + 1 } else { 0 };
            named.push((row.digest(alike), row));
        }
        Ok(named)
    }

    /// The gap record for a stored position that can't be read.
    fn lost_position(&self, stored: Option<&Cursor>) -> Record {
        let stored = stored.map_or(Cow::Borrowed(""), |at| String::from_utf8_lossy(&at.0));
        let text = "possible gap in the install history: the stored position can't be read, so \
                    what was installed since the agent last ran isn't sent";
        self.emit.gap(
            "cursor_unreadable",
            text,
            &stored,
            json!({ "lost_after_cursor": stored }),
        )
    }

    /// Sends the rows that aren't in `known`, and adds them. With none known yet they are only
    /// taken as there before the agent, with `gap` where they shouldn't be.
    fn send_new(
        &self,
        known: &mut Option<Known>,
        rows: Vec<(String, Row)>,
        gap: Option<Record>,
    ) -> Result<(), Halt> {
        let Some(known) = known else {
            let first = known.insert(Known(rows.into_iter().map(|(digest, _)| digest).collect()));
            return self.emit.send(gap, first.encode());
        };
        for (digest, row) in rows {
            if known.0.contains(&digest) {
                continue;
            }
            let now = OffsetDateTime::now_utc();
            let found = now.format(&Rfc3339).unwrap_or_default();
            let installed = OffsetDateTime::parse(&row.installed, &Rfc3339).ok();
            let event = row.event(&self.config.event_host, &found);
            let id = self.emit.id(&[digest.as_bytes()]);
            known.0.insert(digest);
            self.emit.stats.note_read();
            let record = self.emit.record(id, installed, event);
            self.emit.send(Some(record), known.encode())?;
        }
        Ok(())
    }
}

/// All of `output`, or an error where there is more than `limit` bytes of it.
fn read_up_to(output: impl BufRead, limit: u64) -> Result<Vec<u8>, String> {
    let mut text = Vec::new();
    let read = output.take(limit + 1).read_to_end(&mut text);
    read.map_err(|e| e.to_string())?;
    if u64::try_from(text.len()).is_ok_and(|len| len > limit) {
        return Err(format!("it's over {limit} bytes"));
    }
    Ok(text)
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::Path;

    use agent_core::cursor::{Cursors, StoredCursors};
    use agent_core::source::Envelope;
    use agent_core::source_stats::{SourceRegistry, SourceStats};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::*;

    const AT: &str = "2026-12-18T16:10:53Z";

    /// Writes what macOS has as its history: a time, a name and a version each.
    fn write(file: &Path, rows: &[[&str; 3]]) {
        let rows: Vec<Value> = rows
            .iter()
            .map(|[at, name, version]| match *version {
                "" => json!({"install_date": at, "_name": name}),
                _ => json!({"install_date": at, "_name": name, "install_version": version}),
            })
            .collect();
        let text = json!({ "SPInstallHistoryDataType": rows }).to_string();
        // Renamed over the old one, so the source never reads half a file.
        let new = file.with_extension("new");
        std::fs::write(&new, text).unwrap();
        std::fs::rename(new, file).unwrap();
    }

    struct Started {
        stats: Arc<SourceStats>,
        out: mpsc::Receiver<Envelope>,
        shutdown: CancellationToken,
        run: JoinHandle<Result<(), SourceError>>,
    }

    impl Started {
        fn new(file: &Path, cursor: Option<Cursor>) -> Self {
            Self::with(&["/bin/cat", file.to_str().unwrap()], file, cursor)
        }

        fn with(command: &[&str], file: &Path, cursor: Option<Cursor>) -> Self {
            let source = InstallHistorySource::new(InstallHistoryConfig {
                name: "packages".into(),
                command: command.iter().map(|&word| word.to_owned()).collect(),
                file: file.into(),
                every: Duration::from_millis(20),
                event_host: "mac".into(),
                host: Host {
                    id: None,
                    name: "mac.local".into(),
                    os: "macos".into(),
                    via: None,
                },
                agent: AgentInfo {
                    version: "0".into(),
                    id: "a".into(),
                },
            });
            let (sender, out) = mpsc::channel(16);
            let shutdown = CancellationToken::new();
            let cursor = cursor.map(|cursor| (source.stream.clone(), cursor));
            let registry = Arc::<SourceRegistry>::default();
            let run = source.spawn(SourceCtx {
                cursors: cursor.into_iter().collect::<Cursors>(),
                stored: StoredCursors::default(),
                out: sender,
                shutdown: shutdown.clone(),
                start_no: 1,
                registry: Arc::clone(&registry),
            });
            Self {
                stats: registry.source("packages"),
                out,
                shutdown,
                run,
            }
        }

        async fn next(&mut self) -> Envelope {
            let next = tokio::time::timeout(Duration::from_secs(30), self.out.recv());
            next.await.expect("nothing was sent").unwrap()
        }

        /// Stops it, with nothing more sent.
        async fn stop(mut self) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            self.shutdown.cancel();
            self.run.await.unwrap().unwrap();
            assert!(self.out.recv().await.is_none(), "something more was sent");
        }
    }

    fn package(envelope: &Envelope) -> &str {
        let record = envelope.record.as_ref().unwrap();
        record.event["Package"].as_str().unwrap()
    }

    #[tokio::test]
    async fn each_install_is_sent_once_over_a_restart_and_none_from_before_the_agent() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("history.json");
        let before = [AT, "Before", "1"];
        write(&file, &[before]);
        let mut source = Started::new(&file, None);
        let first = source.next().await;
        assert!(first.record.is_none());

        // Dated before the last one, with no version, twice.
        let old = ["2026-12-01T00:00:00Z", "Caf\u{e9}\tBar", ""];
        write(&file, &[before, old, old]);
        let (one, sent) = (source.next().await, source.next().await);
        let id = |envelope: &Envelope| envelope.record.as_ref().unwrap().id.clone();
        assert_ne!(id(&one), id(&sent));
        let record = sent.record.as_ref().unwrap();
        let mut event = record.event.clone();
        assert!(event["time"].take().is_string());
        let want = json!({
            "time": null, "host": "mac", "key": "package", "event": "package_installed",
            "Package": "Caf\u{e9}?Bar", "installed": old[0],
        });
        assert_eq!(event, want);
        assert_eq!(
            record.time,
            Some(OffsetDateTime::parse(old[0], &Rfc3339).unwrap())
        );
        source.stop().await;

        // Installed with the agent stopped, and the same package again at another time.
        let later = ["2026-12-19T00:00:00Z", "Before", "1"];
        let app = ["2026-12-20T00:00:00Z", "App", "2"];
        write(&file, &[app, old, later, before, old]);
        let mut source = Started::new(&file, Some(sent.cursor));
        let (one, two) = (source.next().await, source.next().await);
        assert_eq!([package(&one), package(&two)], ["Before", "App"]);
        assert_eq!(two.record.as_ref().unwrap().event["Version"], "2");
        source.stop().await;

        // Stored up to the first of the two alone.
        let mut source = Started::new(&file, Some(one.cursor));
        let again = source.next().await;
        assert_eq!(id(&again), id(&two));
        source.stop().await;
    }

    #[tokio::test]
    async fn a_history_that_cant_be_read_sends_nothing_then_or_later() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("history.json");
        let before = [AT, "Before", ""];
        write(&file, &[before]);
        let mut source = Started::new(&file, None);
        let first = source.next().await;
        for broken in [
            "no JSON",
            "",
            "{}",
            r#"{"SPInstallHistoryDataType": []}"#,
            r#"{"SPInstallHistoryDataType": [{"_name": "x"}]}"#,
        ] {
            let errors = source.stats.snapshot("packages").errors;
            std::fs::write(&file, broken).unwrap();
            while source.stats.snapshot("packages").errors == errors {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        std::fs::remove_file(&file).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        write(&file, &[before]);
        source.stop().await;
        // Broken from the start, and then whole.
        std::fs::write(&file, "no JSON").unwrap();
        let mut source = Started::new(&file, None);
        tokio::time::sleep(Duration::from_millis(100)).await;
        write(&file, &[before]);
        assert_eq!(source.next().await.cursor, first.cursor);
        source.stop().await;
    }

    #[tokio::test]
    async fn a_row_with_no_name_or_time_stops_none_of_the_others() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("history.json");
        write(&file, &[[AT, "Before", ""]]);
        let mut source = Started::new(&file, None);
        source.next().await;
        let rows = json!({ "SPInstallHistoryDataType": [
            {"install_date": AT, "_name": "Before"},
            {"install_date": AT},
            {"install_date": null, "_name": "x"},
            {"install_date": AT, "_name": "Later", "install_version": null},
            {"install_date": AT, "_name": "Later", "install_version": ""},
        ]});
        std::fs::write(&file, rows.to_string()).unwrap();
        for _ in 0..2 {
            let sent = source.next().await;
            assert_eq!(package(&sent), "Later");
            assert!(sent.record.unwrap().event.get("Version").is_none());
        }
        let stats = source.stats.snapshot("packages");
        assert_eq!((stats.read, stats.errors > 0), (2, true));
        source.stop().await;
    }

    #[tokio::test]
    async fn a_stored_position_that_cant_be_read_is_told_with_the_new_one() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("history.json");
        write(&file, &[[AT, "Before", ""]]);
        let mut source = Started::new(&file, Some(Cursor(Bytes::from_static(b"t=12"))));
        let gap = source.next().await;
        let event = &gap.record.as_ref().unwrap().event;
        assert_eq!(event["reason"], "cursor_unreadable", "{event}");
        source.stop().await;
        // The position sent with it is a good one.
        write(&file, &[[AT, "Before", ""], [AT, "Later", ""]]);
        let mut source = Started::new(&file, Some(gap.cursor));
        assert_eq!(package(&source.next().await), "Later");
        source.stop().await;
    }

    #[tokio::test]
    async fn a_reader_that_never_ends_is_stopped_with_the_source() {
        let source = Started::with(&["/bin/sleep", "600"], Path::new("/none"), None);
        tokio::time::sleep(Duration::from_millis(100)).await;
        source.shutdown.cancel();
        let ended = tokio::time::timeout(Duration::from_secs(30), source.run).await;
        ended.expect("it still runs").unwrap().unwrap();
    }

    #[test]
    fn a_cursor_with_no_row_holds_a_position_and_another_sources_does_not() {
        let none = Known::default().encode();
        assert!(!none.is_forget());
        assert_eq!(Known::decode(&none).unwrap().0.len(), 0);
        for other in ["t=12", "rows=damaged", "rows=0123456789abcdef,0123"] {
            let other = Cursor(Bytes::from_static(other.as_bytes()));
            assert!(Known::decode(&other).is_none());
        }
        assert_eq!(read_up_to(&b"12345"[..], 5).unwrap(), b"12345");
        assert!(read_up_to(&b"123456"[..], 5).is_err());
    }
}
