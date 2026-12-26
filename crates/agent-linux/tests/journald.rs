// Project:   hyperi-agent
// File:      crates/agent-linux/tests/journald.rs
// Purpose:   The journald source against the host's own journal
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The journald source against the host's own journal. Outside CI a test skips, saying why, when
//! the host has no `journalctl` or `logger`, or the journal does not show this user the entry
//! written.

#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, SystemTime};

use agent_core::config::StartSection;
use agent_core::cursor::{Cursor, Cursors, StreamId};
use agent_core::record::{AgentInfo, Host, Record};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_linux::journald::{JournaldConfig, JournaldSource, MAX_ENTRY_BYTES};
use agent_linux::quiet::{Quiet, QuietSource};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::{CancellationToken, DropGuard};

fn tag_for(label: &str) -> String {
    format!("hyperi-agent-test-{}-{label}", std::process::id())
}

fn write_entry(tag: &str, message: &str) {
    let status = Command::new("logger").args(["-t", tag, message]).status();
    assert!(status.is_ok_and(|s| s.success()), "logger did not write");
}

/// An entry from a client that claims to be journald's "Suppressed N messages" notice.
fn write_forged_suppression(tag: &str) {
    let mut logger = Command::new("logger")
        .args(["--journald"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("logger starts");
    let fields = format!(
        "MESSAGE=Suppressed 99 messages from forged.service\nSYSLOG_IDENTIFIER={tag}\n\
         MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e\nN_DROPPED=99\n"
    );
    std::io::Write::write_all(
        &mut logger.stdin.take().expect("a stdin"),
        fields.as_bytes(),
    )
    .expect("logger takes the fields");
    assert!(
        logger.wait().is_ok_and(|s| s.success()),
        "logger --journald failed"
    );
}

/// The entries `journalctl` itself prints for `tag`.
fn visible(tag: &str) -> usize {
    Command::new("journalctl")
        .args(["-q", "--no-pager", "-o", "json"])
        .arg(format!("SYSLOG_IDENTIFIER={tag}"))
        .output()
        .map_or_default(|out| {
            out.stdout
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .count()
        })
}

/// Says why a test is skipped. In CI a skip is a failure, as a pass there means it was tested.
fn skip(label: &str, why: &str) -> bool {
    assert!(std::env::var_os("CI").is_none(), "{label}: {why}");
    eprintln!("skipping {label}: {why}");
    false
}

/// Whether this host can run the test: `journalctl` and `logger` exist and an entry written
/// shows in the journal for this user. Says why when not.
async fn usable(label: &str) -> bool {
    let works = |program: &str| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    };
    if !works("journalctl") || Command::new("logger").arg("--version").output().is_err() {
        return skip(label, "needs journalctl and logger on the path");
    }
    let probe = tag_for(&format!("probe-{label}"));
    write_entry(&probe, "probe");
    for _ in 0..100 {
        if visible(&probe) > 0 {
            return true;
        }
        sleep(Duration::from_millis(100)).await;
    }
    skip(
        label,
        "the journal does not show this user an entry it was just given",
    )
}

fn config(matches: &[String], start: StartSection) -> JournaldConfig {
    JournaldConfig {
        name: "journal".into(),
        matches: matches.to_vec(),
        start,
        program: "journalctl".into(),
        host: Host {
            id: None,
            name: "test-host".into(),
            os: "linux".into(),
            via: None,
        },
        agent: AgentInfo {
            version: "0".into(),
            id: "test".into(),
        },
    }
}

fn tag_match(tag: &str) -> Vec<String> {
    vec![format!("SYSLOG_IDENTIFIER={tag}")]
}

struct Running {
    out: mpsc::Receiver<Envelope>,
    shutdown: CancellationToken,
    handle: JoinHandle<Result<(), SourceError>>,
    /// A failed assertion drops this, which stops the source: the runtime waits for it.
    _stop_on_drop: DropGuard,
}

fn start(config: JournaldConfig, cursors: Cursors) -> Running {
    start_source(&JournaldSource::try_new(config).unwrap(), cursors)
}

fn start_source(source: &dyn Source, cursors: Cursors) -> Running {
    let (out, receiver) = mpsc::channel(64);
    let shutdown = CancellationToken::new();
    let handle = source.spawn(SourceCtx {
        cursors,
        stored: agent_core::cursor::StoredCursors::default(),
        out,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });
    Running {
        out: receiver,
        _stop_on_drop: shutdown.clone().drop_guard(),
        shutdown,
        handle,
    }
}

impl Running {
    async fn next(&mut self) -> Envelope {
        timeout(Duration::from_secs(20), self.out.recv())
            .await
            .expect("an envelope within 20 seconds")
            .expect("the source is still running")
    }

    async fn next_record(&mut self) -> (Record, Cursor) {
        let envelope = self.next().await;
        (
            envelope.record.expect("an entry, not a marker"),
            envelope.cursor,
        )
    }

    /// The next entry's message, whatever positions come before it.
    async fn entry(&mut self) -> String {
        loop {
            if let Some(record) = self.next().await.record {
                return message(&record).to_owned();
            }
        }
    }

    /// Nothing more arrives for a moment.
    async fn quiet(&mut self) {
        sleep(Duration::from_millis(600)).await;
        let extra = self.out.try_recv();
        assert!(extra.is_err(), "unexpected envelope: {extra:?}");
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let ended = timeout(Duration::from_secs(10), self.handle)
            .await
            .expect("the source stops within 10 seconds")
            .unwrap();
        assert!(ended.is_ok(), "{ended:?}");
    }
}

fn message(record: &Record) -> &str {
    record.event["MESSAGE"].as_str().unwrap_or_default()
}

/// The journalctl a source started for `tag` is gone. Skipped where `pgrep` is missing.
fn no_child_left(tag: &str) {
    let Ok(out) = Command::new("pgrep")
        .args(["-f", &format!("SYSLOG_IDENTIFIER={tag}")])
        .output()
    else {
        return;
    };
    assert!(
        out.stdout.is_empty(),
        "journalctl still running: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn entries_written_after_the_start_arrive_with_their_fields_and_time() {
    if !usable("fields").await {
        return;
    }
    let tag = tag_for("fields");
    let mut running = start(config(&tag_match(&tag), StartSection::Now), Cursors::new());

    let marker = running.next().await;
    assert!(
        marker.record.is_none(),
        "the first envelope fixes the start"
    );
    assert!(!marker.cursor.is_forget());

    write_entry(&tag, "first");
    write_entry(&tag, "second");
    let (first, cursor) = running.next_record().await;
    let (second, _) = running.next_record().await;

    assert_eq!((message(&first), message(&second)), ("first", "second"));
    assert_ne!(first.id, second.id);
    assert_eq!(first.event["SYSLOG_IDENTIFIER"], tag.as_str());
    for field in ["PRIORITY", "_PID", "_HOSTNAME", "__CURSOR"] {
        assert!(
            first.event.get(field).is_some(),
            "no {field}: {}",
            first.event
        );
    }
    assert_eq!(
        cursor.0,
        Bytes::copy_from_slice(first.event["__CURSOR"].as_str().unwrap().as_bytes())
    );
    let age = time::OffsetDateTime::now_utc() - first.time.expect("a time from the journal");
    assert!(age.whole_seconds().abs() < 120, "time is {age} off");
    assert_eq!(&*first.stamp.source.kind, "journald");
    running.stop().await;
    no_child_left(&tag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_restart_resumes_after_the_stored_cursor_without_a_repeat() {
    if !usable("resume").await {
        return;
    }
    let tag = tag_for("resume");
    let mut running = start(config(&tag_match(&tag), StartSection::Now), Cursors::new());
    let stream = running.next().await.stream;
    write_entry(&tag, "one");
    write_entry(&tag, "two");
    let (one, after_one) = running.next_record().await;
    let (two, _) = running.next_record().await;
    running.stop().await;
    assert_eq!((message(&one), message(&two)), ("one", "two"));

    let stored = Cursors::from([(stream, after_one)]);
    let mut resumed = start(config(&tag_match(&tag), StartSection::Now), stored);
    let (again, _) = resumed.next_record().await;
    assert_eq!(
        message(&again),
        "two",
        "entry one was sent before the cursor"
    );
    assert_eq!(again.id, two.id, "a replayed entry keeps its id");
    write_entry(&tag, "three");
    let (three, _) = resumed.next_record().await;
    assert_eq!(message(&three), "three");
    resumed.quiet().await;
    resumed.stop().await;
    no_child_left(&tag);
}

/// Prints entries 2 and 3 of an earlier boot and 4 of this one as `journalctl` does on systemd
/// 252: `-f` prints the current boot alone, and `--after-cursor` skips two entries that fit the
/// matches. Entry 1 fits no match, so only the check that the journal holds a cursor prints it,
/// and a run that asks for the last entry `--until` a time, which it writes down unless a file
/// beside it says to fail.
const STUB: &str = r#"#!/bin/sh
at=0 skip=0 first=2 check=
for arg; do
    case $arg in
        --version) exit 0 ;;
        -f) first=4 ;;
        1) check=1 ;;
        --cursor=*) at=${arg##*=} ;;
        --after-cursor=*) at=${arg##*=} skip=2 ;;
        --until=*) [ -e "$0.fails" ] && exit 1; at=1; echo "${arg#*@}" >"$0.until" ;;
    esac
done
if [ -n "$check" ]; then
    echo "{\"__CURSOR\":\"s=a;i=$at\"}"
    exit 0
fi
for n in 2 3 4; do
    [ "$n" -ge "$first" ] && [ "$n" -ge "$at" ] || continue
    if [ "$skip" -gt 0 ]; then
        skip=$((skip - 1))
        continue
    fi
    echo "{\"__CURSOR\":\"s=a;i=$n\",\"MESSAGE\":\"$n\"}"
done
[ "$first" = 2 ] && exit 0
[ -e "$0.feed" ] && exec tail -n +1 -f "$0.feed"
exec sleep 600
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_of_an_earlier_boot_are_read_once_each_from_wherever_the_cursor_stands() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("journalctl");
    std::fs::write(&program, STUB).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    for (stored, wanted) in [
        ("oldest", vec!["2", "3", "4"]),
        ("s=a;i=1", vec!["2", "3", "4"]),
        ("s=a;i=2", vec!["3", "4"]),
        ("s=a;i=3", vec!["4"]),
    ] {
        let mut config = config(&["A=1".to_owned()], StartSection::Now);
        config.program = program.clone().into();
        let cursors = Cursors::from([(
            StreamId("journald:journal".into()),
            Cursor(Bytes::copy_from_slice(stored.as_bytes())),
        )]);
        let mut running = start(config, cursors);
        let mut got = Vec::new();
        for _ in &wanted {
            got.push(message(&running.next_record().await.0).to_owned());
        }
        assert_eq!(got, wanted, "resumed from {stored}");
        running.quiet().await;
        running.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_cursor_from_an_earlier_boot_resumes_in_that_boot() {
    let held = Command::new("journalctl")
        .args(["-q", "--no-pager", "-o", "json", "-b", "-1", "-n", "5"])
        .output()
        .map_or_default(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let cursors: Vec<String> = held
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|entry| Some(entry["__CURSOR"].as_str()?.to_owned()))
        .collect();
    let Some((first, after)) = cursors.split_first() else {
        eprintln!("skipping an earlier boot: the journal holds none this account can read");
        return;
    };
    let stored = Cursors::from([(
        StreamId("journald:journal".into()),
        Cursor(Bytes::copy_from_slice(first.as_bytes())),
    )]);
    let mut resumed = start(config(&[], StartSection::Now), stored);
    for cursor in after {
        let (record, _) = resumed.next_record().await;
        assert_eq!(record.event["__CURSOR"], cursor.as_str());
    }
    resumed.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_cursor_the_journal_does_not_hold_sends_a_gap_and_reads_from_the_oldest_entry() {
    if !usable("gap").await {
        return;
    }
    let tag = tag_for("gap");
    let mut running = start(config(&tag_match(&tag), StartSection::Now), Cursors::new());
    let stream = running.next().await.stream;
    write_entry(&tag, "kept");
    assert_eq!(message(&running.next_record().await.0), "kept");
    running.stop().await;

    let vacuumed =
        "s=00000000000000000000000000000001;i=1;b=00000000000000000000000000000001;m=1;t=1;x=1";
    let mut gap_ids = Vec::new();
    for lost in [vacuumed, "garbage"] {
        let stored = Cursors::from([(
            stream.clone(),
            Cursor(Bytes::copy_from_slice(lost.as_bytes())),
        )]);
        let mut resumed = start(config(&tag_match(&tag), StartSection::Now), stored);
        let gap = resumed.next().await;
        let record = gap.record.expect("a gap record");
        assert_eq!(record.event["gap"], true);
        assert_eq!(record.event["reason"], "cursor_missing");
        assert_eq!(record.event["lost_after_cursor"], lost);
        assert_eq!(gap.cursor.0.as_ref(), b"oldest");
        gap_ids.push(record.id);

        let (oldest, _) = resumed.next_record().await;
        assert_eq!(
            message(&oldest),
            "kept",
            "reading starts at the oldest entry"
        );
        resumed.stop().await;
    }
    assert_ne!(
        gap_ids[0], gap_ids[1],
        "a different lost cursor is a different gap"
    );
    no_child_left(&tag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn start_oldest_marks_the_start_and_reads_what_the_journal_already_holds() {
    if !usable("oldest").await {
        return;
    }
    let tag = tag_for("oldest");
    write_entry(&tag, "before");
    let mut running = start(
        config(&tag_match(&tag), StartSection::Oldest),
        Cursors::new(),
    );
    let marker = running.next().await;
    assert!(marker.record.is_none());
    assert_eq!(marker.cursor.0.as_ref(), b"oldest");
    assert_eq!(message(&running.next_record().await.0), "before");
    running.stop().await;
    no_child_left(&tag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn matches_are_or_ed_across_fields() {
    if !usable("or").await {
        return;
    }
    let (wanted_tag, other_tag, third_tag) = (tag_for("or-a"), tag_for("or-b"), tag_for("or-c"));
    let by_message = format!("hyperi-agent-test-message-{}", std::process::id());
    let matches = vec![
        format!("SYSLOG_IDENTIFIER={wanted_tag}"),
        format!("MESSAGE={by_message}"),
    ];
    let mut running = start(config(&matches, StartSection::Now), Cursors::new());
    running.next().await;

    write_entry(&third_tag, "not wanted");
    write_entry(&wanted_tag, "by identifier");
    write_entry(&other_tag, &by_message);
    let mut got = vec![
        message(&running.next_record().await.0).to_owned(),
        message(&running.next_record().await.0).to_owned(),
    ];
    got.sort();
    assert_eq!(got, ["by identifier".to_owned(), by_message]);
    running.quiet().await;
    running.stop().await;
    no_child_left(&wanted_tag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_tiny_channel_slows_the_source_without_losing_or_reordering_entries() {
    if !usable("backpressure").await {
        return;
    }
    let tag = tag_for("backpressure");
    let source = JournaldSource::try_new(config(&tag_match(&tag), StartSection::Oldest)).unwrap();
    let total = 40;
    for n in 0..total {
        write_entry(&tag, &format!("entry {n}"));
    }
    // Under a full test run the journal can lag well behind `logger`, so it must show every
    // entry before the source is judged.
    for _ in 0..1200 {
        if visible(&tag) >= total {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    let shown = visible(&tag);
    assert_eq!(
        shown, total,
        "the journal showed {shown} of {total} entries after 120 s"
    );

    let (out, mut receiver) = mpsc::channel(2);
    let shutdown = CancellationToken::new();
    let _stop_on_drop = shutdown.clone().drop_guard();
    let handle = source.spawn(SourceCtx {
        cursors: Cursors::new(),
        stored: agent_core::cursor::StoredCursors::default(),
        out,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });
    sleep(Duration::from_millis(500)).await;
    let mut seen = Vec::new();
    while seen.len() < total {
        let envelope = timeout(Duration::from_secs(20), receiver.recv())
            .await
            .expect("an envelope within 20 seconds")
            .expect("the source is still running");
        if let Some(record) = envelope.record {
            seen.push(message(&record).to_owned());
        }
    }
    let wanted: Vec<String> = Vec::from_fn(total, |n| format!("entry {n}"));
    assert_eq!(seen, wanted, "in order, none lost, none repeated");
    shutdown.cancel();
    assert!(timeout(Duration::from_secs(10), handle).await.is_ok());
    no_child_left(&tag);
}

#[test]
fn the_stream_is_one_per_source_name() {
    let Ok(source) = JournaldSource::try_new(config(&[], StartSection::Now)) else {
        skip("the_stream_is_one_per_source_name", "no journalctl");
        return;
    };
    assert!(source.owns(&StreamId("journald:journal".into())));
    assert!(!source.owns(&StreamId("journald:other".into())));
    assert!(!source.owns(&StreamId("file:journal:1".into())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_client_that_writes_journalds_suppression_notice_is_an_entry_and_no_gap() {
    if !usable("forged").await {
        return;
    }
    let tag = tag_for("forged");
    let mut running = start(config(&tag_match(&tag), StartSection::Now), Cursors::new());
    running.next().await;

    write_forged_suppression(&tag);
    let (forged, _) = running.next_record().await;
    assert_eq!(
        forged.event["MESSAGE_ID"],
        "a596d6fe7bfa4994828e72309e95d61e"
    );
    assert_ne!(
        forged.event["_TRANSPORT"], "driver",
        "the journal marks a client's entry as its own transport"
    );
    assert!(forged.event.get("gap").is_none(), "{}", forged.event);
    running.quiet().await;
    running.stop().await;
    no_child_left(&tag);
}

/// A quiet source over [`STUB`], for a log file with one line written now.
struct QuietRig {
    dir: tempfile::TempDir,
    file: std::path::PathBuf,
}

impl QuietRig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("journalctl");
        std::fs::write(&program, STUB).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("journalctl.feed"), "").unwrap();
        let file = dir.path().join("auth.log");
        std::fs::write(&file, "a line\n").unwrap();
        Self { dir, file }
    }

    /// Started with a position stored for the stream `journald:journal<suffix>`.
    fn start(&self, stored: &[(&str, &'static str)]) -> Running {
        let mut config = config(&["A=1".to_owned()], StartSection::Now);
        config.program = self.dir.path().join("journalctl").into();
        let quiet = Quiet {
            file: self.file.clone(),
            after: Duration::from_hours(1),
            check: Duration::from_millis(50),
        };
        let source = QuietSource::new(JournaldSource::try_new(config).unwrap(), quiet);
        let stored = stored.iter().map(|(suffix, at)| {
            let stream = StreamId(format!("journald:journal{suffix}"));
            (stream, Cursor(Bytes::from_static(at.as_bytes())))
        });
        start_source(&source, stored.collect())
    }

    /// Sets the file's last write, and gives it since the epoch.
    fn written(&self, ago: Duration) -> Duration {
        let at = SystemTime::now() - ago;
        let open = std::fs::File::options().write(true).open(&self.file);
        open.unwrap().set_modified(at).unwrap();
        at.duration_since(SystemTime::UNIX_EPOCH).unwrap()
    }

    /// The time the last lookup asked the journal for, since the epoch.
    fn asked(&self) -> Duration {
        let text = std::fs::read_to_string(self.dir.path().join("journalctl.until")).unwrap();
        let (secs, micros) = text.trim().split_once('.').unwrap();
        Duration::from_secs(secs.parse().unwrap()) + Duration::from_micros(micros.parse().unwrap())
    }

    /// Adds an entry to the journal the reader follows.
    fn logged(&self, n: u8, at: Duration) {
        use std::io::Write as _;

        let feed = self.dir.path().join("journalctl.feed");
        let mut feed = std::fs::File::options().append(true).open(feed).unwrap();
        let at = at.as_micros();
        writeln!(
            feed,
            "{{\"__CURSOR\":\"s=a;i={n}\",\"MESSAGE\":\"{n}\",\"__REALTIME_TIMESTAMP\":\"{at}\"}}"
        )
        .unwrap();
    }
}

/// The position `running` sends next, as its stream's suffix and cursor.
async fn position(running: &mut Running) -> (String, Cursor) {
    let marker = running.next().await;
    assert!(marker.record.is_none(), "{marker:?}");
    let suffix = marker.stream.0.strip_prefix("journald:journal").unwrap();
    (suffix.to_owned(), marker.cursor)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_journal_stands_in_from_a_files_last_line_until_what_the_file_missed_is_sent() {
    let minute = Duration::from_mins(1);
    let rig = QuietRig::new();
    let mut running = rig.start(&[]);
    let cursor = |at: &'static str| Cursor(Bytes::from_static(at.as_bytes()));
    let behind = ("/behind".to_owned(), cursor("s=a;i=1"));
    assert_eq!(position(&mut running).await, behind);
    running.quiet().await;

    let last_line = rig.written(120 * minute);
    assert_eq!(position(&mut running).await, behind);
    assert!((rig.asked() + minute).abs_diff(last_line) < Duration::from_millis(1));
    let reading = (String::new(), cursor("s=a;i=1"));
    assert_eq!(position(&mut running).await, reading);
    for n in ["2", "3", "4"] {
        assert_eq!(running.entry().await, n);
    }

    // The daemon is back, with entries of the time it was gone still to send.
    let back = rig.written(Duration::ZERO);
    sleep(Duration::from_millis(300)).await;
    rig.logged(5, back.checked_sub(minute).unwrap());
    assert_eq!(running.entry().await, "5");
    running.quiet().await;
    rig.logged(6, back + minute);
    assert_eq!(running.entry().await, "6");
    let behind = ("/behind".to_owned(), cursor("s=a;i=6"));
    assert_eq!(position(&mut running).await, behind);
    let (stream, read) = position(&mut running).await;
    assert!(stream.is_empty() && read.is_forget(), "{stream} {read:?}");
    rig.logged(7, back + 2 * minute);
    running.quiet().await;
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_goes_on_with_what_the_journal_was_being_read_for() {
    let later = |minutes: u64| {
        let at = SystemTime::now() + Duration::from_mins(minutes);
        at.duration_since(SystemTime::UNIX_EPOCH).unwrap()
    };
    for file_is in ["written", "quiet", "gone", "emptied"] {
        let rig = QuietRig::new();
        match file_is {
            "quiet" => _ = rig.written(Duration::from_hours(2)),
            "gone" => std::fs::remove_file(&rig.file).unwrap(),
            "emptied" => std::fs::write(&rig.file, "").unwrap(),
            _ => {}
        }
        let mut running = rig.start(&[("", "s=a;i=3"), ("/behind", "s=a;i=1")]);
        assert_eq!(running.entry().await, "4", "{file_is}");
        running.quiet().await;
        rig.logged(5, later(1));
        assert_eq!(running.entry().await, "5", "{file_is}");
        if file_is == "written" {
            assert_eq!(position(&mut running).await.0, "/behind");
            assert!(position(&mut running).await.1.is_forget());
        } else {
            running.quiet().await;
            rig.logged(6, later(2));
            assert_eq!(running.entry().await, "6", "{file_is}");
        }
        running.stop().await;
    }

    // An entry too long to read is a gap of this moment, and ends nothing.
    let rig = QuietRig::new();
    let back = rig.written(Duration::ZERO);
    let long = format!("{{\"MESSAGE\":\"{}\"}}\n", "x".repeat(MAX_ENTRY_BYTES));
    std::fs::write(rig.dir.path().join("journalctl.feed"), long).unwrap();
    rig.logged(5, back.checked_sub(Duration::from_mins(1)).unwrap());
    let mut running = rig.start(&[("", "s=a;i=3"), ("/behind", "s=a;i=1")]);
    assert_eq!(running.entry().await, "4");
    let gap = running.next_record().await.0;
    assert_eq!(gap.event["reason"], "entry_too_long");
    assert_eq!(running.entry().await, "5");
    running.stop().await;

    // With no reading under way, the position follows the file's last line, however old.
    let rig = QuietRig::new();
    let last_line = rig.written(Duration::from_hours(50));
    let mut running = rig.start(&[("/behind", "s=a;i=4")]);
    assert_eq!(running.entry().await, "2");
    assert!((rig.asked() + Duration::from_mins(1)).abs_diff(last_line) < Duration::from_millis(1));
    running.stop().await;

    // The stored position does when the journal can't say where the last line is.
    let rig = QuietRig::new();
    rig.written(Duration::from_hours(2));
    std::fs::write(rig.dir.path().join("journalctl.fails"), "").unwrap();
    let mut running = rig.start(&[("/behind", "s=a;i=3")]);
    assert_eq!(running.entry().await, "4");
    running.stop().await;

    // 0.3.11 left a position with none behind it. It counts only while the file is still quiet.
    let rig = QuietRig::new();
    let mut running = rig.start(&[("", "s=a;i=1")]);
    assert!(position(&mut running).await.1.is_forget());
    assert_eq!(position(&mut running).await.0, "/behind");
    running.quiet().await;
    running.stop().await;
    rig.written(Duration::from_hours(2));
    let mut running = rig.start(&[("", "s=a;i=3")]);
    assert_eq!(running.entry().await, "4");
    running.stop().await;

    // A file already quiet when it is first seen is history, and so is the journal before then.
    let rig = QuietRig::new();
    rig.written(Duration::from_hours(5000));
    let before = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let mut running = rig.start(&[]);
    assert_eq!(running.entry().await, "2");
    assert!(rig.asked() + Duration::from_millis(1) > before.unwrap());
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_no_journalctl_reads_its_log_file_and_only_a_quiet_one_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("auth.log");
    std::fs::write(&file, "a line\n").unwrap();
    for (after, ends) in [(Duration::from_hours(1), false), (Duration::ZERO, true)] {
        let mut config = config(&["A=1".to_owned()], StartSection::Now);
        config.program = "journalctl-not-installed".into();
        let quiet = Quiet {
            file: file.clone(),
            after,
            check: Duration::from_millis(50),
        };
        let source = QuietSource::new(JournaldSource::unchecked(config), quiet);
        let mut running = start_source(&source, Cursors::new());
        if ends {
            let ended = timeout(Duration::from_secs(20), running.handle).await;
            let error = ended.unwrap().unwrap().unwrap_err().to_string();
            assert!(error.contains("journalctl-not-installed"), "{error}");
        } else {
            running.quiet().await;
            running.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn the_hosts_own_journal_is_read_from_just_before_a_quiet_files_last_line() {
    if !usable("quiet").await {
        return;
    }
    let tag = tag_for("quiet");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("auth.log");
    std::fs::write(&file, "a line\n").unwrap();
    write_entry(&tag, "since");
    // The file's last line is one minute ahead, so the position is now less the overlap of one.
    let quiet = Quiet {
        file: file.clone(),
        after: Duration::from_hours(1),
        check: Duration::from_millis(50),
    };
    let source = QuietSource::new(
        JournaldSource::try_new(config(&tag_match(&tag), StartSection::Now)).unwrap(),
        quiet,
    );
    let mut running = start_source(&source, Cursors::new());
    let marker = running.next().await;
    assert!(marker.record.is_none());
    assert!(marker.cursor.0.starts_with(b"s="), "a real entry's cursor");
    let open = std::fs::File::options().write(true).open(&file).unwrap();
    open.set_modified(SystemTime::now() - Duration::from_hours(2))
        .unwrap();
    assert_eq!(running.entry().await, "since");
    running.stop().await;
    no_child_left(&tag);
}
