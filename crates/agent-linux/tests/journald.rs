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
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agent_core::config::StartSection;
use agent_core::cursor::{Cursor, Cursors, StoredCursors, StreamId};
use agent_core::record::{AgentInfo, Host, Record};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::unit_journals::{Entries, UnitJournal, UnitJournals};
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
        takes_over: Vec::new(),
        dataset: None,
        unit_journals: None,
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
    start_beside(source, cursors, Cursors::new())
}

/// Started with `cursors` of its own, beside the positions `stored` for other sources.
fn start_beside(source: &dyn Source, cursors: Cursors, stored: Cursors) -> Running {
    let (out, receiver) = mpsc::channel(64);
    let shutdown = CancellationToken::new();
    let handle = source.spawn(SourceCtx {
        cursors,
        stored: StoredCursors::shared(Arc::new(Mutex::new(stored))),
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
        let waiting = matches!(extra, Err(mpsc::error::TryRecvError::Empty));
        assert!(waiting, "not running with nothing to send: {extra:?}");
    }

    async fn stop(mut self) {
        self.shutdown.cancel();
        // A source held at a full channel would not see it.
        self.out.close();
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
at=0 skip=0 first=2 check= named=
for arg; do
    case $arg in
        --version) exit 0 ;;
        -f) first=4 ;;
        1) check=1 ;;
        --cursor=*) at=${arg##*=} named=${arg#*=} ;;
        --after-cursor=*) at=${arg##*=} skip=2 ;;
        --until=*)
            [ -e "$0.fails" ] && exit 1
            at=1 until=${arg#*@}
            echo "$until" >"$0.until"
            [ -e "$0.times" ] && named="s=a;t=$(printf %x "${until%.*}${until#*.}");i=1"
            ;;
    esac
done
if [ -n "$check" ]; then
    echo "{\"__CURSOR\":\"${named:-s=a;i=$at}\"}"
    exit 0
fi
for n in 2 3 4; do
    [ "$n" -ge "$first" ] && [ "$n" -ge "$at" ] || continue
    if [ "$skip" -gt 0 ]; then
        skip=$((skip - 1))
        continue
    fi
    cursor="s=a;i=$n"
    [ "$n" = "$at" ] && cursor=${named:-$cursor}
    echo "{\"__CURSOR\":\"$cursor\",\"MESSAGE\":\"$n\"}"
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

/// The start of a `journalctl` whose newest entry is 3. It says which of its three uses this is:
/// a look for the stored entry, a read of those held or a wait for each new one. `long` prints an
/// entry longer than the source reads.
const SCRIPTED: &str = r#"#!/bin/sh
use=held
for arg; do
    case $arg in
        --version) exit 0 ;;
        --show-cursor) echo '-- cursor: s=a;i=3'; exit 0 ;;
        1) use=check ;;
        -f) use=follow ;;
    esac
done
entry() {
    echo "{\"__CURSOR\":\"s=a;i=$1\",\"MESSAGE\":\"$1\"}"
}
long() {
    printf '{"__CURSOR":"s=a;i=%s","MESSAGE":"' "$1"
    head -c 4200000 /dev/zero | tr '\0' x
    echo '"}'
}
"#;

/// What `journalctl` does in each use, and what comes of it.
struct Scripted {
    case: &'static str,
    stored: Option<&'static str>,
    check: &'static str,
    held: &'static str,
    follow: &'static str,
    /// Each envelope: `at <cursor>` for a position, `gap <reason>`, or an entry's message.
    sent: &'static [&'static str],
    /// How the source fails, if it does.
    fails: Option<&'static str>,
}

const NOTHING: &str = ":";
const WAITS: &str = "exec sleep 600";

const SCRIPTS: [Scripted; 10] = [
    Scripted {
        case: "start: now begins at the newest entry and leaves it out",
        stored: None,
        check: NOTHING,
        held: r#"case "$*" in *"--cursor=s=a;i=3"*) entry 3; entry 4 ;; *) entry 1 ;; esac"#,
        follow: WAITS,
        sent: &["at s=a;i=3", "4"],
        fails: None,
    },
    Scripted {
        case: "the journal prints the nearest entry to one it no longer holds",
        stored: Some("s=a;i=1"),
        check: "entry 2",
        held: "entry 2",
        follow: WAITS,
        sent: &["gap cursor_missing", "2"],
        fails: None,
    },
    Scripted {
        case: "journalctl can't go to the stored cursor",
        stored: Some("s=a;i=1"),
        check: "echo 'Failed to seek to cursor: Invalid argument' >&2; exit 1",
        held: "entry 2",
        follow: WAITS,
        sent: &["gap cursor_missing", "2"],
        fails: None,
    },
    Scripted {
        case: "a journal that can't be opened is no lost cursor",
        stored: Some("s=a;i=1"),
        check: "echo 'No journal files were opened due to insufficient permissions.' >&2; exit 1",
        held: "entry 2",
        follow: WAITS,
        sent: &[],
        fails: Some("insufficient permissions"),
    },
    Scripted {
        case: "a check of the stored entry that never ends stops with the source",
        stored: Some("s=a;i=1"),
        check: WAITS,
        held: "entry 2",
        follow: WAITS,
        sent: &[],
        fails: None,
    },
    Scripted {
        case: "journalctl fails after an entry",
        stored: Some("oldest"),
        check: NOTHING,
        held: "entry 1; exit 3",
        follow: WAITS,
        sent: &["1"],
        fails: Some("journalctl ended with"),
    },
    Scripted {
        case: "journalctl stops waiting for new entries",
        stored: Some("oldest"),
        check: NOTHING,
        held: "entry 1",
        follow: "exit 0",
        sent: &["1"],
        fails: Some("journalctl ended with"),
    },
    Scripted {
        case: "each entry that is too long is a gap",
        stored: Some("oldest"),
        check: NOTHING,
        held: "long 1; entry 2",
        follow: "entry 2; long 3; entry 4; exec sleep 600",
        sent: &["gap entry_too_long", "2", "gap entry_too_long", "4"],
        fails: None,
    },
    Scripted {
        case: "an entry that is too long and printed twice is one gap",
        stored: Some("oldest"),
        check: NOTHING,
        held: "entry 1; long 2",
        follow: "entry 1; long 2; entry 3; exec sleep 600",
        sent: &["1", "gap entry_too_long", "3"],
        fails: None,
    },
    Scripted {
        case: "journald's own notice of missed kernel messages",
        stored: Some("oldest"),
        check: NOTHING,
        held: r#"echo '{"__CURSOR":"s=a;i=1","_TRANSPORT":"driver","MESSAGE_ID":"e9bf28e6e834481bb6f48f548ad13606","MESSAGE":"Missed 5 kernel messages"}'"#,
        follow: WAITS,
        sent: &["gap kernel_messages_missed", "Missed 5 kernel messages"],
        fails: None,
    },
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_cursor_a_failing_journalctl_and_a_long_entry_each_show_in_what_is_sent() {
    for script in &SCRIPTS {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("journalctl");
        let text = format!(
            "{SCRIPTED}case $use in\ncheck) {} ;;\nheld) {} ;;\nfollow) {} ;;\nesac\n",
            script.check, script.held, script.follow
        );
        std::fs::write(&program, text).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = config(&["A=1".to_owned()], StartSection::Now);
        config.program = program.into();
        let cursors = script.stored.map(|stored| {
            let cursor = Cursor(Bytes::from_static(stored.as_bytes()));
            (StreamId("journald:journal".into()), cursor)
        });
        let mut running = start(config, cursors.into_iter().collect());
        let mut sent = Vec::new();
        for _ in script.sent {
            let envelope = running.next().await;
            sent.push(match &envelope.record {
                None => format!("at {}", String::from_utf8_lossy(&envelope.cursor.0)),
                Some(record) => record.event["reason"].as_str().map_or_else(
                    || message(record).to_owned(),
                    |reason| format!("gap {reason}"),
                ),
            });
        }
        assert_eq!(sent, script.sent, "{}", script.case);
        let Some(why) = script.fails else {
            running.quiet().await;
            running.stop().await;
            continue;
        };
        let ended = timeout(Duration::from_secs(20), running.handle).await;
        let error = ended.expect("the source ends").unwrap().unwrap_err();
        assert!(error.message.contains(why), "{}: {error}", script.case);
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
        stored: StoredCursors::default(),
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

/// The systemd unit the entries of `tag` are of, as the journal has it.
fn unit_of(tag: &str) -> Option<String> {
    let out = Command::new("journalctl")
        .args(["-q", "--no-pager", "-o", "json", "-n", "1"])
        .arg(format!("SYSLOG_IDENTIFIER={tag}"))
        .output()
        .ok()?;
    let entry: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    entry["_SYSTEMD_UNIT"].as_str().map(str::to_owned)
}

/// One writer throughout, as journald gives no unit to an entry whose writer has gone.
struct Writer {
    logger: std::process::Child,
    lines: std::process::ChildStdin,
    unit: String,
}

impl Writer {
    /// None where this process is in no systemd unit.
    async fn start(tag: &str) -> Option<Self> {
        let mut logger = Command::new("logger")
            .args(["-t", tag])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("logger starts");
        let lines = logger.stdin.take().expect("a stdin");
        let mut writer = Self {
            logger,
            lines,
            unit: String::new(),
        };
        writer.write("probe");
        for _ in 0..50 {
            sleep(Duration::from_millis(100)).await;
            if let Some(unit) = unit_of(tag) {
                writer.unit = unit;
                return Some(writer);
            }
        }
        writer.stop();
        None
    }

    fn write(&mut self, message: &str) {
        std::io::Write::write_all(&mut self.lines, format!("{message}\n").as_bytes())
            .expect("logger takes a line");
    }

    /// The writer's unit as a discovered service.
    fn service(&self) -> UnitJournal {
        UnitJournal {
            name: "web-journal".into(),
            units: vec![self.unit.clone()],
            dataset: None,
            entries: Entries::Filtered(None),
        }
    }

    fn stop(mut self) {
        drop(self.lines);
        self.logger.wait().expect("logger ends");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn an_entry_logged_while_the_first_look_is_late_is_read_once_it_ends() {
    if !usable("late").await {
        return;
    }
    let tag = tag_for("late");
    let Some(mut writer) = Writer::start(&tag).await else {
        skip("late", "this process is in no systemd unit");
        return;
    };
    let journals = UnitJournals::default();
    // No entry fits the level, so the service's alone arrive.
    let mut whole = config(&["MESSAGE=none".to_owned()], StartSection::Now);
    whole.unit_journals = Some(journals.clone());
    let mut running = start(whole, Cursors::new());
    let marker = running.next().await;
    assert!(marker.record.is_none(), "the start");
    writer.write("early");
    // The source waits 30 seconds for a look.
    sleep(Duration::from_secs(32)).await;
    journals.set(vec!["found".into()], || vec![writer.service()]);
    let back = running.next().await;
    assert!(back.record.is_none(), "the position it goes back to");
    assert_eq!(back.cursor, marker.cursor);
    loop {
        let (record, _) = running.next_record().await;
        if record.event["SYSLOG_IDENTIFIER"] == *tag {
            assert_eq!(message(&record), "early");
            break;
        }
    }
    running.stop().await;
    writer.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a journal this account can read: run with --run-ignored on a systemd host"]
async fn a_services_entries_come_once_through_the_reader_of_the_whole_journal() {
    if !usable("services").await {
        return;
    }
    let tag = tag_for("services");
    let Some(mut writer) = Writer::start(&tag).await else {
        skip("services", "this process is in no systemd unit");
        return;
    };
    let journals = UnitJournals::default();
    // No other program's entry fits, as one would move the position past a line below.
    let level = ["three", "four"].map(|message| format!("MESSAGE={message}"));
    let mut whole = config(&level, StartSection::Now);
    whole.unit_journals = Some(journals.clone());
    let mut running = start(whole, Cursors::new());
    let marker = running.next().await;
    assert!(marker.record.is_none(), "the start, before any look ends");
    journals.set(Vec::new(), Vec::new);

    // Left out by the whole journal's matches, and written before the service is found.
    writer.write("one");
    journals.set(vec!["found".into()], || vec![writer.service()]);
    writer.write("two");
    let mut got = Vec::new();
    let mut take = async |last: &str| {
        loop {
            let (record, _) = running.next_record().await;
            if record.event["SYSLOG_IDENTIFIER"] == *tag {
                let name = record.stamp.source.name.clone();
                got.push((message(&record).to_owned(), name));
                if message(&record) == last {
                    return;
                }
            }
        }
    };
    take("two").await;
    // This one fits the whole journal's matches and the unit.
    writer.write("three");
    take("three").await;
    journals.set(vec!["gone".into()], Vec::new);
    writer.write("four");
    take("four").await;
    let got: Vec<(&str, &str)> = got.iter().map(|(m, n)| (&**m, &**n)).collect();
    // "four" is the service's where its journalctl reads it before the change ends that one.
    assert_eq!(
        got[..3],
        ["one", "two", "three"].map(|m| (m, "web-journal"))
    );
    assert_eq!(
        (got.len(), got[3].0),
        (4, "four"),
        "each entry once: {got:?}"
    );
    running.stop().await;
    writer.stop();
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

/// The streams of the journald sources `names`.
fn streams(names: &[&str]) -> Vec<StreamId> {
    let stream = |name| StreamId(format!("journald:{name}"));
    names.iter().map(stream).collect()
}

/// The position `at` stored for the journald stream `name`.
fn at_position(name: &str, at: &'static str) -> (StreamId, Cursor) {
    (
        streams(&[name]).remove(0),
        Cursor(Bytes::from_static(at.as_bytes())),
    )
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
        let stored = stored
            .iter()
            .map(|(suffix, at)| at_position(&format!("journal{suffix}"), at));
        start_source(&self.source(self.file.clone()), stored.collect())
    }

    /// The source that stands in for `file`.
    fn source(&self, file: std::path::PathBuf) -> QuietSource {
        let mut config = config(&["A=1".to_owned()], StartSection::Now);
        config.program = self.dir.path().join("journalctl").into();
        let quiet = Quiet {
            file,
            after: Duration::from_hours(1),
            check: Duration::from_millis(50),
        };
        QuietSource::new(JournaldSource::try_new(config).unwrap(), quiet)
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
    assert!(
        stream.is_empty() && read.0 == b"resting"[..],
        "{stream} {read:?}"
    );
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
            assert_eq!(position(&mut running).await.1.0, b"resting"[..]);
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

    // The stored position does when the journal can't say where the last line is. A stream at rest
    // starts from it too.
    let rig = QuietRig::new();
    rig.written(Duration::from_hours(2));
    std::fs::write(rig.dir.path().join("journalctl.fails"), "").unwrap();
    let mut running = rig.start(&[("", "resting"), ("/behind", "s=a;i=3")]);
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
async fn a_source_goes_on_from_the_one_it_replaces_where_it_has_no_position_of_its_own() {
    // The first is ahead of the second, each by where it reads and not by where it stands behind.
    let old = || {
        Cursors::from([
            at_position("first", "s=a;t=a;i=4"),
            at_position("second", "s=a;t=9;i=3"),
            at_position("second/behind", "s=a;t=1;i=1"),
        ])
    };
    let replaced = ["none", "first", "second"];
    let rig = QuietRig::new();
    let mut config = config(&["A=1".to_owned()], StartSection::Now);
    config.program = rig.dir.path().join("journalctl").into();
    config.takes_over = streams(&replaced);
    let journal = JournaldSource::try_new(config).unwrap();

    let mut running = start_beside(&journal, Cursors::new(), old());
    // Stored under its own name before anything is read, so a restart finds it.
    let taken = (String::new(), Cursor(Bytes::from_static(b"s=a;t=9;i=3")));
    assert_eq!(position(&mut running).await, taken);
    assert_eq!(running.entry().await, "4");
    running.stop().await;

    // One that only stood behind its file, and one that had read nothing yet.
    for (at, first) in [("s=a;t=1;i=1", "2"), ("oldest", "2")] {
        let old = [
            at_position("first", "s=a;t=a;i=4"),
            at_position("second/behind", at),
        ];
        let mut running = start_beside(&journal, Cursors::new(), Cursors::from(old));
        let taken = (String::new(), Cursor(Bytes::from_static(at.as_bytes())));
        assert_eq!(position(&mut running).await, taken);
        assert_eq!(running.entry().await, first, "{at}");
        running.stop().await;
    }

    let own = Cursors::from([at_position("journal", "s=a;i=2")]);
    let mut running = start_beside(&journal, own, old());
    assert_eq!(running.entry().await, "3");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_file_first_seen_after_failed_looks_is_history_too() {
    let rig = QuietRig::new();
    rig.written(Duration::from_hours(5000));
    // Its cursors hold the time, as the real ones do.
    std::fs::write(rig.dir.path().join("journalctl.times"), "").unwrap();
    // A path through a file fails with "not a directory", which isn't "not found".
    let link = rig.dir.path().join("link");
    std::fs::write(&link, "").unwrap();
    let before = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let mut running = start_source(&rig.source(link.join("auth.log")), Cursors::new());
    let (suffix, behind) = position(&mut running).await;
    assert_eq!(suffix, "/behind");
    // Over a restart too, as only the stored position says when the looks began.
    running.stop().await;
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(rig.dir.path(), &link).unwrap();
    let stored = Cursors::from([(StreamId("journald:journal/behind".into()), behind)]);
    let mut running = start_source(&rig.source(link.join("auth.log")), stored);
    assert_eq!(position(&mut running).await.0, "");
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
