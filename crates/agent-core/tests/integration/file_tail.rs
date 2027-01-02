// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/file_tail.rs
// Purpose:   File tail behaviour: patterns, rotation, rewrites, encodings, identity, links
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs::{self, File};
use std::io;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agent_core::cursor::{Cursors, StoredCursors};
use agent_core::file_tail::{
    DateOrder, FileTailConfig, FileTailSource, Format, Identity, Lease, LineFacts, Links,
    Multiline, Start, set_lender,
};
use agent_core::source::{Envelope, Source, SourceCtx};

use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::pipeline::PipelineConfig;
use agent_core::record::Record;
use agent_core::sink::{DeliveryFuture, Sink};
use tokio::time::Instant;

use crate::common::{
    Fixture, WAIT, append, eventually, lines, pipeline_config, read_records, regex,
};

/// The events of the records a file source wrote, in order.
fn file_events(fixture: &Fixture) -> Vec<serde_json::Value> {
    read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .map(|r| r.event)
        .collect()
}

fn multiline(max_lines: usize, max_wait_ms: u64) -> Multiline {
    Multiline {
        start: regex(r"^\d{4}-"),
        max_lines,
        max_wait: Duration::from_millis(max_wait_ms),
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// What a source sends for `tail`, up to the envelope that carries record number `records`.
async fn envelopes(tail: FileTailConfig, records: usize) -> Vec<Envelope> {
    let (out, mut sent) = tokio::sync::mpsc::channel(64);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = FileTailSource::new(tail).spawn(SourceCtx {
        cursors: Cursors::new(),
        stored: StoredCursors::default(),
        out,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: Arc::default(),
    });
    let mut got: Vec<Envelope> = Vec::new();
    while got.iter().filter(|e| e.record.is_some()).count() < records {
        let next = tokio::time::timeout(WAIT, sent.recv()).await;
        got.push(next.expect("an envelope in time").expect("still running"));
    }
    shutdown.cancel();
    drop(sent);
    task.await.unwrap().unwrap();
    got
}

/// How many gap records a file source wrote for `reason`.
fn gaps(fixture: &Fixture, reason: &str) -> usize {
    let events = file_events(fixture);
    events.iter().filter(|e| e["reason"] == reason).count()
}

/// Waits until the tail holds no handle on `path`, or a while where the OS lists none.
async fn closed(path: &Path) {
    if handles_on(path).is_some() {
        assert!(
            eventually(WAIT, || handles_on(path) == Some(0)).await,
            "the quiet file is closed"
        );
    } else {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The ids of the records a file source wrote for lines, gap records left out.
fn line_ids(fixture: &Fixture) -> Vec<String> {
    read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file" && r.event.get("gap").is_none())
        .map(|r| r.id)
        .collect()
}

/// Knows the line before the one it is asked for.
#[derive(Debug, Default)]
struct Before(std::sync::Mutex<String>);

impl LineFacts for Before {
    fn fields(&self, line: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
        let before = std::mem::replace(&mut *self.0.lock().unwrap(), line.to_owned());
        (!before.is_empty())
            .then(|| std::iter::once(("before".to_owned(), before.into())).collect())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_host_knows_of_a_line_is_asked_of_the_dropped_ones_too() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.exclude = vec![regex("drop")];
    tail.facts = Some(Arc::new(Before::default()));
    append(
        &fixture.log("app.log"),
        &["a".into(), "drop".into(), "b".into()],
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
    running.stop().await;
    let events = file_events(&fixture);
    let fields: Vec<_> = events.iter().map(|event| event.get("fields")).collect();
    assert_eq!(
        fields,
        [None, Some(&serde_json::json!({ "before": "drop" }))]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn include_and_exclude_patterns_pick_the_lines_and_dropped_lines_still_move_the_cursor() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.include = vec![regex("^keep")];
    tail.exclude = vec![regex("secret")];

    append(
        &log,
        &[
            "keep-1".into(),
            "drop-1".into(),
            "keep-secret".into(),
            "keep-2".into(),
            "drop-2".into(),
        ],
    );
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
    let end = fs::metadata(&log).unwrap().len();
    assert!(
        eventually(WAIT, || fixture.stored_offsets() == [end]).await,
        "the cursor stopped short of the dropped line: {:?}",
        fixture.stored_offsets()
    );
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["keep-1", "keep-2"]);

    // Restarted with only dropped lines after the last kept one: none of them is reread.
    let running = fixture.start(tail);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["keep-1", "keep-2"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_file_is_read_to_its_end_and_the_new_file_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let running = fixture.start(fixture.tail_config("*.log"));

    let before = lines("before", 0..20);
    append(&log, &before);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 20).await);

    // Lines written just before the rename, then the rename, then a fresh file.
    let late = lines("late", 0..10);
    append(&log, &late);
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    let after = lines("after", 0..10);
    append(&log, &after);

    assert!(eventually(WAIT, || fixture.delivered().len() >= 40).await);
    running.stop().await;

    let delivered = fixture.delivered();
    for line in before.iter().chain(&late).chain(&after) {
        assert!(delivered.contains(line), "{line} missing after rotation");
    }
    assert_eq!(
        delivered.len(),
        40,
        "duplicates after rotation: {delivered:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_file_renamed_out_of_the_pattern_is_read_to_its_end() {
    let late = lines("late", 0..3);
    let after = lines("after", 0..3);
    let rotate = |fixture: &Fixture| {
        let log = fixture.log("app.log");
        append(&log, &late);
        fs::rename(&log, fixture.log("app.log.1")).unwrap();
        append(&log, &after);
    };
    let wanted: Vec<String> = [lines("before", 0..3), late.clone(), after.clone()].concat();
    let sorted = |fixture: &Fixture| {
        let mut delivered = fixture.delivered();
        delivered.sort();
        delivered
    };

    // Closed by the running agent, with no listing between its last lines and the rename.
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.close_after_idle_polls = 3;
    tail.scan = Duration::from_secs(2);
    append(&log, &lines("before", 0..3));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
    closed(&log).await;
    rotate(&fixture);
    let all_in = eventually(WAIT, || fixture.delivered().len() >= 9).await;
    running.stop().await;
    let mut want = wanted.clone();
    want.sort();
    assert!(all_in, "{:?}", fixture.delivered());
    assert_eq!(sorted(&fixture), want);

    // Rotated while the agent was stopped, beside a file no pattern names. Where the patterns
    // have changed too, a file they no longer name was left out on purpose.
    for (start, changed) in [
        (Start::Now, false),
        (Start::Now, true),
        (Start::Oldest, false),
    ] {
        let fixture = Fixture::new();
        let mut tail = fixture.tail_config("*.log");
        tail.start = start;
        let running = fixture.start(tail.clone());
        assert!(eventually(WAIT, || fixture.has_listed()).await);
        append(&fixture.log("app.log"), &lines("before", 0..3));
        assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
        running.stop().await;
        rotate(&fixture);
        append(&fixture.log("notes.txt"), &["no pattern names this".into()]);
        let mut expected = want.clone();
        if changed {
            tail.paths = vec![fixture.log("app.log").display().to_string()];
            tail.start = Start::Oldest;
            expected.retain(|line| !line.starts_with("late"));
        }
        let running = fixture.start(tail);
        let count = expected.len();
        let all_in = eventually(WAIT, || fixture.delivered().len() >= count).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        running.stop().await;
        assert!(all_in, "{start:?} {changed}: {:?}", fixture.delivered());
        assert_eq!(sorted(&fixture), expected, "{start:?}, changed: {changed}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_renamed_while_stopped_is_read_where_the_patterns_now_find_nothing() {
    for pattern in ["app.log", "*.log", "**/*.log"] {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        let mut tail = fixture.tail_config(pattern);
        tail.start = Start::Now;
        let running = fixture.start(tail.clone());
        assert!(eventually(WAIT, || fixture.has_listed()).await);
        append(&log, &lines("before", 0..2));
        assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
        running.stop().await;

        append(&log, &lines("late", 0..2));
        fs::rename(&log, fixture.log("app.log.1")).unwrap();
        let running = fixture.start(tail);
        let all_in = eventually(WAIT, || fixture.delivered().len() >= 4).await;
        running.stop().await;
        assert!(all_in, "{pattern}: {:?}", fixture.delivered());
        assert_eq!(fixture.delivered()[2..], lines("late", 0..2), "{pattern}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_skips_the_rest_of_a_long_line_only_where_its_start_was_sent() {
    // (where reading starts, what is delivered once the line is finished after a restart)
    let cases = [
        (Start::Now, vec!["rest", "next"]),
        (Start::Oldest, vec!["xxxxxxxx", "next"]),
    ];
    for (start, want) in cases {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        fs::write(&log, "x".repeat(20)).unwrap();
        let mut tail = fixture.tail_config("*.log");
        tail.max_line_bytes = 8;
        tail.start = start;
        let running = fixture.start(tail.clone());
        assert!(eventually(WAIT, || fixture.stored_offsets().contains(&20)).await);
        running.stop().await;

        append(&log, &["rest".into(), "next".into()]);
        let running = fixture.start(tail);
        let all_in = eventually(WAIT, || fixture.delivered().len() >= want.len()).await;
        running.stop().await;
        assert!(all_in, "{start:?}: {:?}", fixture.delivered());
        assert_eq!(fixture.delivered(), want, "{start:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_left_the_pattern_is_kept_while_another_catches_up() {
    const CHUNK: u64 = 1 << 20;
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    // A file is let go 50 s after it last grew, which is 50 polls and fewer than the reads the
    // big file takes.
    tail.poll = Duration::from_secs(1);
    tail.release_after_idle_polls = 50;
    let log = fixture.log("app.log");
    append(&log, &["first".into()]);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered() == ["first"]).await);

    // One line, so it makes one record however many reads it takes.
    let size = 64 * CHUNK;
    let big = vec![b'x'; usize::try_from(size).unwrap()];
    fs::write(fixture.log("big.tmp"), big).unwrap();
    fs::rename(&log, fixture.log("app.old")).unwrap();
    fs::rename(fixture.log("big.tmp"), fixture.log("big.log")).unwrap();
    assert!(eventually(WAIT, || fixture.stored_offsets().contains(&size)).await);
    append(&fixture.log("app.old"), &["last".into()]);
    let read = eventually(WAIT, || fixture.delivered().contains(&"last".to_owned())).await;
    running.stop().await;
    assert!(read, "the renamed file was let go early");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_truncated_file_is_read_again_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let running = fixture.start(fixture.tail_config("*.log"));

    append(&log, &lines("old", 0..30));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 30).await);

    fs::write(&log, b"").unwrap();
    append(&log, &lines("new", 0..3));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 34).await);
    running.stop().await;

    let delivered = fixture.delivered();
    assert!(
        delivered[30].starts_with("possible gap in"),
        "no gap record first: {:?}",
        &delivered[30..]
    );
    assert_eq!(&delivered[31..], &["new-00000", "new-00001", "new-00002"]);

    // The new lines sit at the offsets the old ones had, and still get ids of their own.
    let ids = line_ids(&fixture);
    let distinct: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "a new generation repeated an id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_of_the_same_bytes_gets_the_same_ids() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("line", 0..3));
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 3).await);
    running.stop().await;
    let first = line_ids(&fixture);

    // With the cursors gone the file is read again from its start.
    fs::remove_dir_all(fixture.dir.path().join("state").join("cursors")).unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 6).await);
    running.stop().await;

    let all = line_ids(&fixture);
    assert_eq!(&all[3..], first.as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_line_is_cut_and_marked_and_the_next_line_is_whole() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.max_line_bytes = 16;

    append(&log, &["x".repeat(40), "short".into()]);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
    running.stop().await;

    let records: Vec<_> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .collect();
    assert_eq!(records[0].event["message"], "x".repeat(16));
    assert_eq!(records[0].event["truncated"], true);
    assert_eq!(records[1].event["message"], "short");
    assert!(records[1].event.get("truncated").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_now_skips_what_is_there_at_the_first_listing_and_reads_later_files_whole() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("history", 0..5));

    let mut tail = fixture.tail_config("*.log");
    tail.start = Start::Now;
    let running = fixture.start(tail);
    // The first listing records the file's start, and a line written before it is history.
    assert!(eventually(WAIT, || !fixture.stored_streams().is_empty()).await);
    append(&log, &lines("live", 0..2));
    append(&fixture.log("later.log"), &lines("later", 0..2));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 4).await);
    running.stop().await;

    let mut delivered = fixture.delivered();
    delivered.sort();
    assert_eq!(
        delivered,
        vec!["later-00000", "later-00001", "live-00000", "live-00001"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_now_reads_a_file_made_while_the_agent_was_down_from_its_first_byte() {
    // (what the first run left unread, whether the next run lists other patterns, what is sent).
    // `down` lines were written while stopped and `up` lines after the restart.
    let old = Some(Duration::from_secs(3600));
    let all = vec!["app-down", "app-up", "made-down", "made-up"];
    let cases = [
        ("nothing", None, false, all.clone()),
        ("an old file", old, false, [&all[..], &["old-up"]].concat()),
        // Which files are new to other patterns can't be told, so each starts at its end.
        ("nothing", None, true, vec!["app-down", "app-up", "made-up"]),
    ];
    for (unread, ignore_older, other_patterns, want) in cases {
        let fixture = Fixture::new();
        let (app, made, past) = (
            fixture.log("app.log"),
            fixture.log("made.log"),
            fixture.log("old.log"),
        );
        append(&app, &strings(&["app-history"]));
        if ignore_older.is_some() {
            append(&past, &strings(&["old-history"]));
            let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
            let file = File::options().write(true).open(&past).unwrap();
            file.set_modified(two_hours_ago).unwrap();
        }
        // A file made in the millisecond of the first listing counts as made after it.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut tail = fixture.tail_config("*.log");
        tail.start = Start::Now;
        tail.ignore_older = ignore_older;
        let running = fixture.start(tail.clone());
        assert!(eventually(WAIT, || fixture.has_listed()).await);
        running.kill().await;

        append(&app, &strings(&["app-down"]));
        append(&made, &strings(&["made-down"]));
        if ignore_older.is_some() {
            append(&past, &strings(&["old-down"]));
        }
        if other_patterns {
            tail.paths.push(fixture.log("*.txt").display().to_string());
        }
        let files = 2 + usize::from(ignore_older.is_some());
        let running = fixture.start(tail);
        assert!(eventually(WAIT, || fixture.stored_streams().len() == files).await);
        append(&app, &strings(&["app-up"]));
        append(&made, &strings(&["made-up"]));
        if ignore_older.is_some() {
            append(&past, &strings(&["old-up"]));
        }
        assert!(eventually(WAIT, || fixture.delivered().len() >= want.len()).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        running.stop().await;
        let mut delivered = fixture.delivered();
        delivered.sort();
        assert_eq!(delivered, want, "{unread} unread, {other_patterns}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn utf16_and_byte_order_marks_are_decoded_line_by_line() {
    let fixture = Fixture::new();
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(
            "h\u{e9}llo\r\nworld\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    fs::write(fixture.log("wide.log"), utf16).unwrap();
    fs::write(fixture.log("marked.log"), b"\xEF\xBB\xBFfirst\nsecond\n").unwrap();

    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 4).await);
    running.stop().await;

    let mut delivered = fixture.delivered();
    delivered.sort();
    assert_eq!(delivered, vec!["first", "h\u{e9}llo", "second", "world"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_untouched_for_longer_than_ignore_older_is_not_read_until_it_is_written() {
    // (start, what is sent once the old file is written): `now` reads only what follows the old
    // file's end, and leaves the fresh file's line as history.
    let cases = [
        (Start::Now, vec!["late-00000"]),
        (
            Start::Oldest,
            vec![
                "fresh-00000",
                "late-00000",
                "old-00000",
                "old-00001",
                "old-00002",
            ],
        ),
    ];
    for (start, late) in cases {
        let fixture = Fixture::new();
        let old = fixture.log("old.log");
        append(&old, &lines("old", 0..3));
        let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
        File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        // The fresh file's stored cursor shows the first listing ran. A late line written
        // before it would be history under `now`.
        append(&fixture.log("fresh.log"), &lines("fresh", 0..1));

        let mut tail = fixture.tail_config("*.log");
        tail.start = start;
        tail.ignore_older = Some(Duration::from_secs(3600));
        let running = fixture.start(tail);
        assert!(eventually(WAIT, || !fixture.stored_streams().is_empty()).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let read_old = || fixture.delivered().iter().any(|l| l.starts_with("old"));
        assert!(!read_old(), "{start:?}");

        append(&old, &lines("late", 0..1));
        assert!(eventually(WAIT, || fixture.delivered().len() >= late.len()).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        running.stop().await;
        let mut delivered = fixture.delivered();
        delivered.sort();
        assert_eq!(delivered, late, "{start:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_rewritten_in_place_past_the_read_position_is_read_again_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("old", 0..10));
    // One scan at start and none after, so the rewrite must be caught between scans.
    let mut tail = fixture.tail_config("*.log");
    tail.scan = Duration::from_secs(3600);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 10).await);

    // Truncated and refilled in one write, so the size never drops below the read position.
    let rewritten: String = lines("new", 0..20).join("\n") + "\n";
    fs::write(&log, rewritten).unwrap();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 31).await);
    running.stop().await;

    let delivered = fixture.delivered();
    assert!(
        delivered[10].starts_with("possible gap in"),
        "no gap record first: {:?}",
        &delivered[10..]
    );
    assert_eq!(&delivered[11..], lines("new", 0..20).as_slice());
}

/// Writes `bytes` at `offset` of `path` in place, so its size never drops.
fn write_at(path: &Path, offset: u64, bytes: &[u8]) {
    use std::io::{Seek as _, Write as _};
    let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(io::SeekFrom::Start(offset)).unwrap();
    file.write_all(bytes).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_refilled_under_a_long_header_between_two_polls_is_read_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("table.log");
    // The first 1024 bytes are the header's alone, so only the lines after it tell the fills apart.
    let header: Vec<String> = (0..30)
        .map(|i| format!("{i:02}{}", "-".repeat(60)))
        .collect();
    append(&log, &header);
    let from = fs::metadata(&log).unwrap().len();
    append(&log, &lines("old", 0..10));
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() == 40).await);

    let fill = lines("new", 0..20).join("\n") + "\n";
    write_at(&log, from, fill.as_bytes());
    let all_in = eventually(WAIT, || fixture.delivered().len() >= 91).await;
    running.stop().await;
    let delivered = fixture.delivered();
    assert!(all_in, "{:?}", &delivered[40..]);
    assert_eq!(gaps(&fixture, "rewritten"), 1);
    assert_eq!(&delivered[71..], lines("new", 0..20).as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_file_whose_first_bytes_keep_changing_is_not_sent_whole_each_time() {
    let fixture = Fixture::new();
    let log = fixture.log("index.log");
    let mut bytes = vec![b'x'; 64 << 10];
    bytes.push(b'\n');
    fs::write(&log, &bytes).unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    let mut last = String::new();
    for i in 0..60 {
        last = format!("{i:04}");
        write_at(&log, 0, last.as_bytes());
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let ended = || {
        fixture
            .delivered()
            .last()
            .is_some_and(|m| m.starts_with(&last))
    };
    let read = eventually(WAIT, ended).await;
    running.stop().await;
    assert!(read, "the last change is read in the end");
    let sent = gaps(&fixture, "rewritten");
    assert!((1..=20).contains(&sent), "sent again {sent} times");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_truncated_under_a_writer_that_keeps_its_offset_loses_no_line() {
    // Where the agent reads it while it is empty, a note of a gap can follow the last line.
    let read_empty = [false, true];
    let cases = [Identity::Native, Identity::Fingerprint];
    let cases = cases.map(|identity| read_empty.map(|is_read| (identity, is_read)));
    for (identity, is_read) in cases.into_iter().flatten() {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        append(&log, &lines("old", 0..200));
        let offset = fs::metadata(&log).unwrap().len();
        assert!(offset > 1024, "the hole is past the line limit");
        let mut tail = fixture.tail_config("*.log");
        tail.identity = identity;
        let running = fixture.start_bulk(tail);
        assert!(eventually(WAIT, || fixture.delivered().len() == 200).await);

        fs::write(&log, b"").unwrap();
        if is_read {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        write_at(&log, offset, b"new-0\nnew-1\n");
        let all_in = eventually(WAIT, || {
            fixture.delivered()[200..].iter().any(|m| m == "new-1")
        })
        .await;
        running.stop().await;
        let delivered = fixture.delivered();
        assert!(all_in, "{identity:?} {is_read}: {:?}", &delivered[200..]);
        let new: Vec<&String> = delivered[200..]
            .iter()
            .filter(|m| !m.starts_with("possible gap in"))
            .collect();
        assert_eq!(
            new,
            ["new-0", "new-1"],
            "{identity:?} {is_read}: the hole is no record"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_padded_with_nuls_and_filled_in_place_is_read_as_it_fills() {
    // A file of one read exactly, and one of more, end in padding as a smaller one does.
    // One told apart by its first 1024 bytes needs them to be text.
    let head = format!("{0}\n{0}\n", "x".repeat(600));
    let cases = [
        (Start::Oldest, 64 << 10, "one\n", Identity::Native),
        (Start::Now, 64 << 10, "one\n", Identity::Native),
        (Start::Now, 64 << 10, "", Identity::Native),
        (Start::Oldest, 1 << 20, "one\n", Identity::Native),
        (Start::Oldest, 3 << 20, "one\n", Identity::Native),
        (Start::Now, 3 << 20, "one\n", Identity::Native),
        (Start::Now, 64 << 10, &head, Identity::Fingerprint),
        (Start::Oldest, 3 << 20, &head, Identity::Fingerprint),
    ];
    for (start, size, first, identity) in cases {
        let fixture = Fixture::new();
        let log = fixture.log("smtp.log");
        let mut text = first.as_bytes().to_vec();
        let mut padded = text.clone();
        padded.resize(size, 0);
        fs::write(&log, padded).unwrap();
        let mut tail = fixture.tail_config("*.log");
        tail.start = start;
        tail.identity = identity;
        tail.close_after_idle_polls = 3;
        let running = fixture.start(tail);
        assert!(eventually(WAIT, || fixture.stored_offsets() == [first.len() as u64]).await);
        let mut want: Vec<String> = Vec::new();
        if start == Start::Oldest {
            want.extend(first.lines().map(str::to_owned));
        }
        // Past the first 1024 bytes too, which a file is told apart by.
        for i in 0..4 {
            closed(&log).await;
            let line = format!("line-{i}-{}", "y".repeat(500));
            let at = text.len() as u64;
            text.extend_from_slice(line.as_bytes());
            text.push(b'\n');
            write_at(&log, at, &text[usize::try_from(at).unwrap()..]);
            want.push(line);
            let count = want.len();
            assert!(
                eventually(WAIT, || fixture.delivered().len() >= count).await,
                "{start:?} {size} line {i}: {:?}",
                fixture.delivered()
            );
        }
        running.stop().await;
        assert_eq!(fixture.delivered(), want, "{start:?} {size}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_utf_16_log_that_starts_as_padding_is_read_as_it_fills() {
    let utf_16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    for start in [Start::Oldest, Start::Now] {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        fs::write(&log, vec![0; 64 << 10]).unwrap();
        let mut tail = fixture.tail_config("*.log");
        tail.start = start;
        let running = fixture.start(tail);
        assert!(eventually(WAIT, || fixture.stored_offsets() == [0]).await);

        write_at(&log, 0, &utf_16("\u{feff}caf\u{e9}\n"));
        assert!(
            eventually(WAIT, || fixture.delivered() == ["caf\u{e9}"]).await,
            "{start:?}: {:?}",
            fixture.delivered()
        );
        write_at(&log, 12, &utf_16("two\n"));
        let all_in = eventually(WAIT, || fixture.delivered().len() >= 2).await;
        running.stop().await;
        assert!(all_in, "{start:?}");
        assert_eq!(fixture.delivered(), ["caf\u{e9}", "two"], "{start:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_padded_log_too_old_to_read_is_read_from_its_text_once_written() {
    let fixture = Fixture::new();
    let old = fixture.log("old.log");
    let mut padded = b"one\n".to_vec();
    padded.resize(64 << 10, 0);
    fs::write(&old, padded).unwrap();
    File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    append(&fixture.log("fresh.log"), &lines("fresh", 0..1));
    let mut tail = fixture.tail_config("*.log");
    tail.start = Start::Now;
    tail.ignore_older = Some(Duration::from_secs(3600));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.has_listed()).await);

    write_at(&old, 4, b"two\n");
    let all_in = eventually(WAIT, || fixture.delivered() == ["two"]).await;
    running.stop().await;
    assert!(all_in, "{:?}", fixture.delivered());
}

// Elsewhere only root's own links are trusted.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_renamed_while_stopped_is_found_through_a_trusted_link() {
    let fixture = Fixture::new();
    let real = fixture.log("data");
    fs::create_dir(&real).unwrap();
    let linked = fixture.log("app");
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    append(&real.join("app.log"), &lines("before", 0..1));
    let mut tail = fixture.tail_config("app/app.log");
    tail.start = Start::Now;
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.has_listed()).await);
    running.stop().await;

    append(&real.join("app.log"), &lines("late", 0..2));
    fs::rename(real.join("app.log"), real.join("app.log.1")).unwrap();
    let running = fixture.start(tail);
    let all_in = eventually(WAIT, || fixture.delivered().len() >= 2).await;
    running.stop().await;
    assert!(all_in, "{:?}", fixture.delivered());
    assert_eq!(fixture.delivered(), lines("late", 0..2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_after_a_hole_of_several_reads_is_reached() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let bytes = [b"one\n", &vec![0; 3 << 20][..], b"two\n"].concat();
    fs::write(&log, bytes).unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    let all_in = eventually(WAIT, || fixture.delivered() == ["one", "two"]).await;
    running.stop().await;
    assert!(all_in, "{:?}", fixture.delivered());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rest_of_a_cut_line_is_dropped_across_a_restart_too() {
    use std::io::Write as _;
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    fs::write(&log, "x".repeat(3000)).unwrap();
    let tail = fixture.tail_config("*.log");
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.stored_offsets() == [3000]).await);
    running.stop().await;

    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(b" token=abc\nnext\n").unwrap();
    let running = fixture.start(tail);
    let ended = || fixture.delivered().last().is_some_and(|m| m == "next");
    assert!(eventually(WAIT, ended).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), ["x".repeat(1024), "next".into()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_line_after_each_truncation_has_an_id_of_its_own() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let tail = fixture.tail_config("*.log");
    append(&log, &["service started".into(), "work".into()]);
    let mut running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    for filling in 1..=2 {
        fs::write(&log, "service started\n").unwrap();
        let sent = || {
            let events = file_events(&fixture);
            // A listing or a read may be the first to find the file shorter.
            events.iter().filter(|e| e["gap"] == true).count() == filling
                && line_ids(&fixture).len() == filling * 2 + 1
        };
        assert!(eventually(WAIT, sent).await, "{:?}", fixture.delivered());
        append(&log, &["work".into()]);
        assert!(eventually(WAIT, || line_ids(&fixture).len() == filling * 2 + 2).await);
        // The count outlives the agent.
        running.stop().await;
        running = fixture.start(tail.clone());
    }
    running.stop().await;
    let records = read_records(&fixture.out());
    let of_log = records.iter().filter(|r| &*r.stamp.source.kind == "file");
    let ids: Vec<&String> = of_log.map(|r| &r.id).collect();
    let distinct: std::collections::HashSet<&String> = ids.iter().copied().collect();
    assert_eq!(ids.len(), 8, "six lines and two gaps");
    assert_eq!(distinct.len(), 8, "{ids:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compressed_file_the_pattern_matches_is_not_read() {
    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &["plain".into()]);
    fs::write(
        fixture.log("app.log.1.gz"),
        b"\x1f\x8b\x08\0junk\nmore junk\n",
    )
    .unwrap();
    let running = fixture.start(fixture.tail_config("app.log*"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), ["plain"]);
    assert_eq!(fixture.stored_streams().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_sharing_its_head_with_a_closed_one_is_read_as_a_file_of_its_own() {
    let fixture = Fixture::new();
    let (a, b) = (fixture.log("a.log"), fixture.log("b.log"));
    let banner = lines("banner", 0..120);
    append(&a, &banner);
    append(&a, &["only-a".into()]);
    let mut tail = fixture.tail_config("*.log");
    tail.identity = Identity::Fingerprint;
    tail.close_after_idle_polls = 3;
    let running = fixture.start_bulk(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 121).await);
    closed(&a).await;
    append(&fixture.log("b.tmp"), &banner);
    append(&fixture.log("b.tmp"), &["only-b".into()]);
    fs::rename(fixture.log("b.tmp"), &b).unwrap();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 242).await);
    append(&a, &["later-a".into()]);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 243).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    let delivered = fixture.delivered();
    assert_eq!(delivered.len(), 243, "{:?}", &delivered[121..]);
    assert!(!delivered.iter().any(|m| m.starts_with("possible gap in")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_fingerprinted_files_sharing_their_head_are_both_read_and_each_resumes() {
    let fixture = Fixture::new();
    let (a, b) = (fixture.log("a.log"), fixture.log("b.log"));
    // 120 lines of 13 bytes: the first 1024 bytes of both files are the same.
    let banner = lines("banner", 0..120);
    for (log, label) in [(&a, "only-a"), (&b, "only-b")] {
        append(log, &banner);
        append(log, &lines(label, 0..3));
    }
    let mut tail = fixture.tail_config("*.log");
    tail.identity = Identity::Fingerprint;
    let count = |prefix: &str| {
        fixture
            .delivered()
            .iter()
            .filter(|l| l.starts_with(prefix))
            .count()
    };

    let running = fixture.start_bulk(tail.clone());
    assert!(
        eventually(WAIT, || count("only-a") == 3 && count("only-b") == 3).await,
        "both files read: {:?}",
        fixture.delivered()
    );
    running.stop().await;

    append(&a, &lines("later-a", 0..2));
    append(&b, &lines("later-b", 0..2));
    let running = fixture.start_bulk(tail);
    assert!(eventually(WAIT, || count("later-a") == 2 && count("later-b") == 2).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(
        count("banner"),
        240,
        "a restart reread a file from another's cursor"
    );
    assert_eq!((count("only-a"), count("only-b")), (3, 3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fingerprinted_file_waits_for_1024_bytes_and_keeps_its_position_across_a_rename() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("app.log*");
    tail.identity = Identity::Fingerprint;
    let running = fixture.start_bulk(tail);

    append(&log, &lines("short", 0..3));
    // Padded from its first line, and from the last byte of the 1024.
    for (name, text) in [("app.log.a", 40), ("app.log.b", 1023)] {
        let mut padded = "z".repeat(text - 1).into_bytes();
        padded.push(b'\n');
        padded.resize(4096, 0);
        fs::write(fixture.log(name), padded).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        fixture.delivered().is_empty(),
        "read before 1024 bytes of text"
    );
    for name in ["app.log.a", "app.log.b"] {
        fs::remove_file(fixture.log(name)).unwrap();
    }

    append(&log, &lines("grown", 0..100));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 103).await);
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    append(&fixture.log("app.log.1"), &lines("late", 0..2));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 105).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;

    let delivered = fixture.delivered();
    assert_eq!(
        delivered.len(),
        105,
        "duplicates after rename: {delivered:?}"
    );
    assert_eq!(&delivered[103..], lines("late", 0..2).as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_position_of_a_file_gone_longer_than_clean_removed_is_dropped() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("line", 0..3));
    let mut tail = fixture.tail_config("*.log");
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() >= 3).await);
    running.stop().await;
    assert_eq!(fixture.stored_streams().len(), 1);

    fs::remove_file(&log).unwrap();
    tail.clean_removed = Duration::from_millis(100);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.stored_streams().is_empty()).await);
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_below_the_pattern_are_skipped_unless_followed() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let outside = fixture.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    append(&outside.join("secret.log"), &["secret".into()]);
    append(&fixture.log("app.log"), &["plain".into()]);
    symlink(outside.join("secret.log"), fixture.log("link.log")).unwrap();
    symlink(&outside, fixture.log("linked-dir")).unwrap();

    let running = fixture.start(fixture.tail_config("**/*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["plain"]);

    let followed = Fixture::new();
    let outside = followed.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    append(&outside.join("secret.log"), &["secret".into()]);
    symlink(outside.join("secret.log"), followed.log("link.log")).unwrap();
    let mut tail = followed.tail_config("*.log");
    tail.links = Links::Follow;
    let running = followed.start(tail);
    assert!(eventually(WAIT, || !followed.delivered().is_empty()).await);
    running.stop().await;
    assert_eq!(followed.delivered(), vec!["secret"]);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hard_linked_file_is_skipped_unless_links_are_followed() {
    let fixture = Fixture::new();
    let outside = fixture.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    append(&outside.join("secret.log"), &["secret".into()]);
    append(&fixture.log("app.log"), &["plain".into()]);
    fs::hard_link(outside.join("secret.log"), fixture.log("linked.log")).unwrap();

    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["plain"]);

    let followed = Fixture::new();
    let outside = followed.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    append(&outside.join("secret.log"), &["secret".into()]);
    fs::hard_link(outside.join("secret.log"), followed.log("linked.log")).unwrap();
    let mut tail = followed.tail_config("*.log");
    tail.links = Links::Follow;
    let running = followed.start(tail);
    assert!(eventually(WAIT, || !followed.delivered().is_empty()).await);
    running.stop().await;
    assert_eq!(followed.delivered(), vec!["secret"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_over_its_events_per_second_cap_reads_slower_and_loses_nothing() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.max_events_per_sec = NonZeroU32::new(100);
    let burst = lines("burst", 0..200);
    append(&fixture.log("app.log"), &burst);

    let started = Instant::now();
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 200).await);
    let took = started.elapsed();
    running.stop().await;

    // The bucket starts empty and refills at 100 a second, so 200 lines take 2 s.
    assert!(
        took >= Duration::from_millis(1900),
        "200 lines took {took:?}"
    );
    assert_eq!(fixture.delivered(), burst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_replaced_while_the_agent_was_stopped_is_read_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("old", 0..10));
    let tail = fixture.tail_config("*.log");
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() >= 10).await);
    running.stop().await;

    // The same file, rewritten longer than the stored offset while nothing was watching.
    fs::write(&log, lines("new", 0..20).join("\n") + "\n").unwrap();
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 31).await);
    running.stop().await;

    let delivered = fixture.delivered();
    assert!(
        delivered[10].starts_with("possible gap in"),
        "no gap record first: {:?}",
        &delivered[10..]
    );
    assert_eq!(&delivered[11..], lines("new", 0..20).as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_rewritten_under_a_fixed_header_while_the_agent_was_stopped_is_read_from_its_start()
{
    let fixture = Fixture::new();
    let log = fixture.log("audit.log");
    // The header alone is over 2 KiB, so the first 1024 bytes are the same in every fill.
    let header: Vec<String> = (0..30)
        .map(|i| format!("# header {i:02} {}", "-".repeat(60)))
        .collect();
    let fill = |name: &str, count: usize| -> String {
        let all: Vec<String> = header
            .iter()
            .cloned()
            .chain(lines(name, 0..count))
            .collect();
        all.join("\n") + "\n"
    };
    fs::write(&log, fill("old", 10)).unwrap();
    assert!(fs::metadata(&log).unwrap().len() > 2048);
    let tail = fixture.tail_config("*.log");
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() >= 40).await);
    running.stop().await;

    // Appended to across a restart: it resumes at the offset and sends no gap.
    append(&log, &lines("more", 0..5));
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() >= 45).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    let delivered = fixture.delivered();
    assert_eq!(delivered.len(), 45, "{:?}", &delivered[40..]);
    assert_eq!(&delivered[40..], lines("more", 0..5).as_slice());

    // The same header and different lines, grown past the stored offset while nothing watched.
    fs::write(&log, fill("new", 60)).unwrap();
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 136).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;

    let delivered = fixture.delivered();
    let gaps: Vec<&String> = delivered
        .iter()
        .filter(|m| m.starts_with("possible gap in"))
        .collect();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].ends_with(": rewritten"), "{}", gaps[0]);
    assert_eq!(delivered[45], *gaps[0], "the gap comes after the old fill");
    let mut want: Vec<String> = header.clone();
    want.extend(lines("new", 0..60));
    assert_eq!(
        &delivered[46..],
        want.as_slice(),
        "lines of the new file lost or repeated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_stored_by_an_older_agent_resumes_at_its_offset_in_each_shape_it_had() {
    use agent_core::cursor::{Cursor, CursorStore};
    use bytes::Bytes;

    // What an agent before tail checks stored: the offset alone, the offset and head, and
    // those with the field names. The current cursor holds the 19 bytes of the check at 26..45.
    type Shape = fn(&[u8]) -> Vec<u8>;
    let shapes: [(&str, Shape); 4] = [
        ("current", |c| c.to_vec()),
        ("offset alone", |c| c[..8].to_vec()),
        ("offset and head", |c| c[..26].to_vec()),
        ("offset, head and names", |c| [&c[..26], &c[45..]].concat()),
    ];
    for (shape, older) in shapes {
        let fixture = Fixture::new();
        let log = fixture.log("iis.log");
        let mut tail = fixture.tail_config("*.log");
        tail.format = Format::W3c;
        append(
            &log,
            &strings(&[
                "#Fields: date time cs-method cs-uri-stem",
                "2024-01-01 00:00:01 GET /a",
                "2024-01-01 00:00:02 GET /b",
            ]),
        );
        let running = fixture.start(tail.clone());
        assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
        running.stop().await;

        let store = CursorStore::open(fixture.dir.path().join("state").join("cursors")).unwrap();
        for (stream, cursor) in store.load().unwrap() {
            if !stream.0.starts_with("file:logs:") || stream.0.ends_with("@listed") {
                continue;
            }
            assert!(cursor.0.len() > 45, "{shape}: the cursor holds names");
            store
                .save(&stream, &Cursor(Bytes::from(older(&cursor.0))))
                .unwrap();
        }

        append(&log, &strings(&["2024-01-01 00:00:03 GET /c"]));
        let running = fixture.start(tail);
        assert!(eventually(WAIT, || fixture.delivered().len() >= 3).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        running.stop().await;
        assert_eq!(
            fixture.delivered(),
            [
                "2024-01-01 00:00:01 GET /a",
                "2024-01-01 00:00:02 GET /b",
                "2024-01-01 00:00:03 GET /c"
            ],
            "{shape}"
        );
        let events = file_events(&fixture);
        assert_eq!(events[2]["fields"]["cs-uri-stem"], "/c", "{shape}");
    }
}

/// A reboot that renumbers the file's volume, as APFS does, leaves its stored cursor under a
/// device number that no longer exists. Each case stores cursors as such a boot finds them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_whose_device_number_changed_reads_on_from_where_it_was() {
    use agent_core::cursor::{Cursor, CursorStore, StreamId};
    use bytes::Bytes;

    /// A stored stream: the device number moved on by `device`, the inode by `inode`, with
    /// the cursor after three or five lines, its head check broken when `other_head`.
    struct Stored {
        device: u64,
        inode: u128,
        after: usize,
        other_head: bool,
    }
    struct Case {
        name: &'static str,
        before: Vec<Stored>,
        /// Whether the file reads on from line 5 rather than from its start.
        reads_on: bool,
        /// The streams stored afterwards, moved on as in `Stored`.
        after: Vec<(u64, u128)>,
    }
    let stored = |device, inode, after, other_head| Stored {
        device,
        inode,
        after,
        other_head,
    };
    let cases = [
        Case {
            name: "moved",
            before: vec![stored(1, 0, 5, false)],
            reads_on: true,
            after: vec![(0, 0)],
        },
        Case {
            name: "one per boot, as an older agent left them",
            before: vec![
                stored(0, 0, 3, false),
                stored(1, 0, 5, false),
                stored(2, 0, 3, false),
            ],
            reads_on: true,
            after: vec![(0, 0)],
        },
        Case {
            name: "another file's head",
            before: vec![stored(1, 0, 5, true)],
            reads_on: false,
            after: vec![(0, 0), (1, 0)],
        },
        Case {
            name: "another inode",
            before: vec![stored(1, 1, 5, false)],
            reads_on: false,
            after: vec![(0, 0), (1, 1)],
        },
    ];
    for Case {
        name,
        before,
        reads_on,
        after,
    } in cases
    {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        let tail = fixture.tail_config("*.log");
        let mut cursors = Vec::new();
        for (range, total) in [(0..3, 3), (3..5, 5)] {
            append(&log, &lines("line", range));
            let running = fixture.start(tail.clone());
            assert!(eventually(WAIT, || fixture.delivered().len() >= total).await);
            running.stop().await;
            let store =
                CursorStore::open(fixture.dir.path().join("state").join("cursors")).unwrap();
            let mut files = store.load().unwrap();
            files.retain(|stream, _| !stream.0.ends_with("@listed"));
            cursors.push(files.into_iter().next().unwrap());
        }
        let (own, _) = cursors[1].clone();
        let (device, inode) = own.0["file:logs:".len()..].split_once('-').unwrap();
        let (device, inode): (u64, u128) = (device.parse().unwrap(), inode.parse().unwrap());
        let key = |(d, i): (u64, u128)| format!("file:logs:{}-{}", device + d, inode + i);

        if name == "moved" {
            // Two of the five lines read haven't settled, so the file reads on from the third.
            let old = StreamId(key((1, 0)));
            let at = |n: usize| Cursors::from([(old.clone(), cursors[n].1.clone())]);
            let (out, mut sent) = tokio::sync::mpsc::channel(16);
            let source = FileTailSource::new(tail.clone());
            let shutdown = tokio_util::sync::CancellationToken::new();
            let task = source.spawn(SourceCtx {
                cursors: at(1),
                stored: StoredCursors::shared(Arc::new(Mutex::new(at(0)))),
                out,
                shutdown: shutdown.clone(),
                start_no: 1,
                registry: Arc::default(),
            });
            let (mut read, mut first) = (Vec::new(), None);
            while read.len() < 2 {
                let envelope = tokio::time::timeout(WAIT, sent.recv()).await.unwrap();
                let envelope = envelope.expect("the source stopped");
                let is_start = envelope.stream == own && envelope.record.is_none();
                first.get_or_insert_with(|| (is_start, envelope.cursor.clone()));
                let record = envelope.record.filter(|_| envelope.stream == own);
                read.extend(record.map(|r| r.event["message"].as_str().unwrap().to_owned()));
            }
            assert_eq!(read, lines("line", 3..5));
            assert_eq!(
                first,
                Some((true, cursors[0].1.clone())),
                "a kill reads on from it"
            );
            shutdown.cancel();
            drop(sent);
            task.await.unwrap().unwrap();
        }

        let store = CursorStore::open(fixture.dir.path().join("state").join("cursors")).unwrap();
        store.remove(&own).unwrap();
        for s in &before {
            let mut cursor = cursors[usize::from(s.after == 5)].1.0.to_vec();
            if s.other_head {
                cursor[10] ^= 0xFF;
            }
            store
                .save(
                    &StreamId(key((s.device, s.inode))),
                    &Cursor(Bytes::from(cursor)),
                )
                .unwrap();
        }

        append(&log, &lines("line", 5..6));
        let want: Vec<String> = if reads_on {
            lines("line", 0..6)
        } else {
            [lines("line", 0..5), lines("line", 0..6)].concat()
        };
        let running = fixture.start(tail);
        assert!(
            eventually(WAIT, || fixture.delivered().len() >= want.len()).await,
            "{name}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        running.stop().await;
        assert_eq!(fixture.delivered(), want, "{name}");
        let mut left = fixture.stored_streams();
        left.sort();
        let mut want_left: Vec<String> = after.into_iter().map(key).collect();
        want_left.sort();
        assert_eq!(left, want_left, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_empty_when_found_takes_its_encoding_from_the_byte_order_mark_that_arrives() {
    let fixture = Fixture::new();
    let log = fixture.log("wide.log");
    fs::write(&log, b"").unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(
            "h\u{e9}llo\r\nworld\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    fs::write(&log, utf16).unwrap();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["h\u{e9}llo", "world"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fingerprinted_file_truncated_and_refilled_is_read_once() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("app.log*");
    tail.identity = Identity::Fingerprint;
    // Both fills are over 1024 bytes (10 bytes a line), the second smaller than the first.
    append(&log, &lines("old", 0..150));
    let running = fixture.start_bulk(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() >= 150).await);

    fs::write(&log, lines("new", 0..110).join("\n") + "\n").unwrap();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 261).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;

    // The old and the new fill are two streams, so where the gap falls among the new lines is
    // not fixed.
    let (gaps, read): (Vec<String>, Vec<String>) = fixture
        .delivered()
        .into_iter()
        .partition(|m| m.starts_with("possible gap in"));
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    let mut want = lines("old", 0..150);
    want.extend(lines("new", 0..110));
    assert_eq!(read, want, "read twice or lost");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writer_ahead_of_one_chunk_is_read_without_waiting_for_the_next_poll() {
    let fixture = Fixture::new();
    // Over 3 MiB in lines of 30000 bytes, with a poll that would not come inside the test.
    let long: Vec<String> = (0..120)
        .map(|i| format!("{i:05}{}", "x".repeat(29_995)))
        .collect();
    append(&fixture.log("app.log"), &long);
    let mut tail = fixture.tail_config("*.log");
    tail.max_line_bytes = 64 * 1024;
    tail.poll = Duration::from_secs(60);
    tail.scan = Duration::from_secs(60);
    let running = fixture.start(tail);

    assert!(
        eventually(WAIT, || fixture.delivered().len() >= 120).await,
        "only {} of 120 lines read",
        fixture.delivered().len()
    );
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_let_go_mid_line_sends_the_line_it_has() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    fs::write(&log, b"complete\npartial").unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);

    // Renamed out of the pattern, it goes quiet and is released.
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 2).await);
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["complete", "partial"]);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_loop_under_a_recursive_pattern_does_not_stall_the_scan() {
    use std::os::unix::fs::symlink;

    for links in [Links::Skip, Links::Follow] {
        let fixture = Fixture::new();
        let logs = fixture.dir.path().join("logs");
        append(&fixture.log("app.log"), &["plain".into()]);
        // Two links back to the folder that holds them: every folder below is two more.
        symlink(&logs, logs.join("a")).unwrap();
        symlink(&logs, logs.join("b")).unwrap();

        let mut tail = fixture.tail_config("**/*.log");
        tail.links = links;
        let running = fixture.start(tail);
        assert!(
            eventually(WAIT, || !fixture.delivered().is_empty()).await,
            "{links:?}: the scan never finished"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        running.stop().await;
        assert_eq!(fixture.delivered(), vec!["plain"], "{links:?}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_folder_named_with_pattern_characters_is_read_like_any_other() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let real = fixture.dir.path().join("real");
    fs::create_dir_all(&real).unwrap();
    append(&real.join("app.log"), &["inside".into()]);
    symlink(&real, fixture.log("logs[old]")).unwrap();

    // The catalogue writes a literal `[` as `[[]`.
    let running = fixture.start(fixture.tail_config("logs[[]old]/*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["inside"]);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_folder_of_a_pattern_swapped_for_a_link_after_the_start_is_not_read() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &["inside".into()]);
    let outside = fixture.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    append(&outside.join("secret.log"), &["secret".into()]);

    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);

    let logs = fixture.dir.path().join("logs");
    fs::rename(&logs, fixture.dir.path().join("logs.moved")).unwrap();
    symlink(&outside, &logs).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["inside"]);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_on_the_fixed_part_pointed_at_a_new_release_is_followed_there() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let root = fixture.dir.path();
    for release in ["app-1.0", "app-2.0"] {
        fs::create_dir_all(root.join(release)).unwrap();
        append(&root.join(release).join("app.log"), &[release.into()]);
    }
    symlink("app-1.0", root.join("app")).unwrap();
    let mut tail = fixture.tail_config("*.log");
    tail.paths = vec![root.join("app/*.log").display().to_string()];
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered() == ["app-1.0"]).await);

    symlink("app-2.0", root.join("app.next")).unwrap();
    fs::rename(root.join("app.next"), root.join("app")).unwrap();
    let read = eventually(WAIT, || fixture.delivered() == ["app-1.0", "app-2.0"]).await;
    running.stop().await;
    assert!(read, "{:?}", fixture.delivered());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stack_trace_is_one_record_and_the_last_record_is_sent_after_the_wait() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.multiline = Some(multiline(100, 1500));
    append(
        &fixture.log("app.log"),
        &strings(&[
            "2024-01-01 ERROR boom",
            "  at a.b",
            "  at c.d",
            "2024-01-01 INFO next",
            "  detail",
        ]),
    );
    let running = fixture.start(tail);

    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    assert_eq!(
        fixture.delivered(),
        vec!["2024-01-01 ERROR boom\n  at a.b\n  at c.d"],
        "the record still being joined was sent early"
    );
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    assert_eq!(fixture.delivered()[1], "2024-01-01 INFO next\n  detail");
    let events = file_events(&fixture);
    assert_eq!(
        events[0]["offset"], 0,
        "a record is placed at its first line"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_past_max_lines_is_sent_and_the_next_line_begins_another() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.multiline = Some(multiline(3, 200));
    append(
        &fixture.log("app.log"),
        &strings(&["2024-01-01 a", "b", "c", "d", "e"]),
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["2024-01-01 a\nb\nc", "d\ne"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_mid_record_replays_the_whole_record_with_no_line_lost_or_doubled() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.multiline = Some(multiline(100, 60_000));
    append(
        &log,
        &strings(&["2024-01-01 one", " a", "2024-01-01 two", " b"]),
    );

    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["2024-01-01 one\n a"]);

    // The stored position is at the start of "two", which was held and never sent.
    append(&log, &strings(&[" c", "2024-01-01 three"]));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        vec!["2024-01-01 one\n a", "2024-01-01 two\n b\n c"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn include_and_exclude_judge_the_joined_record_and_a_dropped_record_moves_the_cursor() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.multiline = Some(multiline(100, 200));
    tail.exclude = vec![regex("secret")];
    append(
        &log,
        &strings(&[
            "2024-01-01 ok",
            " secret detail",
            "2024-01-01 keep",
            " more",
            "2024-01-01 end",
        ]),
    );
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        vec!["2024-01-01 keep\n more", "2024-01-01 end"]
    );

    let running = fixture.start(tail);
    tokio::time::sleep(Duration::from_millis(400)).await;
    running.stop().await;
    assert_eq!(
        fixture.delivered().len(),
        2,
        "a dropped or sent record was read again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_longer_than_the_line_limit_is_cut_and_marked() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.multiline = Some(multiline(100, 200));
    tail.max_line_bytes = 20;
    append(
        &fixture.log("app.log"),
        &strings(&["2024-01-01 aaaa", "bbbbbbbb", "cccccccc", "2024-01-01 next"]),
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[0]["message"], "2024-01-01 aaaa\nbbbb");
    assert_eq!(events[0]["truncated"], true);
    assert!(events[1].get("truncated").is_none());
}

const IIS_TWO_BLOCKS: [&str; 9] = [
    "#Software: Microsoft Internet Information Services 10.0",
    "#Version: 1.0",
    "#Date: 2024-01-01 00:00:00",
    "#Fields: date time cs-method cs-uri-stem",
    "2024-01-01 00:00:01 GET /a",
    "2024-01-01 00:00:02 POST -",
    "#Software: Microsoft Internet Information Services 10.0",
    "#Fields: date time sc-status",
    "2024-01-01 00:00:03 200",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iis_w3c_lines_are_named_by_the_fields_line_before_them_and_a_restart_keeps_the_names() {
    let fixture = Fixture::new();
    let log = fixture.log("u_ex240101.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::W3c;
    // The filler pushes the second #Fields line past the 64 KiB of the file head that is
    // searched for names, so a restart can only learn them from the cursor.
    let filler = format!("2024-01-01 00:00:05 GET /{}", "x".repeat(1000));
    let mut written = strings(&IIS_TWO_BLOCKS[..6]);
    written.extend(std::iter::repeat_n(filler, 70));
    written.extend(strings(&IIS_TWO_BLOCKS[6..]));
    append(&log, &written);

    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 73).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[0]["message"], "2024-01-01 00:00:01 GET /a");
    assert_eq!(
        events[0]["fields"],
        serde_json::json!({
            "date": "2024-01-01",
            "time": "00:00:01",
            "cs-method": "GET",
            "cs-uri-stem": "/a"
        })
    );
    assert_eq!(events[1]["fields"]["cs-uri-stem"], "", "a dash is empty");
    assert_eq!(
        events[72]["fields"],
        serde_json::json!({"date": "2024-01-01", "time": "00:00:03", "sc-status": "200"}),
        "the second #Fields line names the lines after it"
    );

    // The cursor sits past both headers, so the names come from it.
    append(&log, &strings(&["2024-01-01 00:00:04 404"]));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 74).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[73]["fields"]["sc-status"], "404");
    assert!(events[73].get("parse_error").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_w3c_file_first_found_past_its_header_takes_the_names_from_its_head() {
    let fixture = Fixture::new();
    let log = fixture.log("u_ex240101.log");
    append(&log, &strings(&IIS_TWO_BLOCKS[..6]));
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::W3c;
    tail.start = Start::Now;

    let running = fixture.start(tail);
    // The first listing records the file's start, and a line written before it is history.
    assert!(eventually(WAIT, || !fixture.stored_streams().is_empty()).await);
    append(&log, &strings(&["2024-01-01 00:00:09 PUT /z"]));
    assert!(eventually(WAIT, || !fixture.delivered().is_empty()).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["fields"]["cs-method"], "PUT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csv_lines_split_with_quotes_and_a_line_that_does_not_split_goes_out_with_a_parse_error() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.csv");
    tail.format = Format::Csv { columns: None };
    append(
        &fixture.log("audit.csv"),
        &strings(&[
            "id,name,note",
            "1,\"Smith, J\",\"said \"\"hi\"\"\"",
            "2,short",
            "\0\0\0\0\0\0",
            "4,a,b\0\0\0",
            "6,\"two\r",
            "lines\",x",
            "5,\"open,x",
        ]),
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 5).await);
    running.stop().await;

    let events = file_events(&fixture);
    assert_eq!(
        events[0]["fields"],
        serde_json::json!({"id": "1", "name": "Smith, J", "note": "said \"hi\""})
    );
    assert_eq!(events[1]["message"], "2,short");
    assert_eq!(events[1]["parse_error"], "expected 3 fields, got 2");
    assert!(events[1].get("fields").is_none());
    assert_eq!(
        events[2]["fields"],
        serde_json::json!({"id": "4", "name": "a", "note": "b"}),
        "NUL padding is dropped and a padding-only line is not a record"
    );
    assert_eq!(events[2]["message"], "4,a,b");
    assert_eq!(
        events[3]["fields"],
        serde_json::json!({"id": "6", "name": "two\nlines", "note": "x"}),
        "a quoted newline joins the lines it spans"
    );
    assert_eq!(events[4]["parse_error"], "a quoted field is not closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stray_quote_in_a_csv_log_holds_500_lines_and_no_more() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.csv");
    tail.format = Format::Csv { columns: None };
    tail.max_line_bytes = 1 << 20;
    let mut lines = strings(&["id", "\"open"]);
    lines.extend((0..600).map(|n| n.to_string()));
    append(&fixture.log("x.csv"), &lines);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 102).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[0]["parse_error"], "a quoted field is not closed");
    assert_eq!(events[1]["fields"]["id"], "499");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_csv_file_first_seen_empty_has_its_header_read_past_a_byte_order_mark() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.csv");
    tail.format = Format::Csv { columns: None };
    let log = fixture.log("x.csv");
    fs::write(&log, "").unwrap();
    let running = fixture.start(tail.clone());
    let cursors = fixture.dir.path().join("state/cursors/cursors.json");
    let stored = || fs::read_to_string(&cursors).is_ok_and(|text| text.contains("cursor_hex"));
    assert!(eventually(WAIT, stored).await);
    running.stop().await;

    fs::write(&log, "\u{feff}id,name\n1,a\n").unwrap();
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(
        events[0]["fields"],
        serde_json::json!({"id": "1", "name": "a"})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csv_columns_from_the_config_name_the_fields_of_a_file_with_no_header() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.csv");
    tail.format = Format::Csv {
        columns: Some(strings(&["a", "b"])),
    };
    append(&fixture.log("x.csv"), &strings(&["1,2", "3"]));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[0]["fields"], serde_json::json!({"a": "1", "b": "2"}));
    assert_eq!(events[1]["parse_error"], "expected 2 fields, got 1");
}

/// A CRI line, time `00:00:<sec>`.
fn cri(sec: u32, stream: &str, tag: &str, text: &str) -> String {
    format!("2024-01-01T00:00:{sec:02}.000000000Z {stream} {tag} {text}")
}

/// A Docker json-file line, time `00:00:<sec>`.
fn docker(sec: u32, stream: &str, log: &str) -> String {
    serde_json::json!({
        "log": log,
        "stream": stream,
        "time": format!("2024-01-01T00:00:{sec:02}.000000000Z"),
    })
    .to_string()
}

/// A log under a kubelet-style folder, `pods/<pod folder>/<container>/<name>`, which the
/// pattern `pods/*/*/*.log` finds.
fn pod_log(fixture: &Fixture, pod_folder: &str, container: &str, name: &str) -> std::path::PathBuf {
    let dir = fixture.log("pods").join(pod_folder).join(container);
    fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cri_run_is_sent_before_a_line_that_is_not_cri_and_never_joined_across_it() {
    let fixture = Fixture::new();
    let log = pod_log(&fixture, "default_app-1_0a1b", "app", "0.log");
    let mut tail = fixture.tail_config("pods/*/*/*.log");
    tail.format = Format::Cri;
    append(
        &log,
        &[
            cri(1, "stdout", "P", "one"),
            "not a cri line".into(),
            cri(2, "stdout", "F", "two"),
        ],
    );
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), ["one", "not a cri line", "two"]);

    // A batch may end on any envelope, and what its cursor passes is not read again.
    let mut sent = envelopes(tail, 3).await;
    sent.retain(|envelope| !envelope.stream.0.ends_with("@listed"));
    for (i, envelope) in sent.iter().enumerate() {
        let cursor = u64::from_le_bytes(*envelope.cursor.0.first_chunk::<8>().unwrap());
        for later in sent[i + 1..].iter().filter_map(|e| e.record.as_ref()) {
            let offset = later.event["offset"].as_u64().unwrap();
            assert!(
                cursor <= offset,
                "a cursor of {cursor} was sent before {later:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cri_lines_are_unwrapped_with_the_pod_named_and_a_line_that_is_not_cri_goes_out_whole() {
    let fixture = Fixture::new();
    let log = pod_log(
        &fixture,
        "kube-system_coredns-abc_0a1b-2c3d",
        "coredns",
        "2.log",
    );
    let mut tail = fixture.tail_config("pods/*/*/*.log");
    tail.format = Format::Cri;
    let first = cri(1, "stdout", "F", "hello");
    append(
        &log,
        &[
            first.clone(),
            cri(2, "stderr", "P", "par"),
            cri(3, "stdout", "F", "between"),
            cri(4, "stderr", "P", "ti"),
            cri(5, "stderr", "F", "al"),
            "2024-01-01T00:00:06.000000000+00:00 stdout F other offset form".into(),
            "no tag here".into(),
            "2024-01-01T00:00:07Z stdin F odd stream".into(),
            cri(8, "stdout", "F", ""),
        ],
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 7).await);
    running.stop().await;

    assert_eq!(
        fixture.delivered(),
        [
            "hello",
            "between",
            "partial",
            "other offset form",
            "no tag here",
            "2024-01-01T00:00:07Z stdin F odd stream",
            ""
        ],
        "a stderr run is joined around a stdout line"
    );
    let events = file_events(&fixture);
    let pod = serde_json::json!({
        "namespace": "kube-system",
        "pod": "coredns-abc",
        "pod_uid": "0a1b-2c3d",
        "container": "coredns",
        "restart": 2,
    });
    let with_pod = |time: &str, stream: &str| {
        let mut fields = pod.clone();
        fields["time"] = time.into();
        fields["stream"] = stream.into();
        fields
    };
    assert_eq!(
        events[0]["fields"],
        with_pod("2024-01-01T00:00:01.000000000Z", "stdout")
    );
    assert_eq!(
        events[2]["fields"],
        with_pod("2024-01-01T00:00:02.000000000Z", "stderr"),
        "a joined line has the time of its first piece"
    );
    assert_eq!(
        events[2]["offset"],
        first.len() + 1,
        "a joined line is placed at its first piece"
    );
    assert_eq!(
        events[3]["fields"]["time"],
        "2024-01-01T00:00:06.000000000+00:00"
    );
    for (n, reason) in [
        (4, "the time is not RFC 3339"),
        (5, "the stream is neither stdout nor stderr"),
    ] {
        assert_eq!(events[n]["parse_error"], reason);
        assert_eq!(events[n]["fields"]["pod"], "coredns-abc");
        assert!(events[n]["fields"].get("time").is_none());
    }
    let times: Vec<Option<String>> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .map(|r| {
            r.time.map(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            })
        })
        .collect();
    assert_eq!(
        times,
        [
            Some("2024-01-01T00:00:01Z".to_owned()),
            Some("2024-01-01T00:00:03Z".to_owned()),
            Some("2024-01-01T00:00:02Z".to_owned()),
            Some("2024-01-01T00:00:06Z".to_owned()),
            None,
            None,
            Some("2024-01-01T00:00:08Z".to_owned()),
        ],
        "a record's time is its line's, and none for a line that did not parse"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn container_pieces_are_joined_and_a_line_past_the_limit_is_cut_and_marked() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    tail.max_line_bytes = 80;
    let (x, y, z) = ("x".repeat(30), "y".repeat(30), "z".repeat(30));
    // The euro sign is three bytes, split between two pieces as a runtime may split it.
    let euro = "\u{20ac}".as_bytes();
    let mut head = cri(8, "stdout", "P", "cost ").into_bytes();
    head.extend_from_slice(&euro[..2]);
    let mut tail_piece = cri(9, "stdout", "F", "").into_bytes();
    tail_piece.extend_from_slice(&euro[2..]);
    tail_piece.extend_from_slice(b" 5.");
    let mut file = Vec::new();
    for line in [
        cri(1, "stdout", "P", "aaaa").into_bytes(),
        cri(2, "stdout", "P", "bbbb").into_bytes(),
        cri(3, "stdout", "F", "cccc").into_bytes(),
        cri(4, "stdout", "P", &x).into_bytes(),
        cri(5, "stdout", "P", &y).into_bytes(),
        cri(6, "stdout", "F", &z).into_bytes(),
        cri(7, "stdout", "F", "after").into_bytes(),
        head,
        tail_piece,
    ] {
        file.extend_from_slice(&line);
        file.push(b'\n');
    }
    fs::write(fixture.log("a.log"), file).unwrap();
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 4).await);
    running.stop().await;

    let events = file_events(&fixture);
    assert_eq!(events[0]["message"], "aaaabbbbcccc");
    assert!(events[0].get("truncated").is_none());
    assert_eq!(events[1]["message"], format!("{x}{y}{}", &z[..20]));
    assert_eq!(events[1]["truncated"], true);
    assert_eq!(events[2]["message"], "after");
    assert!(events[2].get("truncated").is_none());
    assert_eq!(
        events[3]["message"], "cost \u{20ac} 5.",
        "a character split between pieces is whole once they are joined"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_mid_run_of_pieces_replays_the_whole_line_once() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    // The stop below has to land while the pieces are still held, however slow the delivery of "one".
    tail.piece_wait = Duration::from_secs(30);
    let one = cri(1, "stdout", "F", "one");
    append(
        &log,
        &[
            one.clone(),
            cri(2, "stdout", "P", "alpha-"),
            cri(3, "stdout", "P", "beta-"),
        ],
    );

    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), ["one"]);

    // The stored position is at the first piece, which was held and never sent.
    append(
        &log,
        &[
            cri(4, "stdout", "F", "gamma"),
            cri(5, "stdout", "F", "three"),
        ],
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), ["one", "alpha-beta-gamma", "three"]);
    assert_eq!(file_events(&fixture)[1]["offset"], one.len() + 1);
    let ids = line_ids(&fixture);
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pieces_with_no_last_piece_are_sent_after_the_wait_and_the_cursor_moves_on() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    append(
        &log,
        &[cri(1, "stdout", "P", "a"), cri(2, "stdout", "P", "b")],
    );
    let running = fixture.start(tail.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        fixture.delivered().is_empty(),
        "the pieces were sent before the wait"
    );
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    // The sink's file shows the run before the pipeline has stored the cursor behind it, and a
    // stop in that gap replays the run.
    let end = fs::metadata(&log).unwrap().len();
    assert!(eventually(WAIT, || fixture.stored_offsets() == [end]).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), ["ab"]);

    append(&log, &[cri(3, "stdout", "F", "c")]);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        ["ab", "c"],
        "a sent run was read again"
    );
}

/// Writes a batch, then takes `stall` to answer, as a sink does when its sync is slow.
struct SlowAck {
    inner: FileSink,
    stall: Duration,
}

impl Sink for SlowAck {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let delivery = self.inner.deliver(batch, deadline).await;
            tokio::time::sleep(self.stall).await;
            delivery
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_written_but_not_acknowledged_by_the_stop_is_sent_again() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    append(
        &log,
        &[cri(1, "stdout", "P", "a"), cri(2, "stdout", "P", "b")],
    );
    let slow = || {
        Arc::new(SlowAck {
            inner: FileSink::new(NdjsonFile::new(
                fixture.out(),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            )),
            stall: Duration::from_secs(2),
        })
    };
    let config = PipelineConfig {
        stop_grace: Duration::from_millis(200),
        ..pipeline_config()
    };
    let running = fixture.start_with(tail.clone(), slow(), config);
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), ["ab"]);

    append(&log, &[cri(3, "stdout", "F", "c")]);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        ["ab", "abc"],
        "the run was written but its cursor was never stored"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn container_lines_are_joined_from_their_pieces_before_multiline_joins_records() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    tail.multiline = Some(multiline(100, 200));
    append(
        &fixture.log("a.log"),
        &[
            cri(1, "stdout", "P", "2024-01-01 ERR"),
            cri(2, "stdout", "F", " boom"),
            cri(3, "stdout", "F", "  at a.b"),
            cri(4, "stdout", "F", "2024-01-02 next"),
        ],
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        ["2024-01-01 ERR boom\n  at a.b", "2024-01-02 next"]
    );
    let events = file_events(&fixture);
    assert_eq!(events[0]["offset"], 0);
    assert_eq!(
        events[0]["fields"]["time"],
        "2024-01-01T00:00:01.000000000Z"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_first_piece_of_a_line_that_finished_behind_a_held_record() {
    // A stdout line begins, a stderr line is held as a multiline record, then the stdout
    // line ends. Neither the record nor its cursor may pass the first stdout piece.
    let cases = [
        (
            "the line begins a record",
            1,
            "2024-01-01 abcd",
            [
                cri(1, "stdout", "P", "2024-01-01 ab"),
                cri(2, "stderr", "F", "2024-01-02 err"),
                cri(3, "stdout", "F", "cd"),
            ],
        ),
        (
            "the line joins the record",
            0,
            "2024-01-02 err\nabcd",
            [
                cri(1, "stdout", "P", "ab"),
                cri(2, "stderr", "F", "2024-01-02 err"),
                cri(3, "stdout", "F", "cd"),
            ],
        ),
    ];
    for (label, sent_before, whole, lines) in cases {
        let fixture = Fixture::new();
        let log = fixture.log("a.log");
        let mut tail = fixture.tail_config("*.log");
        tail.format = Format::Cri;
        tail.multiline = Some(multiline(100, 60_000));
        append(&log, &lines);

        let running = fixture.start(tail.clone());
        assert!(
            eventually(WAIT, || fixture.delivered().len() >= sent_before).await,
            "{label}: nothing delivered"
        );
        // Long enough for a record that should be held to show up wrongly.
        tokio::time::sleep(Duration::from_millis(400)).await;
        running.stop().await;
        assert_eq!(fixture.delivered().len(), sent_before, "{label}");

        append(&log, &[cri(9, "stdout", "F", "2024-01-03 z")]);
        let running = fixture.start(tail);
        let found = eventually(WAIT, || {
            fixture.delivered().iter().any(|message| message == whole)
        })
        .await;
        running.stop().await;
        assert!(found, "{label}: {:?}", fixture.delivered());
    }
}

/// The cursor waits at the error line, between two pieces of the cut one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rest_of_a_cut_container_line_is_dropped_with_the_cursor_held_inside_it() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    tail.max_line_bytes = 60;
    tail.piece_wait = WAIT * 10;
    let piece = |sec: u32, ch: char| cri(sec, "stdout", "P", &ch.to_string().repeat(19));
    append(&log, &[piece(1, 'a'), cri(2, "stderr", "P", "held ")]);
    append(&log, &[piece(3, 'b'), piece(4, 'c'), piece(5, 'd')]);
    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 1).await);
    let first = cri(1, "stdout", "P", &"a".repeat(19)).len() as u64 + 1;
    assert!(eventually(WAIT, || fixture.stored_offsets() == [first]).await);
    running.stop().await;

    let running = fixture.start(tail);
    // The cut line's last piece is past the line limit too.
    append(&log, &[cri(6, "stdout", "F", &"e".repeat(90))]);
    append(
        &log,
        &[cri(7, "stdout", "F", "next"), cri(8, "stderr", "F", "back")],
    );
    let ended = || fixture.delivered().last().is_some_and(|m| m == "held back");
    assert!(eventually(WAIT, ended).await, "{:?}", fixture.delivered());
    running.stop().await;
    let cut = format!("{}{}{}ddd", "a".repeat(19), "b".repeat(19), "c".repeat(19));
    assert_eq!(fixture.delivered(), [cut.as_str(), "next", "held back"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_container_line_whose_end_is_torn_leaves_the_next_one_whole() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    tail.max_line_bytes = 60;
    tail.piece_wait = WAIT * 10;
    let pieces = (1..=4).map(|sec| cri(sec, "stdout", "P", &"a".repeat(19)));
    append(&log, &pieces.collect::<Vec<_>>());
    append(&log, &["torn".to_owned(), cri(6, "stdout", "F", "next")]);
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), [&*"a".repeat(60), "torn", "next"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_container_line_past_the_limit_is_sent_at_once_and_the_rest_of_it_dropped() {
    let fixture = Fixture::new();
    let log = fixture.log("a.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::Cri;
    // A whole CRI line of a 19 byte piece is 59 bytes, so the limit cuts the run, not the line.
    tail.max_line_bytes = 60;
    // A slow runner must not reach the wait before "d", which would send the run uncut.
    tail.piece_wait = WAIT * 10;
    let piece = |sec: u32, ch: char| cri(sec, "stdout", "P", &ch.to_string().repeat(19));
    append(&log, &[piece(1, 'a'), piece(2, 'b'), piece(3, 'c')]);
    let running = fixture.start(tail.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fixture.delivered().is_empty(), "the run is under the limit");

    append(&log, &[piece(4, 'd')]);
    assert!(
        eventually(WAIT, || fixture.delivered().len() == 1).await,
        "a full line waited for its last piece: {:?}",
        fixture.delivered()
    );
    // A restart inside the line, then one after a piece of it was dropped, then one with the cursor
    // held inside it by a line of the other stream once it has ended.
    let size = || fs::metadata(&log).unwrap().len();
    assert!(eventually(WAIT, || fixture.stored_offsets() == [size()]).await);
    running.stop().await;
    let running = fixture.start(tail.clone());
    append(&log, &[cri(5, "stdout", "P", "eeee")]);
    assert!(eventually(WAIT, || fixture.stored_offsets() == [size()]).await);
    running.stop().await;
    let running = fixture.start(tail.clone());
    append(
        &log,
        &[
            cri(6, "stderr", "P", "held "),
            cri(6, "stdout", "F", "ffff"),
            cri(7, "stdout", "F", "next"),
        ],
    );
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    running.stop().await;
    let running = fixture.start(tail.clone());
    append(&log, &[cri(8, "stderr", "F", "back")]);
    assert!(
        eventually(WAIT, || fixture
            .delivered()
            .last()
            .is_some_and(|last| last == "held back"))
        .await,
        "{:?}",
        fixture.delivered()
    );
    assert!(eventually(WAIT, || fixture.stored_offsets() == [size()]).await);
    running.stop().await;
    let cut = format!("{}{}{}ddd", "a".repeat(19), "b".repeat(19), "c".repeat(19));
    // The cursor waited at "held", so "next" comes again, and nothing else does.
    let sent = [cut.as_str(), "next", "next", "held back"];
    assert_eq!(fixture.delivered(), sent);
    assert_eq!(file_events(&fixture)[0]["truncated"], true);

    let running = fixture.start(tail);
    append(&log, &[cri(9, "stdout", "F", "last")]);
    let is_last = || fixture.delivered().last().is_some_and(|m| m == "last");
    assert!(eventually(WAIT, is_last).await, "{:?}", fixture.delivered());
    running.stop().await;
    let after = &fixture.delivered()[sent.len()..];
    assert_eq!(after, ["last"], "a sent line was read again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn docker_json_lines_are_unwrapped_and_pieces_end_at_a_newline() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::DockerJson;
    append(
        &fixture.log("c-json.log"),
        &[
            docker(1, "stdout", "hello\n"),
            docker(2, "stderr", "par"),
            docker(3, "stdout", "between\n"),
            docker(4, "stderr", "tial\n"),
            "not json at all".into(),
            docker(6, "stdin", "odd\n"),
            docker(7, "stdout", "\n"),
        ],
    );
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 6).await);
    running.stop().await;

    assert_eq!(
        fixture.delivered(),
        [
            "hello",
            "between",
            "partial",
            "not json at all",
            &docker(6, "stdin", "odd\n"),
            ""
        ]
    );
    let events = file_events(&fixture);
    assert_eq!(
        events[2]["fields"],
        serde_json::json!({"time": "2024-01-01T00:00:02.000000000Z", "stream": "stderr"}),
        "no pod fields for Docker"
    );
    assert!(
        events[3]["parse_error"]
            .as_str()
            .is_some_and(|e| e.starts_with("not a json-file line"))
    );
    assert!(events[3].get("fields").is_none());
    assert_eq!(
        events[4]["parse_error"],
        "the stream is neither stdout nor stderr"
    );
}

const DNS_HEADER: [&str; 12] = [
    "DNS Server log file creation at 4/11/2026 8:30:00 AM",
    "Log file wrap at 4/11/2026 8:31:00 AM",
    "",
    "Message logging key (for packets - other items use a subset of these fields):",
    "\tField #  Information         Values",
    "\t-------  -----------         ------",
    "\t   1     Protocol            UDP",
    "4/11/2026 8:33:36 AM 0518 EVENT   The DNS server has started.",
    "4/11/2026 8:33:36 AM 09B8 PACKET  0000022041EED460 UDP Rcv 192.168.56.1    edaa   Q [2001   D   NOERROR] A      (7)example(3)com(0)",
    "UDP question info at 0000022041EED460",
    "Socket = 680",
    "Remote addr 192.168.56.1, port 48210",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_windows_dns_debug_log_makes_a_record_of_each_packet_line_and_drops_the_rest() {
    let fixture = Fixture::new();
    let log = fixture.log("dns.log");
    let mut tail = fixture.tail_config("*.log");
    tail.format = Format::WindowsDnsDebug {
        date_order: DateOrder::Mdy,
    };
    let response = "4/11/2026 8:33:36 AM 09B8 PACKET  0000022041EED460 UDP Snd 192.168.56.1    edaa R Q [8081   DR  NOERROR] A      (7)example(3)com(0)";
    let unreadable = "4/11/2026 8:33:37 AM 09B8 PACKET  Response packet 0000022041EED460 does not match any outstanding query";
    let mut written = strings(&DNS_HEADER);
    written.push(response.to_owned());
    written.push(unreadable.to_owned());
    append(&log, &written);

    let running = fixture.start(tail.clone());
    assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        [DNS_HEADER[8], response, unreadable],
        "the header, the event and the Details dump are not records"
    );
    let events = file_events(&fixture);
    assert_eq!(
        events[0]["dns"]["question"],
        serde_json::json!({"name": "example.com", "type": "A"})
    );
    assert_eq!(events[0]["source"]["ip"], "192.168.56.1");
    assert_eq!(events[0]["network"]["direction"], "inbound");
    assert_eq!(events[1]["dns"]["type"], "answer");
    assert_eq!(events[1]["destination"]["ip"], "192.168.56.1");
    assert!(events[1].get("source").is_none());
    assert_eq!(
        events[2]["parse_error"],
        "PACKET is not followed by a packet id"
    );
    assert!(events[2].get("dns").is_none());
    // The line's own real time, in the host's offset.
    let times: Vec<_> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .map(|r| r.time)
        .collect();
    for time in &times[..2] {
        let time = time.expect("a packet line has a time");
        assert_eq!(
            (time.month() as u8, time.day(), time.hour(), time.minute()),
            (4, 11, 8, 33)
        );
        assert_eq!(time.second(), 36);
    }
    assert_eq!(times[2], None, "a line that does not parse has no time");

    // The dropped lines moved the cursor, so a restart does not read them again.
    append(&log, &strings(&["Message:", DNS_HEADER[8]]));
    let running = fixture.start(tail);
    assert!(eventually(WAIT, || fixture.delivered().len() == 4).await);
    running.stop().await;
    assert_eq!(fixture.delivered().len(), 4);
}

/// Handles this process holds on `path`, where the OS lists them.
fn handles_on(path: &std::path::Path) -> Option<usize> {
    let fds = fs::read_dir("/proc/self/fd").ok()?;
    Some(
        fds.filter_map(Result::ok)
            .filter(|fd| fs::read_link(fd.path()).is_ok_and(|target| target == path))
            .count(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_file_is_closed_and_a_line_finished_after_it_arrives_whole_once() {
    use std::io::Write as _;

    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("a", 0..3));
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"half")
        .unwrap();
    let mut config = fixture.tail_config("*.log");
    config.close_after_idle_polls = 3;
    let running = fixture.start(config);
    assert!(
        eventually(WAIT, || fixture.delivered().len() == 3).await,
        "the three whole lines arrive"
    );
    if handles_on(&log).is_some() {
        assert!(
            eventually(WAIT, || handles_on(&log) == Some(0)).await,
            "the quiet file is closed"
        );
    }

    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b" done\n")
        .unwrap();
    append(&log, &lines("b", 0..2));
    let all_in = eventually(WAIT, || fixture.delivered().len() >= 6).await;
    running.stop().await;

    assert!(all_in, "the reopened file is read");
    assert_eq!(
        fixture.delivered(),
        vec![
            "a-00000",
            "a-00001",
            "a-00002",
            "half done",
            "b-00000",
            "b-00001"
        ],
        "the finished line arrives whole, and nothing twice"
    );
}

/// Each file the tail has opened. Emptied, it is lent.
static LENT: Mutex<Vec<Arc<Mutex<Option<fs::File>>>>> = Mutex::new(Vec::new());

struct Offer(Arc<Mutex<Option<fs::File>>>, fs::File);

impl Lease for Offer {
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
        use std::io::{Read as _, Seek as _};
        let mut read = 0;
        self.with(&mut |mut file| {
            file.seek(io::SeekFrom::Start(offset))?;
            read = file.read(buffer)?;
            Ok(())
        })?;
        Ok(read)
    }

    fn with(&self, run: &mut dyn FnMut(&fs::File) -> io::Result<()>) -> io::Result<()> {
        run(self
            .0
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| io::Error::other("lent"))?)
    }

    fn is_lent(&self) -> bool {
        self.0.lock().unwrap().is_none()
    }

    fn follow(&self) -> io::Result<fs::File> {
        self.1.try_clone()
    }

    fn renew(&self) {}
}

fn lend(path: &Path, _links: Links) -> io::Result<Option<Box<dyn Lease>>> {
    let file = Arc::new(Mutex::new(Some(fs::File::open(path)?)));
    LENT.lock().unwrap().push(Arc::clone(&file));
    Ok(Some(Box::new(Offer(file, fs::File::open(path)?))))
}

fn take_all() {
    let lent = std::mem::take(&mut *LENT.lock().unwrap());
    assert!(
        !lent.is_empty(),
        "the tail opens its files through the lender"
    );
    for file in lent {
        *file.lock().unwrap() = None;
    }
}

/// Whether another program has the next file the tail opens.
static IS_BUSY: AtomicBool = AtomicBool::new(false);

fn lend_when_free(path: &Path, links: Links) -> io::Result<Option<Box<dyn Lease>>> {
    let lent = lend(path, links)?;
    if IS_BUSY.swap(false, Ordering::Relaxed) {
        take_all();
    }
    Ok(lent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_busy_at_the_first_listing_is_read_from_its_end_later() {
    set_lender(lend_when_free);
    for identity in [Identity::Native, Identity::Fingerprint] {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        append(&log, &lines("old", 0..200));
        let mut config = fixture.tail_config("*.log");
        config.start = Start::Now;
        config.identity = identity;
        IS_BUSY.store(true, Ordering::Relaxed);
        let running = fixture.start(config);
        assert!(eventually(WAIT, || !fixture.stored_offsets().is_empty()).await);
        append(&log, &lines("new", 0..1));
        let is_in = eventually(WAIT, || fixture.delivered() == ["new-00000"]).await;
        running.stop().await;
        assert!(is_in, "{identity:?}: {:?}", fixture.delivered().first());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lent_file_is_taken_back_in_the_middle_of_a_line_and_after_a_rename() {
    use std::io::Write as _;

    set_lender(lend);
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    fs::write(&log, "").unwrap();
    let mut config = fixture.tail_config("*.log*");
    config.start = Start::Now;
    // Long, so only taking the file back can bring on the listing that finds the new one.
    config.scan = Duration::from_secs(600);
    let running = fixture.start(config);
    assert!(
        eventually(WAIT, || !LENT.lock().unwrap().is_empty()).await,
        "the tail offers its files"
    );
    // It is lent before the tail reads its size, and what is written in between is history.
    assert!(eventually(WAIT, || fixture.has_listed()).await);
    fs::write(&log, "one\nha").unwrap();
    assert!(eventually(WAIT, || fixture.delivered() == ["one"]).await);

    take_all();
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"lf\nthree\n")
        .unwrap();
    assert!(
        eventually(WAIT, || fixture.delivered() == ["one", "half", "three"]).await,
        "the file taken back is read on from the half line: {:?}",
        fixture.delivered()
    );

    let moved = fixture.log("app.log.1");
    fs::rename(&log, &moved).unwrap();
    append(&moved, &lines("four", 0..1));
    let made = fixture.log("made");
    append(&made, &lines("five", 0..1));
    fs::rename(&made, &log).unwrap();
    take_all();
    assert!(eventually(WAIT, || fixture.delivered().len() >= 5).await);

    // Moved to where no pattern looks, with a line the tail has not read.
    append(&log, &lines("six", 0..1));
    fs::rename(&log, fixture.dir.path().join("archived.log")).unwrap();
    take_all();
    let all_in = eventually(WAIT, || fixture.delivered().len() >= 6).await;
    running.stop().await;

    let mut got = fixture.delivered();
    got.sort();
    assert!(all_in, "{got:?}");
    let want = [
        "five-00000",
        "four-00000",
        "half",
        "one",
        "six-00000",
        "three",
    ];
    assert_eq!(got, want);
}
