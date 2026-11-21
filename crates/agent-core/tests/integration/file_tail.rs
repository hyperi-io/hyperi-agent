// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/file_tail.rs
// Purpose:   File tail behaviour: patterns, rotation, rewrites, encodings, identity, links
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs::{self, File};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use agent_core::file_tail::Links;
use agent_core::file_tail::{Format, Identity, Multiline, Start};

use crate::common::{Fixture, append, eventually, lines, read_records, regex};

/// The events of the records a file source wrote, in order.
fn file_events(fixture: &Fixture) -> Vec<serde_json::Value> {
    read_records(&fixture.out())
        .into_iter()
        .filter(|r| r.source.kind == "file")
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

/// The ids of the records a file source wrote for lines, gap records left out.
fn line_ids(fixture: &Fixture) -> Vec<String> {
    read_records(&fixture.out())
        .into_iter()
        .filter(|r| r.source.kind == "file" && r.event.get("gap").is_none())
        .map(|r| r.id)
        .collect()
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 20).await);

    // Lines written just before the rename, then the rename, then a fresh file.
    let late = lines("late", 0..10);
    append(&log, &late);
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    let after = lines("after", 0..10);
    append(&log, &after);

    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 40).await);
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
async fn a_truncated_file_is_read_again_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let running = fixture.start(fixture.tail_config("*.log"));

    append(&log, &lines("old", 0..30));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 30).await);

    fs::write(&log, b"").unwrap();
    append(&log, &lines("new", 0..3));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 34).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 3).await);
    running.stop().await;
    let first = line_ids(&fixture);

    // With the cursors gone the file is read again from its start.
    fs::remove_dir_all(fixture.dir.path().join("state").join("cursors")).unwrap();
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 6).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
    running.stop().await;

    let records: Vec<_> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| r.source.kind == "file")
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
    tokio::time::sleep(Duration::from_millis(200)).await;
    append(&log, &lines("live", 0..2));
    append(&fixture.log("later.log"), &lines("later", 0..2));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 4).await);
    running.stop().await;

    let mut delivered = fixture.delivered();
    delivered.sort();
    assert_eq!(
        delivered,
        vec!["later-00000", "later-00001", "live-00000", "live-00001"]
    );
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 4).await);
    running.stop().await;

    let mut delivered = fixture.delivered();
    delivered.sort();
    assert_eq!(delivered, vec!["first", "h\u{e9}llo", "second", "world"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_untouched_for_longer_than_ignore_older_is_not_read() {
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
    append(&fixture.log("fresh.log"), &lines("fresh", 0..2));

    let mut tail = fixture.tail_config("*.log");
    tail.ignore_older = Some(Duration::from_secs(3600));
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["fresh-00000", "fresh-00001"]);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 10).await);

    // Truncated and refilled in one write, so the size never drops below the read position.
    let rewritten: String = lines("new", 0..20).join("\n") + "\n";
    fs::write(&log, rewritten).unwrap();
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 31).await);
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

    let running = fixture.start(tail.clone());
    assert!(
        eventually(Duration::from_secs(10), || count("only-a") == 3
            && count("only-b") == 3)
        .await,
        "both files read: {:?}",
        fixture.delivered()
    );
    running.stop().await;

    append(&a, &lines("later-a", 0..2));
    append(&b, &lines("later-b", 0..2));
    let running = fixture.start(tail);
    assert!(
        eventually(Duration::from_secs(10), || count("later-a") == 2
            && count("later-b") == 2)
        .await
    );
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
    let running = fixture.start(tail);

    append(&log, &lines("short", 0..3));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fixture.delivered().is_empty(), "read before 1024 bytes");

    append(&log, &lines("grown", 0..100));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 103).await);
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    append(&fixture.log("app.log.1"), &lines("late", 0..2));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 105).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 3).await);
    running.stop().await;
    assert_eq!(fixture.stored_streams().len(), 1);

    fs::remove_file(&log).unwrap();
    tail.clean_removed = Duration::from_millis(100);
    let running = fixture.start(tail);
    assert!(
        eventually(Duration::from_secs(10), || fixture
            .stored_streams()
            .is_empty())
        .await
    );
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
    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);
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
    assert!(eventually(Duration::from_secs(10), || !followed.delivered().is_empty()).await);
    running.stop().await;
    assert_eq!(followed.delivered(), vec!["secret"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_replaced_while_the_agent_was_stopped_is_read_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("old", 0..10));
    let tail = fixture.tail_config("*.log");
    let running = fixture.start(tail.clone());
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 10).await);
    running.stop().await;

    // The same file, rewritten longer than the stored offset while nothing was watching.
    fs::write(&log, lines("new", 0..20).join("\n") + "\n").unwrap();
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 31).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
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
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 150).await);

    fs::write(&log, lines("new", 0..110).join("\n") + "\n").unwrap();
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 261).await);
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
        eventually(Duration::from_secs(20), || fixture.delivered().len() >= 120).await,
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
    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);

    // Renamed out of the pattern, it goes quiet and is released.
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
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
            eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await,
            "{links:?}: the scan never finished"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        running.stop().await;
        assert_eq!(fixture.delivered(), vec!["plain"], "{links:?}");
    }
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
    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);

    let logs = fixture.dir.path().join("logs");
    fs::rename(&logs, fixture.dir.path().join("logs.moved")).unwrap();
    symlink(&outside, &logs).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["inside"]);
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

    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);
    assert_eq!(
        fixture.delivered(),
        vec!["2024-01-01 ERROR boom\n  at a.b\n  at c.d"],
        "the record still being joined was sent early"
    );
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["2024-01-01 one\n a"]);

    // The stored position is at the start of "two", which was held and never sent.
    append(&log, &strings(&[" c", "2024-01-01 three"]));
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 73).await);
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 74).await);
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
    tokio::time::sleep(Duration::from_millis(200)).await;
    append(&log, &strings(&["2024-01-01 00:00:09 PUT /z"]));
    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);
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
            "5,\"open,x",
        ]),
    );
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 4).await);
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
    assert_eq!(events[3]["parse_error"], "a quoted field is not closed");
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
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() == 2).await);
    running.stop().await;
    let events = file_events(&fixture);
    assert_eq!(events[0]["fields"], serde_json::json!({"a": "1", "b": "2"}));
    assert_eq!(events[1]["parse_error"], "expected 2 fields, got 1");
}
