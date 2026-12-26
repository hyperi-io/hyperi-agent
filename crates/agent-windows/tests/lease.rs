// Project:   hyperi-agent
// File:      crates/agent-windows/tests/lease.rs
// Purpose:   Other programs can write to a file the agent reads, sharing it or not
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Other programs can write to a file the agent reads, sharing it or not.

#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "a failed unwrap is the test failing")]

mod common;

use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use agent_core::file_tail::{Lease, Links, set_lender, set_link_check};
use agent_windows::lease::open;
use agent_windows::links::CHECK;

use common::Tail;

const WAIT: Duration = Duration::from_secs(30);

/// Runs `script` in Windows PowerShell with `$log` set, and returns how many writes it says
/// failed.
async fn failures(log: &Path, script: &str) -> String {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $log = '{}'; $failed = 0; {script}; \"failed $failed\"",
        log.display()
    );
    tokio::task::spawn_blocking(move || {
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        let complaint = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{complaint}");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    })
    .await
    .unwrap()
}

fn numbered(count: usize) -> Vec<String> {
    (1..=count).map(|n| format!("line-{n}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_content_never_fails_beside_the_tail_and_each_line_is_read_once() {
    set_link_check(CHECK);
    set_lender(open);
    // (milliseconds between writes, writes).
    for (gap, count) in [(0, 300), (20, 60)] {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        fs::write(&log, "").unwrap();
        let mut tail =
            Tail::start_with(std::slice::from_ref(&log), Duration::from_millis(250), 1024);
        tokio::time::sleep(Duration::from_millis(600)).await;
        let script = format!(
            "foreach ($n in 1..{count}) {{ try {{ Add-Content -Encoding ascii $log \"line-$n\" }} catch {{ $failed++ }}; Start-Sleep -Milliseconds {gap} }}"
        );
        assert_eq!(failures(&log, &script).await, "failed 0", "gap {gap} ms");
        assert!(
            tail.until(WAIT, |got| got.len() >= count).await,
            "gap {gap} ms: lines are missing"
        );
        assert_eq!(
            tail.stop_after(Duration::from_millis(600)).await,
            numbered(count),
            "gap {gap} ms"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_stopped_by_a_full_queue_does_not_hold_up_another_program() {
    set_link_check(CHECK);
    set_lender(open);
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(&log, numbered(50).join("\n") + "\n").unwrap();
    let mut tail = Tail::start_with(std::slice::from_ref(&log), Duration::from_millis(50), 1);
    tokio::time::sleep(Duration::from_millis(600)).await;

    let write = "try { Add-Content -Encoding ascii $log 'line-51' } catch { $failed++ }";
    let said = tokio::time::timeout(WAIT, failures(&log, write)).await;
    assert_eq!(said.expect("the write is held up"), "failed 0");
    assert!(tail.until(WAIT, |got| got.len() >= 51).await);
    assert_eq!(
        tail.stop_after(Duration::from_millis(300)).await,
        numbered(51)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_rotated_between_add_content_writes_loses_and_repeats_nothing() {
    set_link_check(CHECK);
    set_lender(open);
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(&log, "").unwrap();
    let mut tail = Tail::start_with(
        &[dir.path().join("app.log*")],
        Duration::from_millis(250),
        1024,
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    let script = "foreach ($n in 1..90) { \
        try { Add-Content -Encoding ascii $log \"line-$n\"; \
        if ($n % 30 -eq 0) { Move-Item $log \"$log.$n\" } } catch { $failed++ }; \
        Start-Sleep -Milliseconds 20 }";
    assert_eq!(failures(&log, script).await, "failed 0");
    assert!(
        tail.until(WAIT, |got| got.len() >= 90).await,
        "lines are missing"
    );
    let mut got = tail.stop_after(Duration::from_millis(600)).await;
    let mut want = numbered(90);
    got.sort();
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn a_leased_file_goes_to_the_next_program_and_is_shared_with_one_that_has_it_already() {
    let dir = tempfile::tempdir().unwrap();
    // Past the 260 characters a Win32 call takes with no prefix.
    let folder = dir.path().join("d".repeat(150)).join("e".repeat(150));
    fs::create_dir_all(&folder).unwrap();
    let path = folder.join("app.log");
    let moved = folder.join("app.log.1");
    fs::write(&path, "one\n").unwrap();
    let append = || fs::OpenOptions::new().append(true).open(&path).unwrap();
    let alone = || fs::OpenOptions::new().write(true).share_mode(0).open(&path);
    let text = |lease: &dyn Lease, from: u64| {
        let mut buffer = [0; 64];
        let read = lease.read_at(&mut buffer, from).unwrap();
        String::from_utf8_lossy(&buffer[..read]).into_owned()
    };

    let lease = open(&path, Links::Skip).unwrap().unwrap();
    assert_eq!(text(&*lease, 0), "one\n");
    assert_eq!(text(&*lease, 4), "");
    let mut writer = append();
    assert!(
        lease.is_lent(),
        "it is let go at the open, before any write"
    );
    assert!(lease.read_at(&mut [0; 8], 0).is_err());
    writer.write_all(b"two\n").unwrap();
    fs::rename(&path, &moved).unwrap();
    let followed = std::io::read_to_string(lease.follow().unwrap()).unwrap();
    assert_eq!(followed, "one\ntwo\n", "the file is found by its id");
    fs::rename(&moved, &path).unwrap();

    // The writer still has the file, so this lease is let go only for an open it would refuse.
    let lease = open(&path, Links::Skip).unwrap().unwrap();
    let started = Instant::now();
    for _ in 0..20 {
        writer.write_all(b"two\n").unwrap();
        fs::rename(&path, &moved).unwrap();
        fs::rename(&moved, &path).unwrap();
        lease.renew();
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a rename waited"
    );
    assert!(!lease.is_lent());
    assert_eq!(text(&*lease, 4), "two\n".repeat(16), "a buffer's worth");
    drop(writer);
    drop(alone().expect("the lease lets go"));
    assert!(lease.is_lent());

    let held = alone().unwrap();
    let busy = open(&path, Links::Skip).err().unwrap();
    assert_eq!(busy.raw_os_error(), Some(32), "{busy}");
    drop(held);
    drop(open(&path, Links::Skip).unwrap().unwrap());
    drop(alone().expect("a dropped lease has closed the file"));
    fs::remove_file(&path).unwrap();
    assert!(lease.follow().is_err(), "a deleted file is gone");
}

#[test]
fn a_file_that_many_writes_left_unlocked_is_let_go_again_with_no_poll() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    fs::write(&path, "").unwrap();
    let mut writer = fs::OpenOptions::new().append(true).open(&path).unwrap();
    let lease = open(&path, Links::Skip).unwrap().unwrap();
    for _ in 0..50 {
        writer.write_all(b"line\n").unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    drop(writer);
    let started = Instant::now();
    let alone = || fs::OpenOptions::new().write(true).share_mode(0).open(&path);
    while let Err(e) = alone() {
        assert!(started.elapsed() < WAIT, "never let go: {e}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(lease.is_lent());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_that_mixes_writers_and_archives_its_log_and_a_file_on_a_share_are_read() {
    set_link_check(CHECK);
    set_lender(open);
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(&log, "").unwrap();
    let shared = dir.path().join("shared.log");
    fs::write(&shared, "from a share\n").unwrap();
    let local = shared.display().to_string();
    let (drive, rest) = local.split_once(':').unwrap();
    let mut tail = Tail::start_with(
        &[log.clone(), format!(r"\\localhost\{drive}${rest}").into()],
        Duration::from_millis(250),
        1024,
    );
    assert!(tail.until(WAIT, |got| got == ["from a share"]).await);
    // The pause puts each pair of writes after a poll, when the tail has the file. The last
    // pair is archived where no pattern looks before the tail can have read it.
    let archive = dir.path().join("archive");
    fs::create_dir(&archive).unwrap();
    let script = format!(
        "foreach ($n in 1..20) {{ Start-Sleep -Milliseconds 300; \
        \"line-$(2 * $n - 1)\" | Out-File -Append -Encoding ascii $log; \
        try {{ Add-Content -Encoding ascii $log \"line-$(2 * $n)\" }} catch {{ $failed++ }} }}; \
        Move-Item $log '{}'",
        archive.display()
    );
    assert_eq!(failures(&log, &script).await, "failed 0");
    assert!(
        tail.until(WAIT, |got| got.len() >= 41).await,
        "lines are missing"
    );
    let got = tail.stop_after(Duration::from_millis(300)).await;
    assert_eq!(got[1..], numbered(40));
}
