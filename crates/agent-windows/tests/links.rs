// Project:   hyperi-agent
// File:      crates/agent-windows/tests/links.rs
// Purpose:   The file tail's link rules on Windows: junction owners, swapped folders, hard links
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The file tail with the Windows link check installed, over junctions `mklink` makes and
//! owners `icacls` sets. Setting another account as owner needs an administrator.

#![cfg(windows)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use agent_core::file_tail::set_link_check;
use agent_windows::links::CHECK;

use common::Tail;

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J: {status}");
}

/// Makes `sid` the owner of the link itself, not of what it points to.
fn set_link_owner(link: &Path, sid: &str) {
    let status = Command::new("icacls")
        .arg(link)
        .args(["/setowner", sid, "/L"])
        .status()
        .unwrap();
    assert!(status.success(), "icacls /setowner {sid}: {status}");
}

fn write_log(path: &Path, line: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("{line}\n")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_junction_on_the_fixed_part_is_followed_only_when_a_trusted_account_owns_it() {
    set_link_check(CHECK);
    // (owner set on the junction, followed). Left alone, the junction's owner is the
    // administrator running the test.
    let cases = [
        (None, true),
        (Some("*S-1-5-18"), true),
        (Some("*S-1-5-32-544"), true),
        (Some("*S-1-5-32-545"), false),
        (Some("*S-1-1-0"), false),
    ];
    for (owner, followed) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_log(&dir.path().join("target").join("app.log"), "linked");
        write_log(&dir.path().join("plain").join("app.log"), "plain");
        let link = dir.path().join("junction");
        junction(&link, &dir.path().join("target"));
        if let Some(sid) = owner {
            set_link_owner(&link, sid);
        }

        let mut tail = Tail::start(&[link.join("*.log"), dir.path().join("plain").join("*.log")]);
        let want: &[&str] = if followed {
            &["linked", "plain"]
        } else {
            &["plain"]
        };
        assert!(
            tail.until(Duration::from_secs(10), |got| got.len() >= want.len())
                .await,
            "{owner:?}: nothing read"
        );
        let mut got = tail.stop_after(Duration::from_millis(300)).await;
        got.sort();
        assert_eq!(got, want, "{owner:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_swapped_for_a_junction_after_the_start_and_a_hard_linked_file_are_not_read() {
    set_link_check(CHECK);
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    write_log(&plain.join("app.log"), "plain");
    write_log(
        &dir.path().join("elsewhere").join("secret.txt"),
        "hard-linked",
    );
    fs::hard_link(
        dir.path().join("elsewhere").join("secret.txt"),
        plain.join("linked.log"),
    )
    .unwrap();
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).unwrap();
    write_log(&dir.path().join("outside").join("secret.log"), "outside");

    let mut tail = Tail::start(&[plain.join("*.log"), logs.join("*.log")]);
    assert!(
        tail.until(Duration::from_secs(10), |got| !got.is_empty())
            .await,
        "nothing read"
    );
    fs::rename(&logs, dir.path().join("logs.moved")).unwrap();
    junction(&logs, &dir.path().join("outside"));
    // Once a file made after the swap is read, a listing has seen the junction.
    write_log(&plain.join("later.log"), "later");
    assert!(
        tail.until(Duration::from_secs(10), |got| got.len() == 2)
            .await,
        "no listing after the swap"
    );

    assert_eq!(
        tail.stop_after(Duration::from_millis(400)).await,
        vec!["plain", "later"]
    );
}
