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

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_core::cursor::Cursors;
use agent_core::file_tail::{
    Encoding, FileTailConfig, FileTailSource, Format, Identity, Links, Start, set_link_check,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::source_stats::SourceRegistry;
use agent_windows::links::CHECK;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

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

/// A file tail over `patterns`, links not followed, and the messages it has sent.
struct Tail {
    shutdown: CancellationToken,
    out: mpsc::Receiver<Envelope>,
    task: JoinHandle<Result<(), SourceError>>,
    messages: Vec<String>,
}

impl Tail {
    fn start(patterns: &[PathBuf]) -> Self {
        let source = FileTailSource::new(FileTailConfig {
            name: "links".into(),
            paths: patterns.iter().map(|p| p.display().to_string()).collect(),
            include: Vec::new(),
            exclude: Vec::new(),
            poll: Duration::from_millis(20),
            scan: Duration::from_millis(20),
            start: Start::Oldest,
            max_line_bytes: 1024,
            multiline: None,
            piece_wait: Duration::from_millis(agent_core::file_tail::DEFAULT_MAX_WAIT_MS),
            format: Format::Plain,
            release_after_idle_polls: 5,
            close_after_idle_polls: u32::MAX,
            links: Links::Skip,
            max_events_per_sec: None,
            owners: Vec::new(),
            ignore_older: None,
            clean_removed: Duration::from_secs(3600),
            encoding: Encoding::Auto,
            // Auto is a fingerprint on Windows, which waits for 1024 bytes these files never reach.
            identity: Identity::Native,
            host: Host {
                id: None,
                name: "test-host".into(),
                os: "windows".into(),
                via: None,
            },
            agent: AgentInfo {
                version: agent_core::VERSION.into(),
                id: "test".into(),
            },
        });
        let (tx, out) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let task = source.spawn(SourceCtx {
            cursors: Cursors::new(),
            stored: agent_core::cursor::StoredCursors::default(),
            out: tx,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::new(SourceRegistry::default()),
        });
        Self {
            shutdown,
            out,
            task,
            messages: Vec::new(),
        }
    }

    /// Collects messages until `done` holds or `wait` passes. Returns whether `done` held.
    async fn until(&mut self, wait: Duration, done: impl Fn(&[String]) -> bool + Send) -> bool {
        let deadline = Instant::now() + wait;
        while !done(&self.messages) {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.out.recv()).await {
                Ok(Some(envelope)) => {
                    if let Some(record) = envelope.record {
                        let message = record.event["message"].as_str().unwrap_or_default();
                        self.messages.push(message.to_owned());
                    }
                }
                Ok(None) | Err(_) => return false,
            }
        }
        true
    }

    /// Collects for `wait`, then stops the tail and returns everything it sent.
    async fn stop_after(mut self, wait: Duration) -> Vec<String> {
        self.until(wait, |_| false).await;
        self.shutdown.cancel();
        self.task.await.unwrap().unwrap();
        self.messages
    }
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

    assert_eq!(
        tail.stop_after(Duration::from_millis(400)).await,
        vec!["plain"]
    );
}
