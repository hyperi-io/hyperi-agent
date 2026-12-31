// Project:   hyperi-agent
// File:      crates/agent-windows/tests/common/mod.rs
// Purpose:   A file tail the Windows tests run
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(dead_code, reason = "each test binary uses the part it needs")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_core::cursor::Cursors;
use agent_core::file_tail::{
    Encoding, FileTailConfig, FileTailSource, Format, Identity, Links, Start,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::source_stats::SourceRegistry;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// A file tail over `patterns`, links not followed, and the messages it has sent.
pub struct Tail {
    shutdown: CancellationToken,
    out: mpsc::Receiver<Envelope>,
    task: JoinHandle<Result<(), SourceError>>,
    messages: Vec<String>,
}

impl Tail {
    pub fn start(patterns: &[PathBuf]) -> Self {
        Self::start_with(patterns, Duration::from_millis(20), 64)
    }

    /// Reads every `poll`, and stops reading once `queue` messages wait to be taken.
    pub fn start_with(patterns: &[PathBuf], poll: Duration, queue: usize) -> Self {
        let source = FileTailSource::new(FileTailConfig {
            name: "logs".into(),
            paths: patterns.iter().map(|p| p.display().to_string()).collect(),
            include: Vec::new(),
            exclude: Vec::new(),
            poll,
            scan: poll,
            start: Start::Oldest,
            max_line_bytes: 1024,
            multiline: None,
            facts: None,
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
            dataset: agent_core::tags::sources().custom_file,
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
        let (tx, out) = mpsc::channel(queue);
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
    pub async fn until(&mut self, wait: Duration, done: impl Fn(&[String]) -> bool + Send) -> bool {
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
    pub async fn stop_after(mut self, wait: Duration) -> Vec<String> {
        self.until(wait, |_| false).await;
        self.shutdown.cancel();
        // Records sent as it stops count too, and a full channel would hold the stop up.
        self.until(Duration::from_secs(30), |_| false).await;
        let ended = tokio::time::timeout(Duration::from_secs(30), &mut self.task).await;
        ended.expect("the tail never stopped").unwrap().unwrap();
        self.messages
    }
}
