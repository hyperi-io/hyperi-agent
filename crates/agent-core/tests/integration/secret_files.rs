// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/secret_files.rs
// Purpose:   The daily count of files that hold tokens, over a child process the test writes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The daily count of files that hold tokens, over a child process the test writes.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::config::{CollectionSection, SecretsSection, SourceSection};
use agent_core::cursor::{Cursor, Cursors, StoredCursors, StreamId};
use agent_core::platform::{BuildError, DefaultPaths, Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host};
use agent_core::rules::NoiseFilter;
use agent_core::secret::{Distrust, Untrusted};
use agent_core::secret_files::source::{SecretsSource, Settings};
use agent_core::source::{Envelope, Source, SourceCtx};
use agent_core::source_stats::SourceRegistry;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::common::{WAIT, agent, host};

/// A host where anyone may change a file called `loose`.
struct FakeHost;

impl Platform for FakeHost {
    fn host(&self) -> HostFacts {
        unimplemented!("the count takes the host it is given")
    }

    fn paths(&self) -> DefaultPaths {
        unimplemented!("the count takes the paths it is given")
    }

    fn detect_sources(&self, _: &HostFacts, _: &CollectionSection) -> Vec<Detected> {
        Vec::new()
    }

    fn build_source(
        &self,
        _: &SourceSection,
        _: &Host,
        _: &AgentInfo,
        _: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        unimplemented!("the count is no config's source")
    }

    fn check_admin_only(&self, path: &Path) -> Result<(), Untrusted> {
        if path.ends_with("loose") {
            return Err(Untrusted {
                why: Distrust::Writable,
                detail: "others may change it".into(),
            });
        }
        Ok(())
    }
}

/// How long a child that ends by itself may take, and one that hangs.
const LONG: Duration = Duration::from_mins(1);
const SHORT: Duration = Duration::from_secs(10);

/// Runs the source on `program` from `cursors` and gives what it sends first, if that is soon.
/// Its config is a file beside the program, called `config`.
async fn first(
    program: &Path,
    config: &str,
    limit: Duration,
    cursors: Cursors,
    wait: Duration,
) -> Option<Envelope> {
    let settings = Settings {
        section: SecretsSection {
            scan: true,
            folders: vec!["/projects".into()],
        },
        config: Some(program.with_file_name(config)),
        program: Some(program.to_owned()),
        every: Duration::from_hours(24),
        first: Duration::ZERO,
        limit,
    };
    let source = SecretsSource::new(settings, Arc::new(FakeHost), host(), agent());
    let (out, mut sent) = tokio::sync::mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let task = source.spawn(SourceCtx {
        cursors,
        stored: StoredCursors::default(),
        out,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: Arc::new(SourceRegistry::default()),
    });
    let got = tokio::time::timeout(wait, sent.recv()).await;
    shutdown.cancel();
    task.await.unwrap().unwrap();
    got.ok().flatten()
}

fn program(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[tokio::test]
async fn a_count_is_sent_once_a_day_and_says_how_far_it_got() {
    let order = |done: &[&str], stuck: &[&str]| json!({ "done": done, "stuck": stuck });
    let dir = tempfile::tempdir().unwrap();
    let ended = r#"{"ended":{"counts":[{"owner":"ann","place":"repo","rule":"github-pat","files":2,"others_can_read":0,"unknown":0}],"left":{"passed":{},"is_cut":false}}}"#;
    let started = |at: u8, stage: &str| format!("echo '{{\"started\":[{at},\"{stage}\"]}}'");
    let homes = r#"echo '{"homes":["/home/ann","/home/bob"]}'"#;
    // It has to be asked for the site's folder, in the order the last count left.
    let asked = "cat > \"$0.asked\"; test \"$1\" = secret-files && grep -q /projects \"$0.asked\" && \
                 grep -q '\"done\":\\[\"/home/old\"\\],\"stuck\":\\[\"/home/was\"\\]' \"$0.asked\" || exit 1";
    let ann = format!(
        "{asked}; {homes}; {}; echo '{ended}'",
        started(0, "projects")
    );
    let bob = started(1, "projects");
    let whole = format!("{ann}; {bob}; echo '{ended}'; echo '\"finished\"'");
    let hung = format!("{ann}; {bob}; exec sleep 300");
    let died = format!("{ann}; {bob}; exit 3");
    let counts = |files: u8| {
        json!([{ "owner": "ann", "place": "repo", "rule": "github-pat", "files": files,
            "others_can_read": 0, "unknown": 0 }])
    };
    let held = order(&["/home/old"], &["/home/was"]);
    let cut = order(&["/home/old", "/home/ann"], &["/home/was", "/home/bob"]);
    let none = json!([]);
    for (name, script, config, limit, status, counts, homes, after) in [
        (
            "whole",
            &*whole,
            "ok",
            LONG,
            "done",
            counts(4),
            [2, 0, 0],
            &order(&[], &[]),
        ),
        (
            "hung",
            &hung,
            "ok",
            SHORT,
            "partial",
            counts(2),
            [1, 0, 1],
            &cut,
        ),
        (
            "died",
            &died,
            "ok",
            LONG,
            "partial",
            counts(2),
            [1, 0, 1],
            &cut,
        ),
        // A count that never started leaves the order as it was.
        (
            "loose",
            &whole,
            "ok",
            LONG,
            "untrusted",
            none.clone(),
            [0; 3],
            &held,
        ),
        (
            "config",
            &whole,
            "loose",
            LONG,
            "untrusted",
            none.clone(),
            [0; 3],
            &held,
        ),
        (
            "silent",
            "exit 1",
            "ok",
            LONG,
            "failed",
            none.clone(),
            [0; 3],
            &held,
        ),
        // It hung before it could say what homes there are.
        (
            "mute",
            "exec sleep 300",
            "ok",
            Duration::from_secs(1),
            "failed",
            none.clone(),
            [0; 3],
            &held,
        ),
        (
            "missing",
            "",
            "ok",
            LONG,
            "failed",
            none.clone(),
            [0; 3],
            &held,
        ),
    ] {
        let path = if script.is_empty() {
            dir.path().join(name)
        } else {
            program(dir.path(), name, script)
        };
        let cursor = json!({ "at": 0, "order": held });
        let cursor = Cursor(serde_json::to_vec(&cursor).unwrap().into());
        let cursors = Cursors::from([(StreamId("secrets:files".into()), cursor)]);
        let sent = first(&path, config, limit, cursors, WAIT)
            .await
            .expect(name);
        let record = sent.record.unwrap();
        let event = &record.event;
        assert_eq!(event["status"], status, "{name}: {event}");
        assert_eq!(event["counts"], counts, "{name}");
        let [whole, part, none] = homes;
        let homes = json!({ "whole": whole, "part": part, "none": none });
        assert_eq!(event["homes"], homes, "{name}");
        if *after == cut {
            assert_eq!(
                event["homes_left"],
                json!({ "did_not_answer": 1 }),
                "{name}"
            );
        }
        assert_eq!(record.threat, None);
        let now: Value = serde_json::from_slice(&sent.cursor.0).unwrap();
        assert_eq!(now["order"], *after, "{name}");
        // The day's count is done, a restart included.
        let ran = path.with_file_name(format!("{name}.asked"));
        assert_eq!(ran.exists(), matches!(status, "done" | "partial"), "{name}");
        let _ = std::fs::remove_file(&ran);
        let cursors = Cursors::from([(sent.stream, sent.cursor)]);
        let again = first(&path, config, limit, cursors, Duration::from_millis(300)).await;
        assert!(again.is_none() && !ran.exists(), "{name}");
    }
}
