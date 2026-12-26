// Project:   hyperi-agent
// File:      crates/agent-windows/tests/own_events.rs
// Purpose:   The agent's own events in the Application log: id, type and text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's own events in the Application log: id, type and text.
//!
//! Registers a source and leaves its registry key on the host while it runs, so it runs only
//! on a CI runner, which is disposable, and is skipped anywhere else.

#![cfg(windows)]

use std::process::Command;
use std::time::{Duration, Instant};

use agent_core::own_events::{Kind, Severity};
use agent_windows::service::write_event;

/// What the MSI writes under the source's key, which makes Event Viewer show each event's
/// string as its text: `EventCreate.exe` holds `%1` for every id from 1 to 1000.
const MESSAGE_FILE: &str = r"%SystemRoot%\System32\EventCreate.exe";

/// The kinds the agent writes, and the type each is written as.
const EVENTS: [(Kind, Severity, &str); 10] = [
    (Kind::ServiceStarted, Severity::Information, "Information"),
    (Kind::ServiceStopped, Severity::Information, "Information"),
    (Kind::ServiceFailed, Severity::Error, "Error"),
    (Kind::LogUnwritable, Severity::Warning, "Warning"),
    (Kind::SinkFailing, Severity::Warning, "Warning"),
    (Kind::SinkRecovered, Severity::Information, "Information"),
    (Kind::ChannelDenied, Severity::Warning, "Warning"),
    (Kind::Gap, Severity::Warning, "Warning"),
    (Kind::ConfigRefused, Severity::Error, "Error"),
    (Kind::ReloadRefused, Severity::Warning, "Warning"),
];

/// A registered source, unregistered when dropped.
struct Source(String);

impl Source {
    fn key(name: &str) -> String {
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\{name}")
    }

    fn register(name: &str) -> Self {
        let key = Self::key(name);
        for args in [
            [
                "/v",
                "EventMessageFile",
                "/t",
                "REG_EXPAND_SZ",
                "/d",
                MESSAGE_FILE,
            ],
            ["/v", "TypesSupported", "/t", "REG_DWORD", "/d", "7"],
        ] {
            let output = Command::new("reg")
                .args(["add", &key])
                .args(args)
                .arg("/f")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "reg add {key}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Self(name.to_owned())
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = Command::new("reg")
            .args(["delete", &Self::key(&self.0), "/f"])
            .output();
    }
}

/// `Id|Level|Message` of each Application event from `source`, by id: one the Event Log refused at
/// first is written after those that follow it.
fn read_back(source: &str) -> Vec<String> {
    let script = format!(
        "Get-WinEvent -FilterHashtable @{{LogName='Application'; ProviderName='{source}'}} \
         -ErrorAction SilentlyContinue | Sort-Object Id | ForEach-Object {{ \
         \"$($_.Id)|$($_.LevelDisplayName)|$($_.Message)\" }}"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn each_kind_shows_its_text_under_its_own_id_and_type() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        eprintln!("skipped: registers an event source, so it runs on a CI runner only");
        return;
    }
    let name = format!("HyperIAgentOwn{}", std::process::id());
    let _source = Source::register(&name);
    for (kind, severity, _) in EVENTS {
        write_event(
            &name,
            kind,
            severity,
            &format!("{} sample text", kind.name()),
        );
    }
    let want: Vec<String> = EVENTS
        .iter()
        .map(|(kind, _, level)| format!("{}|{level}|{} sample text", kind.id(), kind.name()))
        .collect();
    let until = Instant::now() + Duration::from_secs(20);
    let mut got = read_back(&name);
    while got != want && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(500));
        got = read_back(&name);
    }
    assert_eq!(got, want, "what Event Viewer shows for each event");
}
