// Project:   hyperi-agent
// File:      crates/agent-windows/tests/eventlog.rs
// Purpose:   The Event Log source against the runner's own Application log
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Event Log source against this host's Application log. Needs Windows and an account
//! that may run `eventcreate`, which a CI runner has.

#![cfg(windows)]

use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_core::config::{SourceSection, StartSection, WindowsEventLogSection};
use agent_core::cursor::{Cursor, Cursors};
use agent_core::platform::{BuildError, Platform};
use agent_core::record::{AgentInfo, Host};
use agent_core::rules::NoiseFilter;
use agent_core::source::{Envelope, Source, SourceCtx};
use agent_windows::WindowsPlatform;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const PROVIDER: &str = "HyperIAgentTest";
const WAIT: Duration = Duration::from_secs(90);

fn host() -> Host {
    Host {
        id: None,
        name: "runner".into(),
        os: "windows".into(),
        via: None,
    }
}

fn agent() -> AgentInfo {
    AgentInfo {
        version: "test".into(),
        id: "test".into(),
    }
}

fn section(channel: &str, query: Option<&str>, optional: &[&str]) -> SourceSection {
    SourceSection::WindowsEventLog(WindowsEventLogSection {
        name: "test".into(),
        channel: Some(channel.into()),
        query: query.map(str::to_owned),
        query_list: None,
        query_list_text: None,
        query_list_is_shipped: false,
        optional_channels: optional.iter().map(|&c| c.to_owned()).collect(),
        start: StartSection::Oldest,
        filters: Vec::new(),
    })
}

fn build(section: &SourceSection) -> Result<Arc<dyn Source>, BuildError> {
    WindowsPlatform.build_source(section, &host(), &agent(), &NoiseFilter::default())
}

fn eventcreate(id: &str, text: &str) -> std::process::Output {
    Command::new("eventcreate")
        .args([
            "/L",
            "APPLICATION",
            "/T",
            "INFORMATION",
            "/SO",
            PROVIDER,
            "/ID",
            id,
            "/D",
            text,
        ])
        .output()
        .unwrap()
}

/// Writes one Application event from the test provider, its description `text`. The CI
/// runner refuses `eventcreate` for under a second at times, so a refusal is retried each
/// second for 5 s and printed with the host state, whether or not a retry lands.
fn write_event(text: &str) {
    write_event_with_id("100", text);
}

fn write_event_with_id(id: &str, text: &str) {
    let output = eventcreate(id, text);
    if output.status.success() {
        return;
    }
    let state = host_state();
    let refusal = format!(
        "eventcreate refused writing {text}: {}\nstdout: {}\nstderr: {}\nhost state: {state}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    for second in 1..=5 {
        std::thread::sleep(Duration::from_secs(1));
        if eventcreate(id, text).status.success() {
            eprintln!("{refusal}\nwritten on the retry {second} s later");
            return;
        }
    }
    panic!("{refusal}\nstill refused 5 s later");
}

/// What the Event Log holds when `eventcreate` is refused: the account, the service, the
/// test logs and sources registered, their registry access, and the tools running beside it.
fn host_state() -> String {
    let script = "whoami; whoami /groups | Select-String 'Mandatory Label'; (Get-Service EventLog).Status; \
        $k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog'; \
        'logs: ' + ((Get-ChildItem $k | Where-Object { $_.PSChildName -like 'Hyper*' }).PSChildName -join ','); \
        'sources: ' + ((Get-ChildItem \"$k\\Application\" | Where-Object { $_.PSChildName -like 'Hyper*' }).PSChildName -join ','); \
        Get-ChildItem $k | Where-Object { $_.PSChildName -like 'Hyper*' -or $_.PSChildName -eq 'Application' } | \
            ForEach-Object { $_.PSChildName + ' key: ' + (Get-Acl $_.PSPath).Sddl + ' CustomSD: ' + $_.GetValue('CustomSD') }; \
        'source key: ' + (Get-Acl \"$k\\Application\\HyperIAgentTest\" -ErrorAction SilentlyContinue).Sddl; \
        'running: ' + ((Get-Process eventcreate,wevtutil,powershell -ErrorAction SilentlyContinue).Name -join ','); \
        wevtutil gl Application | Select-String 'channelAccess'";
    Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_or_default(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn token(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{label}-{nanos}")
}

/// Runs a Windows PowerShell command, asserting it succeeded unless `may_fail`.
fn powershell(script: &str, may_fail: bool) {
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .status()
        .unwrap();
    assert!(may_fail || status.success(), "{script}: {status}");
}

/// Removes the classic event log `log`. A log the Event Log service still holds open fails
/// `Remove-EventLog` with "The handle is invalid", so its registry key goes instead, which
/// lets the next run create the log again.
fn remove_log(log: &str) {
    powershell(
        &format!(
            "try {{ Remove-EventLog -LogName {log} -ErrorAction Stop }} catch {{ \
             Remove-Item 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\{log}' \
             -Recurse -Force -ErrorAction SilentlyContinue }}"
        ),
        true,
    );
}

/// Makes the classic event log `log`, with a source of the same name.
fn new_log(log: &str) {
    remove_log(log);
    powershell(&format!("New-EventLog -LogName {log} -Source {log}"), false);
}

fn write_to_log(log: &str, text: &str) {
    powershell(
        &format!("Write-EventLog -LogName {log} -Source {log} -EventId 7 -Message '{text}'"),
        false,
    );
}

/// Runs `source` from `cursors` until an envelope's record holds `wanted`, returning every
/// envelope up to it.
async fn read_until(source: &Arc<dyn Source>, cursors: Cursors, wanted: &str) -> Vec<Envelope> {
    read_within(source, cursors, wanted, WAIT).await
}

async fn read_within(
    source: &Arc<dyn Source>,
    cursors: Cursors,
    wanted: &str,
    within: Duration,
) -> Vec<Envelope> {
    let (out, mut received) = mpsc::channel(1024);
    let shutdown = CancellationToken::new();
    let task = source.spawn(SourceCtx {
        cursors,
        stored: agent_core::cursor::StoredCursors::default(),
        out,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });
    let mut seen = Vec::new();
    let until = Instant::now() + within;
    while Instant::now() < until {
        let envelope = match tokio::time::timeout(Duration::from_secs(1), received.recv()).await {
            Ok(Some(envelope)) => envelope,
            // The source stopped: its task result below says why.
            Ok(None) => break,
            Err(_) => continue,
        };
        let hit = envelope
            .record
            .as_ref()
            .is_some_and(|r| r.event.to_string().contains(wanted));
        seen.push(envelope);
        if hit {
            break;
        }
    }
    shutdown.cancel();
    drop(received);
    task.await.unwrap().unwrap();
    seen
}

fn texts(envelopes: &[Envelope]) -> Vec<String> {
    envelopes
        .iter()
        .filter_map(|e| e.record.as_ref())
        .map(|r| r.event.to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_are_read_and_a_restart_resumes_after_the_bookmark() {
    let query = format!("*[System[Provider[@Name='{PROVIDER}']]]");
    let source = build(&section("Application", Some(&query), &[])).unwrap();

    let first = token("first");
    write_event(&first);
    // Reading on after catching up: a filtered subscription then answers each read with 4317.
    let later = token("later");
    let reading = {
        let (source, later) = (Arc::clone(&source), later.clone());
        tokio::spawn(async move { read_until(&source, Cursors::new(), &later).await })
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    write_event(&later);
    let seen = reading.await.unwrap();
    assert!(
        texts(&seen).last().is_some_and(|t| t.contains(&later)),
        "an event written after the source caught up was not read: {:?}",
        texts(&seen)
    );
    let hits: Vec<&Envelope> = seen
        .iter()
        .filter(|e| {
            e.record
                .as_ref()
                .is_some_and(|r| r.event.to_string().contains(&first))
        })
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "read {} times: {:?}",
        hits.len(),
        texts(&seen)
    );
    let last = hits[0];
    let record = last.record.as_ref().unwrap();
    assert_eq!(record.stamp.source.kind, "windows_event_log");
    assert_eq!(record.event["system"]["provider"], PROVIDER);
    assert_eq!(record.event["system"]["event_id"], 100);
    assert_eq!(record.event["system"]["channel"], "Application");
    assert_eq!(
        record.event["message"], first,
        "a local event carries its rendered message"
    );
    assert!(
        String::from_utf8_lossy(&last.cursor.0).contains("<BookmarkList"),
        "cursor is not a bookmark"
    );

    let second = token("second");
    write_event(&second);
    let mut cursors = Cursors::new();
    cursors.insert(last.stream.clone(), last.cursor.clone());
    let resumed = read_until(&source, cursors, &second).await;
    let resumed_texts = texts(&resumed);
    assert!(
        resumed_texts.iter().all(|t| !t.contains(&first)),
        "the bookmarked event was read again: {resumed_texts:?}"
    );
    assert!(resumed_texts.last().unwrap().contains(&second));
}

/// The SID the Event Log puts on what this test writes.
fn own_sid() -> String {
    let script = "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value";
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// `!="a"` is true of an empty field, which a drop's `not` line never leaves out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_not_equal_test_reads_an_empty_field_unless_it_is_compared_with_nothing_too() {
    let kept = token("not-empty");
    // Registers the source.
    write_event(&kept);
    let write = |value: &str| {
        let script = format!(
            "[Diagnostics.EventLog]::WriteEvent('{PROVIDER}', (New-Object Diagnostics.EventInstance 102,0,'Information'), @('{value}'))"
        );
        powershell(&script, false);
    };
    write("");
    write(&kept);
    for (test, reads_empty) in [("Data!=\"a\"", true), ("Data!=\"a\" and Data!=\"\"", false)] {
        let query = format!(
            "*[System[Provider[@Name='{PROVIDER}'] and (EventID=102)]] and *[EventData[{test}]]"
        );
        let source = build(&section("Application", Some(&query), &[])).unwrap();
        let seen = texts(&read_until(&source, Cursors::new(), &kept).await);
        assert!(seen.last().is_some_and(|t| t.contains(&kept)), "{seen:?}");
        let empty = seen.iter().any(|text| !text.contains("not-empty"));
        assert_eq!(empty, reads_empty, "{test}: {seen:?}");
    }
}

/// The Event Log takes a query with a drop in it and leaves the event out. One that breaks its
/// limit of 21 comparisons is refused, and the channel is read whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_noise_drop_leaves_its_event_out_and_a_refused_one_leaves_nothing_out() {
    let (noise, kept) = (token("noise"), token("kept"));
    write_event_with_id("100", &noise);
    write_event_with_id("101", &kept);
    let SourceSection::WindowsEventLog(mut own) = section("Application", None, &[]) else {
        panic!("the section is an Event Log's");
    };
    own.channel = None;
    own.query_list_text = Some(format!(
        "<QueryList><Query Id=\"0\"><Select Path=\"Application\">*[System[Provider[@Name='{PROVIDER}']]]</Select></Query></QueryList>"
    ));
    own.query_list_is_shipped = true;
    let own = SourceSection::WindowsEventLog(own);
    let others = (0..40).map(|n| format!("\"S-1-5-21-1-1-1-{n}\""));
    let sid = format!("\"{}\"", own_sid());
    let many: Vec<String> = others.chain([sid.clone()]).collect();
    for (sids, dropped) in [(sid, true), (many.join(", "), false)] {
        let noise_filter = NoiseFilter::from_text(&format!(
            r#"{{"format": 1, "rules": [{{"id": "test-drop", "source": "windows-event", "channel": "Application", "event_ids": [100], "match": [{{"field": "UserID", "equals": [{sids}]}}]}}]}}"#
        ))
        .unwrap();
        let source = WindowsPlatform
            .build_source(&own, &host(), &agent(), &noise_filter)
            .unwrap();
        let seen = texts(&read_until(&source, Cursors::new(), &kept).await);
        assert!(seen.last().is_some_and(|t| t.contains(&kept)), "{seen:?}");
        let is_read = seen.iter().any(|text| text.contains(&noise));
        assert_eq!(is_read, !dropped, "{seen:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_cursor_that_is_not_a_bookmark_is_a_gap_and_reads_from_the_oldest() {
    let query = format!("*[System[Provider[@Name='{PROVIDER}']]]");
    let source = build(&section("Application", Some(&query), &[])).unwrap();
    let marker = token("after-gap");
    write_event(&marker);
    let stream = agent_core::cursor::StreamId("windows_event_log:test:Application".into());
    let mut cursors = Cursors::new();
    cursors.insert(
        stream,
        Cursor(bytes::Bytes::from_static(b"<not a bookmark/>")),
    );
    let seen = read_until(&source, cursors, &marker).await;
    let first = seen.iter().find_map(|e| e.record.as_ref()).unwrap();
    assert_eq!(first.event["gap"], true, "{:?}", texts(&seen));
    assert_eq!(first.event["channel"], "Application");
}

#[test]
fn a_channel_or_xpath_the_event_log_cannot_serve_is_refused_at_build() {
    let missing = build(&section("HyperI-No-Such/Channel", None, &[]))
        .err()
        .unwrap()
        .to_string();
    assert!(missing.contains("not on this host"), "{missing}");

    build(&section(
        "HyperI-No-Such/Channel",
        None,
        &["hyperi-no-such/channel"],
    ))
    .unwrap();

    let bad = build(&section("Application", Some("*[System[(EventID=]]"), &[]))
        .err()
        .unwrap()
        .to_string();
    assert!(bad.contains("query 0 for channel Application"), "{bad}");

    // EvtQuery accepts an analytic channel that EvtSubscribe then refuses.
    let analytic = build(&section(
        "Microsoft-Windows-Kernel-Process/Analytic",
        None,
        &[],
    ))
    .err()
    .unwrap()
    .to_string();
    assert!(analytic.contains("of type Analytic"), "{analytic}");

    build(&section("ForwardedEvents", None, &[])).unwrap();

    // NXLog documents 22 clauses, Microsoft 32 expressions: the run prints which holds here.
    let clauses = |n: usize| {
        let ids: Vec<String> = (1..=n).map(|id| format!("EventID={id}")).collect();
        format!("*[System[({})]]", ids.join(" or "))
    };
    build(&section("Application", Some(&clauses(20)), &[])).unwrap();
    let first_refused = (21..=64)
        .find(|&n| build(&section("Application", Some(&clauses(n)), &[])).is_err())
        .expect("64 clauses were accepted");
    eprintln!(
        "the Event Log takes at most {} EventID clauses in one XPath",
        first_refused - 1
    );
    let refused = build(&section("Application", Some(&clauses(first_refused)), &[]))
        .err()
        .unwrap()
        .to_string();
    assert!(
        refused.contains("query 0 for channel Application"),
        "{refused}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_after_the_log_was_cleared_sends_a_gap_then_reads_what_is_new() {
    let log = "HyperClearTest";
    new_log(log);
    let source = build(&section(log, None, &[])).unwrap();
    let before = token("before-clear");
    write_to_log(log, &before);
    let seen = read_until(&source, Cursors::new(), &before).await;
    let last = seen.last().unwrap();

    let cleared = Command::new("wevtutil").args(["cl", log]).status().unwrap();
    assert!(cleared.success(), "wevtutil cl failed: {cleared}");
    let after = token("after-clear");
    write_to_log(log, &after);

    let mut cursors = Cursors::new();
    cursors.insert(last.stream.clone(), last.cursor.clone());
    let resumed = read_until(&source, cursors, &after).await;
    remove_log(log);
    let records: Vec<_> = resumed.iter().filter_map(|e| e.record.as_ref()).collect();
    assert_eq!(
        records.first().unwrap().event["gap"],
        true,
        "{:?}",
        texts(&resumed)
    );
    assert!(texts(&resumed).last().unwrap().contains(&after));
    assert!(texts(&resumed).iter().all(|t| !t.contains(&before)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_optional_channel_installed_after_start_is_read_at_the_next_retry() {
    let later = "HyperLaterTest";
    remove_log(later);
    let source = build(&section(later, None, &[later])).unwrap();
    let marker = token("installed-later");
    let reading = {
        let marker = marker.clone();
        tokio::spawn(async move {
            read_within(&source, Cursors::new(), &marker, Duration::from_secs(100)).await
        })
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    new_log(later);
    write_to_log(later, &marker);
    let seen = reading.await.unwrap();
    remove_log(later);
    assert!(
        texts(&seen).last().is_some_and(|t| t.contains(&marker)),
        "{:?}",
        texts(&seen)
    );
}

/// A channel only the test below reads, which Windows ships off and a DNS lookup writes to.
const OFF: &str = "Microsoft-Windows-DNS-Client/Operational";

fn wevtutil(args: &[&str]) -> String {
    let ran = Command::new("wevtutil").args(args).output().unwrap();
    assert!(ran.status.success(), "wevtutil {args:?}: {}", ran.status);
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// Puts the channel's settings back, however the test ends.
struct PutBack {
    enabled: String,
    file: String,
    ours: String,
}

impl Drop for PutBack {
    fn drop(&mut self) {
        let _ = Command::new("wevtutil")
            .args(["sl", OFF, &self.enabled, &self.file, "/q:true"])
            .status();
        let _ = fs::remove_file(&self.ours);
    }
}

/// The channel gets a log file that doesn't exist, as one that has never been on has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_turned_on_after_start_is_read_at_the_next_retry() {
    let config = wevtutil(&["gl", OFF]);
    let setting = |name: &str| {
        let mut lines = config.lines().map(str::trim);
        lines.find_map(|line| line.strip_prefix(name)).unwrap()
    };
    let root = std::env::var("SystemRoot").unwrap();
    let ours = format!(
        r"{root}\System32\winevt\Logs\{}.evtx",
        token("hyperi-agent-test")
    );
    let _put_back = PutBack {
        enabled: format!("/e:{}", setting("enabled: ")),
        file: format!("/lfn:{}", setting("logFileName: ")),
        ours: ours.clone(),
    };
    wevtutil(&["sl", OFF, "/e:false", &format!("/lfn:{ours}"), "/q:true"]);
    let source = build(&section(OFF, None, &[])).unwrap();
    let name = format!("{}.invalid", token("turned-on"));
    let reading = {
        let name = name.clone();
        tokio::spawn(async move {
            read_within(&source, Cursors::new(), &name, Duration::from_secs(100)).await
        })
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    wevtutil(&["sl", OFF, "/e:true", "/q:true"]);
    powershell(&format!("Resolve-DnsName {name}"), true);
    let seen = texts(&reading.await.unwrap());
    assert!(seen.last().is_some_and(|t| t.contains(&name)), "{seen:?}");
}

/// A log that denies everyone cannot be removed, so the ACL goes back to the default first.
fn remove_denied_log(log: &str) {
    let _ = Command::new("wevtutil")
        .args(["sl", log, "/ca:O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)"])
        .output();
    remove_log(log);
}

/// Removes the denied log however the test ends.
struct DeniedLog(&'static str);

impl Drop for DeniedLog {
    fn drop(&mut self) {
        remove_denied_log(self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_that_refuses_the_agent_waits_while_the_others_are_read() {
    let denied = "HyperDeniedTest";
    // Written before the denied log exists: eventcreate has been refused beside it on CI.
    let marker = token("beside-denied");
    write_event(&marker);
    remove_denied_log(denied);
    new_log(denied);
    let _cleanup = DeniedLog(denied);
    // Everyone, administrators included, is denied every right on the channel.
    let acl = Command::new("wevtutil")
        .args(["sl", denied, "/ca:O:BAG:SYD:(D;;0xffffffff;;;WD)"])
        .status()
        .unwrap();
    assert!(acl.success(), "wevtutil sl: {acl}");
    // The Event Log service can apply a channel ACL after `wevtutil sl` returns.
    let give_up = Instant::now() + Duration::from_secs(30);
    loop {
        let read_back = Command::new("wevtutil")
            .args(["qe", denied, "/c:1"])
            .output()
            .unwrap();
        if !read_back.status.success() {
            break;
        }
        assert!(
            Instant::now() < give_up,
            "the ACL did not deny a read: {}",
            String::from_utf8_lossy(&read_back.stdout)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let list = std::env::temp_dir().join(format!("{}.xml", token("denied")));
    fs::write(
        &list,
        format!(
            "<QueryList><Query Id=\"0\"><Select Path=\"{denied}\">*</Select>\
             <Select Path=\"Application\">*[System[Provider[@Name='{PROVIDER}']]]</Select>\
             </Query></QueryList>"
        ),
    )
    .unwrap();
    let source = build(&SourceSection::WindowsEventLog(WindowsEventLogSection {
        name: "test".into(),
        channel: None,
        query: None,
        query_list: Some(list.clone()),
        query_list_text: None,
        query_list_is_shipped: false,
        optional_channels: Vec::new(),
        start: StartSection::Oldest,
        filters: Vec::new(),
    }));
    let seen = match &source {
        Ok(source) => read_until(source, Cursors::new(), &marker).await,
        Err(_) => Vec::new(),
    };
    let _ = fs::remove_file(&list);
    if let Err(e) = &source {
        panic!("a denied channel failed the build: {e}");
    }
    assert!(
        texts(&seen).last().is_some_and(|t| t.contains(&marker)),
        "{:?}",
        texts(&seen)
    );
}
