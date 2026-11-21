// Project:   hyperi-agent
// File:      tests/smoke.rs
// Purpose:   The built binary starts, checks a config, and ships a line
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Smoke tests against the built binary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers: a failure is the test failing"
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn agent(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyperi-agent"))
        .args(args)
        .output()
        .expect("the binary runs")
}

fn write_config(dir: &Path, sources: &str) -> String {
    let config = dir.join("agent.yaml");
    let text = format!(
        "state_dir: '{state}'\nsources:\n{sources}sink:\n  type: file\n  path: '{out}'\n",
        state = dir.join("state").display(),
        out = dir.join("out.ndjson").display(),
    );
    fs::write(&config, text).unwrap();
    config.display().to_string()
}

/// `identity: native`, as Windows fingerprints by default and waits for 1024 bytes.
fn file_source(dir: &Path) -> String {
    format!(
        "  - type: file\n    name: logs\n    start: oldest\n    poll_ms: 20\n    identity: native\n    \
         paths: ['{}']\n",
        dir.join("*.log").display()
    )
}

#[test]
fn binary_reports_its_version() {
    let output = agent(&["--version"]);
    assert!(output.status.success(), "exit status {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!("hyperi-agent {}", agent_core::VERSION)
    );
}

#[test]
fn binary_refuses_an_unknown_argument() {
    assert!(!agent(&["--no-such-flag"]).status.success());
}

#[test]
fn validate_accepts_a_good_config_and_names_the_problem_in_a_bad_one() {
    let dir = tempfile::tempdir().unwrap();
    let good = write_config(dir.path(), &file_source(dir.path()));
    let output = agent(&["validate", "--config", &good]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ok, 1 sources, plus a heartbeat every 300s"),
        "the count leaves out what runs: {stdout}"
    );

    let typo = dir.path().join("typo.yaml");
    fs::write(
        &typo,
        fs::read_to_string(&good)
            .unwrap()
            .replace("poll_ms", "pol_ms"),
    )
    .unwrap();
    let output = agent(&["validate", "--config", &typo.display().to_string()]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pol_ms"));
}

#[cfg(not(windows))]
#[test]
fn explain_says_why_each_listed_service_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("discover:\n  services: [iis]\n{text}")).unwrap();
    let output = agent(&["validate", "--config", &config, "--explain"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("no service catalogue for") || stdout.contains("skipped: iis"),
        "{stdout}"
    );
}

#[cfg(not(windows))]
#[test]
fn a_windows_only_source_is_refused_by_name_on_another_os() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "  - type: windows_event_log\n    name: sec\n    channel: Security\n",
    );
    let output = agent(&["validate", "--config", &config]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`sec`")
            && stderr.contains("needs windows")
            && stderr.contains("does not have"),
        "{stderr}"
    );
}

#[test]
fn a_journald_source_is_built_on_linux_and_refused_by_name_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "  - type: journald\n    name: journal\n    units: [sshd]\n",
    );
    let output = agent(&["validate", "--config", &config]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !cfg!(target_os = "linux") {
        assert!(!output.status.success());
        assert!(
            stderr.contains("`journal`") && stderr.contains("needs linux"),
            "{stderr}"
        );
    } else if Command::new("journalctl").arg("--version").output().is_ok() {
        assert!(output.status.success(), "{stderr}");
    } else {
        assert!(
            !output.status.success() && stderr.contains("journalctl"),
            "{stderr}"
        );
    }
}

#[test]
fn run_ships_a_tailed_line_to_the_sink() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.log"), "hello from the smoke test\n").unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_hyperi-agent"))
        .args(["run", "--config", &config])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let out = dir.path().join("out.ndjson");
    let until = Instant::now() + Duration::from_secs(15);
    let mut shipped = false;
    while Instant::now() < until && !shipped {
        shipped = fs::read_to_string(&out)
            .unwrap_or_default()
            .contains("hello from the smoke test");
        std::thread::sleep(Duration::from_millis(50));
    }
    let listening = listening_sockets(child.id());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(shipped, "the line never reached the sink");
    assert!(
        listening.is_empty(),
        "a running agent opened a listening socket: {listening:?}"
    );
}

#[test]
fn the_socket_check_sees_a_listener() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let found = listening_sockets(std::process::id());
    drop(listener);
    assert!(!found.is_empty(), "a bound listener was not seen");
}

/// The TCP sockets `pid` listens on, from its socket inodes and the kernel's tables.
#[cfg(target_os = "linux")]
fn listening_sockets(pid: u32) -> Vec<String> {
    let inodes: std::collections::HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter_map(|link| {
            let text = link.to_str()?;
            Some(text.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
        })
        .collect();
    let mut found = Vec::new();
    for table in ["tcp", "tcp6"] {
        let text = fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Column 3 is the state, 0A being LISTEN, and column 9 the socket's inode.
            if cols.get(3) == Some(&"0A") && cols.get(9).is_some_and(|i| inodes.contains(*i)) {
                found.push(format!("{table} {}", cols.get(1).unwrap_or(&"")));
            }
        }
    }
    found
}

/// The TCP sockets `pid` listens on, as `lsof` lists them.
#[cfg(target_os = "macos")]
fn listening_sockets(pid: u32) -> Vec<String> {
    let output = Command::new("lsof")
        .args(["-nP", "-a", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect()
}

/// The TCP sockets `pid` listens on, as `netstat` lists them.
#[cfg(windows)]
fn listening_sockets(pid: u32) -> Vec<String> {
    let output = Command::new("netstat")
        .args(["-ano", "-p", "TCP"])
        .output()
        .unwrap();
    let pid = pid.to_string();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.contains("LISTENING") && l.split_whitespace().last() == Some(pid.as_str()))
        .map(str::to_owned)
        .collect()
}

/// A13: the service control manager starts the agent, which ships a line, then stops it cleanly.
/// Needs an administrator, as the CI runner is.
#[cfg(windows)]
#[test]
fn the_service_control_manager_starts_and_stops_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.log"), "hello from the service\n").unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let service = ScService::create(
        &format!("HyperIAgentTest{}", std::process::id()),
        &format!(
            "\"{}\" run --service --config \"{config}\"",
            env!("CARGO_BIN_EXE_hyperi-agent")
        ),
    );
    service.sc("start");
    service.wait_for("RUNNING");

    let out = dir.path().join("out.ndjson");
    let shipped = || {
        fs::read_to_string(&out)
            .unwrap_or_default()
            .contains("hello from the service")
    };
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until && !shipped() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(shipped(), "the service shipped nothing");

    service.sc("stop");
    let stopped = service.wait_for("STOPPED");
    assert_eq!(
        sc_word(&stopped, "WIN32_EXIT_CODE", 0),
        Some("0"),
        "a clean stop reports a failure: {stopped}"
    );
}

/// A test service, stopped and deleted when dropped.
#[cfg(windows)]
struct ScService(String);

#[cfg(windows)]
impl ScService {
    fn create(name: &str, bin_path: &str) -> Self {
        let output = Command::new("sc.exe")
            .args(["create", name, "binPath=", bin_path, "start=", "demand"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sc.exe create: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        Self(name.to_owned())
    }

    fn sc(&self, verb: &str) -> String {
        let output = Command::new("sc.exe")
            .args([verb, &self.0])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The `sc.exe query` text once the service reaches `state`.
    fn wait_for(&self, state: &str) -> String {
        let until = Instant::now() + Duration::from_secs(30);
        let mut text = self.sc("query");
        while Instant::now() < until {
            // `STATE : 4  RUNNING`: the second word is the state's name.
            if sc_word(&text, "STATE", 1) == Some(state) {
                return text;
            }
            std::thread::sleep(Duration::from_millis(200));
            text = self.sc("query");
        }
        panic!("{} never reached {state}: {text}", self.0);
    }
}

#[cfg(windows)]
impl Drop for ScService {
    fn drop(&mut self) {
        self.sc("stop");
        self.sc("delete");
    }
}

/// Word `n` after `name :` in `sc.exe query` output.
#[cfg(windows)]
fn sc_word<'a>(text: &'a str, name: &str, n: usize) -> Option<&'a str> {
    text.lines()
        .map(str::trim_start)
        .find(|l| l.starts_with(name))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, value)| value.split_whitespace().nth(n))
}

/// The "agents are a last resort" banner is shared word for word with edge-integration-windows,
/// edge-integration-linux and edge-integration-macos. A wording change lands in all four
/// together, with this hash.
#[test]
fn the_shared_banner_matches_the_edge_integration_repos() {
    use sha2::{Digest, Sha256};
    const BANNER_SHA256: &str = "486b261e72bdfd72d859bdc5f08e7fae5d18666732f9f1bd7708e5c34ac3be41";

    let readme =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md")).unwrap();
    let block: Vec<&str> = readme
        .lines()
        .skip_while(|l| !l.starts_with("> **Agents are a last resort.**"))
        .take_while(|l| l.starts_with('>'))
        .collect();
    assert!(!block.is_empty(), "banner missing from README.md");
    let digest = Sha256::digest(format!("{}\n", block.join("\n")).as_bytes());
    let hex = digest.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    });
    assert_eq!(
        hex, BANNER_SHA256,
        "the banner changed: update all four repos together"
    );
}
