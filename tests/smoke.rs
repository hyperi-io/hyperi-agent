// Project:   hyperi-agent
// File:      tests/smoke.rs
// Purpose:   The built binary starts and reports its version
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Smoke test: the built binary starts and reports its version.

use std::process::{Command, Output};

#[test]
fn binary_reports_its_version() {
    let output: Output = Command::new(env!("CARGO_BIN_EXE_hyperi-agent"))
        .arg("--version")
        .output()
        .expect("the binary runs");

    assert!(output.status.success(), "exit status {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!("hyperi-agent {}", agent_core::VERSION)
    );
}

#[test]
fn binary_refuses_an_unknown_argument() {
    let output: Output = Command::new(env!("CARGO_BIN_EXE_hyperi-agent"))
        .arg("--no-such-flag")
        .output()
        .expect("the binary runs");

    assert!(!output.status.success());
}
