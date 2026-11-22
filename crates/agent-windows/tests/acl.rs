// Project:   hyperi-agent
// File:      crates/agent-windows/tests/acl.rs
// Purpose:   The ACL check against files whose ACL icacls widens
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The ACL check against files in a temp folder, which only the test's own account, SYSTEM
//! and Administrators can change until `icacls` widens it.

#![cfg(windows)]

use std::path::Path;
use std::process::Command;

use agent_core::secret::{Readers, read_secret_file, set_file_check};
use agent_windows::acl::check;

const USERS: &str = "*S-1-5-32-545";

fn icacls(path: &Path, args: &[&str]) {
    let status = Command::new("icacls")
        .arg(path)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "icacls {args:?}: {status}");
}

#[test]
fn a_file_another_account_can_change_or_a_secret_it_can_read_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("agent.yaml");
    std::fs::write(&file, "sink: {}\n").unwrap();
    check(&file, Readers::Anyone).unwrap();
    check(&file, Readers::OwnerOnly).unwrap();

    // (where, grant, read as a config, read as a secret, what the refusal names).
    let cases: [(&Path, &str, bool, bool, &str); 4] = [
        (&file, "(W)", false, false, "may change it"),
        (&file, "(R)", true, false, "may read it"),
        (&file, "(WDAC)", false, false, "may change it"),
        (
            dir.path(),
            "(DC)",
            false,
            false,
            "delete or rename what is in",
        ),
    ];
    for (target, grant, as_config, as_secret, named) in cases {
        icacls(target, &["/grant", &format!("{USERS}:{grant}")]);
        for (readers, allowed) in [
            (Readers::Anyone, as_config),
            (Readers::OwnerOnly, as_secret),
        ] {
            let result = check(&file, readers);
            assert_eq!(result.is_ok(), allowed, "{grant} {readers:?}: {result:?}");
            if let Err(why) = result {
                assert!(why.contains("S-1-5-32-545") && why.contains(named), "{why}");
            }
        }
        icacls(target, &["/remove:g", USERS]);
    }
    check(&file, Readers::OwnerOnly).unwrap();
}

#[test]
fn a_token_file_is_read_under_the_acl_check_and_refused_once_others_can_read_it() {
    set_file_check(check);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "s3cret\r\n").unwrap();
    assert_eq!(read_secret_file(&file).unwrap(), "s3cret");
    icacls(&file, &["/grant", &format!("{USERS}:(R)")]);
    let why = read_secret_file(&file).unwrap_err().to_string();
    assert!(why.contains("may read it"), "{why}");
}
