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

use std::assert_matches;
use std::path::Path;
use std::process::Command;

use agent_core::secret::{
    Distrust, Readers, is_file_at, read_secret_file, set_file_check, set_file_identity,
};
use agent_windows::acl::{check, check_admin_only};

const USERS: &str = "*S-1-5-32-545";

fn icacls(path: &Path, args: &[&str]) {
    let status = Command::new("icacls")
        .arg(path)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "icacls {args:?}: {status}");
}

/// The account the test runs as, by name.
fn whoami() -> String {
    let output = Command::new("whoami.exe").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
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
    // An owner can give itself any right, whatever the ACL says now.
    let me = whoami();
    for target in [&*file, dir.path()] {
        icacls(target, &["/setowner", USERS]);
        for readers in [Readers::Anyone, Readers::OwnerOnly] {
            let why = check(&file, readers).unwrap_err();
            assert!(why.contains("S-1-5-32-545"), "{readers:?}: {why}");
        }
        icacls(target, &["/setowner", &me]);
    }
    check(&file, Readers::OwnerOnly).unwrap();

    // OWNER RIGHTS stands for the owner, who is trusted here.
    icacls(&file, &["/grant", "*S-1-3-4:(M)"]);
    check(&file, Readers::OwnerOnly).unwrap();

    let deep = dir.path().join("d".repeat(150)).join("e".repeat(150));
    std::fs::create_dir_all(&deep).unwrap();
    let file = deep.join("agent.yaml");
    std::fs::write(&file, "sink: {}\n").unwrap();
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

/// Grants `sid` read on `path` by SID, which works on a host where the SID has no account,
/// as `icacls` fails there with error 1332.
fn grant_read_by_sid(path: &Path, sid: &str) {
    let script = format!(
        "$p = '{}'; $acl = Get-Acl -LiteralPath $p; \
         $sid = New-Object System.Security.Principal.SecurityIdentifier '{sid}'; \
         $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'Read', 'Allow'))); \
         Set-Acl -LiteralPath $p -AclObject $acl",
        path.display()
    );
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap();
    assert!(status.success(), "Set-Acl {sid}: {status}");
}

#[test]
fn the_service_account_may_read_a_secret_and_other_accounts_still_may_not() {
    // The SID Windows derives for NT SERVICE\HyperIAgent, which needn't exist on this host.
    const SERVICE: &str = "S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "s3cret\r\n").unwrap();
    grant_read_by_sid(&file, SERVICE);
    // The check trusts the service's account only where Windows resolves its name, which a
    // host can do with or without the service installed.
    let script = format!(
        "(New-Object System.Security.Principal.NTAccount('NT SERVICE', '{}')).Translate([System.Security.Principal.SecurityIdentifier]) | Out-Null",
        agent_windows::service::SERVICE_NAME
    );
    let resolves = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap()
        .success();
    let first = check(&file, Readers::OwnerOnly);
    assert_eq!(first.is_ok(), resolves, "resolves={resolves}: {first:?}");
    icacls(&file, &["/grant", &format!("{USERS}:(R)")]);
    let why = check(&file, Readers::OwnerOnly).unwrap_err();
    let named = if resolves { "S-1-5-32-545" } else { "S-1-5-" };
    assert!(why.contains(named) && why.contains("may read it"), "{why}");
}

#[test]
fn a_link_as_the_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("agent.yaml");
    std::fs::write(&target, "sink: {}\n").unwrap();
    let link = dir.path().join("link.yaml");
    std::os::windows::fs::symlink_file(&target, &link).unwrap();
    let why = check(&link, Readers::Anyone).unwrap_err();
    assert!(why.contains("is a link"), "{why}");
}

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J: {status}");
}

#[test]
fn a_junction_on_the_way_is_refused_when_others_can_repoint_it_or_empty_its_target_folder() {
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    let target = open.join("config");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("agent.yaml"), "sink: {}\n").unwrap();
    let link = dir.path().join("link");
    junction(&link, &target);
    let file = link.join("agent.yaml");
    check(&file, Readers::Anyone).unwrap();

    // (where, grant, flags, what the refusal names).
    let cases: [(&Path, &str, &[&str], &str); 2] = [
        (&link, "(WD)", &["/L"], "may repoint it"),
        (&open, "(DC)", &[], "delete or rename what is in"),
    ];
    for (at, grant, flags, named) in cases {
        let grant = format!("{USERS}:{grant}");
        let mut args = vec!["/grant", grant.as_str()];
        args.extend_from_slice(flags);
        icacls(at, &args);
        let why = check(&file, Readers::Anyone).unwrap_err();
        assert!(why.contains("S-1-5-32-545") && why.contains(named), "{why}");
        let mut args = vec!["/remove:g", USERS];
        args.extend_from_slice(flags);
        icacls(at, &args);
    }
    check(&file, Readers::Anyone).unwrap();

    // Refused before anything looks through it, as what it leads to is gone.
    icacls(&link, &["/grant", &format!("{USERS}:(WD)"), "/L"]);
    std::fs::remove_dir_all(&open).unwrap();
    let why = check(&file, Readers::Anyone).unwrap_err();
    assert!(why.contains("may repoint it"), "{why}");
}

#[test]
fn a_relative_path_is_held_to_the_folders_it_starts_from() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("agent.yaml"), "sink: {}\n").unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    let file = Path::new("agent.yaml");
    check(file, Readers::Anyone).unwrap();
    icacls(dir.path(), &["/grant", &format!("{USERS}:(DC)")]);
    let why = check(file, Readers::Anyone).unwrap_err();
    assert!(why.contains("delete or rename what is in"), "{why}");
    // Windows can't delete the folder a process is in.
    std::env::set_current_dir(std::env::temp_dir()).unwrap();
}

#[test]
fn a_service_config_is_read_only_when_the_acl_check_and_the_size_cap_pass() {
    use agent_core::catalogue::Unread;
    use agent_windows::services::{Machine, RegistryMachine};

    set_file_check(check);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("service.conf");
    std::fs::write(&file, "log = x\n").unwrap();
    assert_eq!(RegistryMachine.read_text(&file).unwrap(), "log = x\n");

    std::fs::write(&file, vec![b'a'; (4 << 20) + 1]).unwrap();
    assert_matches!(
        RegistryMachine.read_text(&file),
        Err(Unread::Failed(why)) if why.contains("larger than")
    );

    std::fs::write(&file, "log = x\n").unwrap();
    icacls(&file, &["/grant", &format!("{USERS}:(W)")]);
    // The second time the agent can't read it either.
    for _ in 0..2 {
        assert_matches!(
            RegistryMachine.read_text(&file),
            Err(Unread::Untrusted(why)) if why.contains("may change it")
        );
        icacls(&file, &["/deny", &format!("{}:(RD)", whoami())]);
    }
}

#[test]
fn the_agents_own_account_is_not_an_administrator_to_the_checks() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("agent.yaml");
    std::fs::write(&file, "sink: {}\n").unwrap();
    check(&file, Readers::Anyone).unwrap();
    let user = Command::new("whoami").arg("/user").output().unwrap();
    let user = String::from_utf8_lossy(&user.stdout).into_owned();
    let sid = user.split_whitespace().last().unwrap();
    icacls(&file, &["/grant", &format!("*{sid}:(W)")]);
    check(&file, Readers::Anyone).unwrap();
    let failed = check_admin_only(&file).unwrap_err();
    assert_eq!(failed.why, Distrust::Writable, "{failed:?}");
    assert!(failed.detail.contains(sid), "{failed:?}");
    let missing = check_admin_only(&dir.path().join("missing.yaml")).unwrap_err();
    assert_eq!(missing.why, Distrust::Unread, "{missing:?}");

    let system = std::env::var_os("SystemRoot").unwrap();
    check_admin_only(&Path::new(&system).join("System32").join("kernel32.dll")).unwrap();
}

#[test]
fn a_file_replaced_since_it_was_opened_is_not_the_one_at_its_path() {
    set_file_identity(agent_windows::file_identity::identity);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service.conf");
    std::fs::write(&path, "first").unwrap();
    let opened = std::fs::File::open(&path).unwrap();
    assert!(is_file_at(&opened, &path).unwrap());
    std::fs::rename(&path, dir.path().join("old.conf")).unwrap();
    std::fs::write(&path, "second").unwrap();
    assert!(!is_file_at(&opened, &path).unwrap());
}
