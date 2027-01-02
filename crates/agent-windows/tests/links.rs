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

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use agent_core::file_tail::{LinkCheck, set_link_check};
use agent_windows::links::{CHECK, long_path};

use common::Tail;

fn mklink(kind: &str, link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/c", "mklink", kind])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success(), "mklink {kind}: {status}");
}

fn junction(link: &Path, target: &Path) {
    mklink("/J", link, target);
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

/// Removes an empty folder or a junction, which a listing that has it open can hold up.
fn remove_folder(at: &Path) {
    let since = Instant::now();
    while let Err(e) = fs::remove_dir(at) {
        assert!(since.elapsed() < Duration::from_secs(30), "{e}");
        std::thread::sleep(Duration::from_millis(1));
    }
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

/// What a tail of `pattern` reads, beside a file that shows it has listed.
async fn read_through(pattern: &Path) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    write_log(&dir.path().join("app.log"), "beside");
    let mut tail = Tail::start(&[pattern.to_path_buf(), dir.path().join("*.log")]);
    assert!(
        tail.until(Duration::from_secs(10), |got| got
            .contains(&"beside".to_string()))
            .await,
        "{}: nothing read",
        pattern.display()
    );
    let mut got = tail.stop_after(Duration::from_millis(300)).await;
    got.retain(|line| line != "beside");
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_junction_on_the_way_to_a_folder_has_to_be_a_trusted_accounts() {
    set_link_check(CHECK);
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    write_log(&at("outside").join("app.log"), "outside");
    fs::create_dir(at("site")).unwrap();
    // The trusted junction points into a folder that has another one in it.
    junction(&at("site").join("logs"), &at("outside"));
    junction(&at("web"), &at("site").join("logs"));
    assert_eq!(read_through(&at("web").join("*.log")).await, ["outside"]);
    set_link_owner(&at("site").join("logs"), "*S-1-5-32-545");
    assert_eq!(read_through(&at("web").join("*.log")).await, [""; 0]);
}

/// Runs a command when it's dropped, so a test that fails leaves nothing behind.
struct Then(&'static str, Vec<String>);

impl Drop for Then {
    fn drop(&mut self) {
        let _ = Command::new(self.0).args(&self.1).status();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_leads_where_windows_takes_it() {
    set_link_check(CHECK);
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    write_log(&at("releases").join("v1").join("app.log"), "v1");
    write_log(&at("v2").join("app.log"), "v2");
    write_log(&at("closed").join("open").join("app.log"), "open");
    junction(&at("current"), &at("releases").join("v1"));
    // Windows takes `..` from the junction where there is one on the way, not from its target.
    write_log(&at("shared").join("app.log"), "beside the junction");
    let beside_v1 = at("releases").join("shared").join("app.log");
    write_log(&beside_v1, "beside v1");
    let relative = at("releases").join("v1").join("logs");
    mklink("/D", &relative, Path::new(r"..\shared"));
    let run = |program: &str, args: &[&str]| {
        let status = Command::new(program).args(args).status().unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    };
    // Nobody but SYSTEM may open this folder, and everyone may open the one in it.
    let (closed, open) = (at("closed"), at("closed").join("open"));
    let (closed, open) = (closed.to_str().unwrap(), open.to_str().unwrap());
    run("icacls", &[open, "/inheritance:d"]);
    run(
        "icacls",
        &[closed, "/inheritance:r", "/grant:r", "*S-1-5-18:(F)"],
    );
    let _open_again = Then("icacls", vec![closed.into(), "/reset".into()]);
    // A drive letter for the folder with the junction in it.
    let folder = dir.path().to_str().unwrap();
    let letter = ('G'..='Z')
        .rev()
        .find(|c| !Path::new(&format!(r"{c}:\")).exists());
    let drive = format!("{}:", letter.unwrap());
    run("subst", &[&drive, folder]);
    let _unmap = Then("subst", vec![drive.clone(), "/D".into()]);
    // The same folder as a file server has it.
    let share = PathBuf::from(format!(r"\\localhost\{}", folder.replacen(':', "$", 1)));

    let cases = [
        (at("current").join("*.log"), "v1"),
        (at("current").join("..").join("v2").join("*.log"), "v2"),
        (relative.join("*.log"), "beside v1"),
        (
            at("current").join("logs").join("*.log"),
            "beside the junction",
        ),
        (at("v2.").join("*.log"), "v2"),
        (at("V2").join("*.log"), "v2"),
        (at("closed").join("open").join("*.log"), "open"),
        (at("CLOSED").join("open").join("*.log"), "open"),
        (PathBuf::from(format!(r"{drive}\current\*.log")), "v1"),
        (PathBuf::from(format!(r"{drive}\v2\*.log")), "v2"),
        (share.join("current").join("*.log"), "v1"),
        (share.join("v2").join("*.log"), "v2"),
    ];
    for (pattern, want) in cases {
        assert_eq!(
            read_through(&pattern).await,
            [want],
            "{}",
            pattern.display()
        );
    }
}

#[test]
fn a_short_name_is_spelt_out() {
    let dir = tempfile::Builder::new()
        .prefix("a folder with a long name ")
        .tempdir()
        .unwrap();
    let long = long_path(dir.path()).unwrap();
    let real = fs::canonicalize(dir.path()).unwrap();
    assert_eq!(
        format!(r"\\?\{}", long.display()).to_lowercase(),
        real.display().to_string().to_lowercase()
    );
    long_path(&dir.path().join("not there")).unwrap_err();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_that_turns_into_a_junction_while_it_is_looked_up_is_never_read_through() {
    set_link_check(CHECK);
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    write_log(&at("plain").join("app.log"), "plain");
    write_log(&at("outside").join("secret.log"), "outside");
    write_log(&at("outside").join("sub").join("secret.log"), "outside");
    // A junction there at the first listing would be followed, as a trusted account makes it.
    fs::create_dir_all(at("logs").join("sub")).unwrap();

    // So many patterns that one of them is always being looked up.
    let mut patterns: Vec<_> = (0..50)
        .map(|n| at("logs").join(format!("*{n}.log")))
        .collect();
    // Below the folder that is swapped, a step is only as good as its parent.
    patterns.extend((0..50).map(|n| at("logs").join("sub").join(format!("*{n}*.log"))));
    patterns.extend([
        at("logs").join("*.log"),
        at("logs").join("sub").join("*.log"),
        at("plain").join("*.log"),
    ]);
    let mut tail = Tail::start_with(&patterns, Duration::from_millis(1), 64);
    assert!(
        tail.until(Duration::from_secs(10), |got| !got.is_empty())
            .await,
        "nothing read"
    );
    let (logs, outside) = (at("logs"), at("outside"));
    remove_folder(&logs.join("sub"));
    remove_folder(&logs);
    let swaps = std::thread::spawn(move || {
        for _ in 0..100 {
            // mklink makes a plain folder and then turns it into the junction.
            junction(&logs, &outside);
            // Long enough for a listing to read below it.
            std::thread::sleep(Duration::from_millis(20));
            remove_folder(&logs);
        }
    });
    while !swaps.is_finished() {
        tail.until(Duration::from_millis(100), |_| false).await;
    }
    swaps.join().unwrap();
    let got = tail.stop_after(Duration::from_millis(300)).await;
    assert_eq!(got, ["plain"]);
}

/// The junction [`swap`] replaces the next time a link's owner is asked for, and where to.
static SWAP: Mutex<Option<(PathBuf, PathBuf)>> = Mutex::new(None);

/// The owner of `link`, and by then a user's junction is in its place.
fn swap(link: &File) -> io::Result<bool> {
    let trusted = (CHECK.trusted_owner)(link);
    let swap = SWAP.lock().unwrap().take();
    if let Some((at, to)) = swap {
        assert!(trusted.as_ref().is_ok_and(|ours| *ours), "{trusted:?}");
        fs::remove_dir(&at).unwrap();
        junction(&at, &to);
        set_link_owner(&at, "*S-1-5-32-545");
    }
    trusted
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_junction_swapped_once_its_owner_is_known_is_not_followed() {
    set_link_check(LinkCheck {
        trusted_owner: swap,
        ..CHECK
    });
    // Here the open link no longer leads anywhere. A file server follows the one that is there by
    // then, so its owner is asked for again.
    for on_a_share in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        write_log(&at("target").join("app.log"), "linked");
        write_log(&at("outside").join("app.log"), "outside");
        junction(&at("logs"), &at("target"));
        *SWAP.lock().unwrap() = Some((at("logs"), at("outside")));
        let mut pattern = at("logs").join("*.log");
        if on_a_share {
            let path = pattern.to_str().unwrap().replacen(':', "$", 1);
            pattern = PathBuf::from(format!(r"\\localhost\{path}"));
        }
        let got = read_through(&pattern).await;
        assert_eq!(got, [""; 0], "{}", pattern.display());
        assert!(SWAP.lock().unwrap().is_none(), "swapped");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_that_was_a_plain_folder_for_a_while_is_followed_again() {
    set_link_check(CHECK);
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let logs = at("logs");
    write_log(&at("target").join("app.log"), "linked");
    junction(&logs, &at("target"));
    let mut tail = Tail::start(&[logs.join("*.log")]);
    let mut read = async |line: &str| {
        let has = |got: &[String]| got.iter().any(|read| read == line);
        assert!(tail.until(Duration::from_secs(10), has).await, "{line}");
    };
    read("linked").await;
    remove_folder(&logs);
    write_log(&logs.join("plain.log"), "plain");
    read("plain").await;
    fs::remove_file(logs.join("plain.log")).unwrap();
    remove_folder(&logs);
    junction(&logs, &at("target"));
    write_log(&at("target").join("later.log"), "later");
    read("later").await;
    let got = tail.stop_after(Duration::from_millis(300)).await;
    assert_eq!(got, ["linked", "plain", "later"]);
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
