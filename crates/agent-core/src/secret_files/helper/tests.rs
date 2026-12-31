// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/helper/tests.rs
// Purpose:   Tests of one pass over the homes of a system
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::os::unix::fs::symlink;

use super::super::way::mount;
use super::*;

const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");

/// What a scan of `system` in `order` comes across, a line for each.
fn scanned(system: &System, order: &Order, until: Option<Instant>) -> Vec<String> {
    let scan = Scan {
        system,
        finder: TokenFinder::new().unwrap(),
        grants: &|_, _| false,
        limits: Limits::default(),
        until,
    };
    let mut places = Vec::new();
    let mut lines = Vec::new();
    let homes = Homes::find(system, &["/work".into()]);
    scan.run(homes, order, &mut |seen| {
        lines.push(match seen {
            Seen::Homes(homes) => {
                places.extend(homes.iter().map(|home| home.place.display().to_string()));
                return Ok(());
            }
            Seen::Omitted(home, why) => format!("omitted {} {why}", home.display()),
            Seen::Started(at, stage) => format!("{stage:?} {}", places[at]),
            Seen::Found(found, _) => format!("found {}", found.rule),
            Seen::Ended(left) if left.passed.is_empty() => return Ok(()),
            Seen::Ended(left) => format!("left {:?}", left.passed),
            Seen::Passed(_, why) => format!("passed {why}"),
            Seen::Absent(_) => "absent".to_owned(),
            Seen::Finished => "finished".to_owned(),
        });
        Ok(())
    })
    .unwrap();
    lines
}

#[test]
fn every_login_file_is_read_before_any_project_and_a_home_that_hung_goes_last() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let is_mac = cfg!(target_os = "macos");
    let base = if is_mac { "/Users" } else { "/home" };
    let admin = if is_mac { "/var/root" } else { "/root" };
    let below = root.join(&base[1..]);
    for folder in ["abe", "bob", "cat/app", "far"] {
        std::fs::create_dir_all(below.join(folder)).unwrap();
    }
    for folder in ["data/ann/app", "work", "etc"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    // One home by two names, and another inside it.
    symlink("/data/ann", below.join("ann")).unwrap();
    for file in ["data/ann/.npmrc", "data/ann/app/.env", "work/.env"] {
        std::fs::write(root.join(file), format!("T={PAT}\n")).unwrap();
    }
    let passwd = "ann:x:1001:1001::/data/ann:/bin/bash\ndan:x:1002:1002::/data/ann/app:/bin/sh\n";
    std::fs::write(root.join("etc/passwd"), passwd).unwrap();
    let system = System {
        root,
        mounts: vec![mount("/", "ext4"), mount(&format!("{base}/far"), "nfs4")],
    };
    let order = Order {
        done: vec![format!("{base}/bob").into()],
        stuck: vec![format!("{base}/cat").into(), format!("{base}/abe").into()],
    };
    let far = format!("omitted {base}/far not_a_local_disk");
    assert_eq!(
        scanned(&system, &order, None),
        [
            &*far,
            &format!("Open {base}/ann"),
            &format!("Open {admin}"),
            "absent",
            "Open /data/ann",
            "absent",
            "Open /data/ann/app",
            "Open /work",
            &format!("Open {base}/bob"),
            &format!("Known {base}/ann"),
            "found github-pat",
            "Known /data/ann/app",
            &format!("Known {base}/bob"),
            &format!("Projects {base}/ann"),
            "left {\"another_home\": 1}",
            "Projects /data/ann/app",
            "found github-pat",
            "Projects /work",
            "found github-pat",
            &format!("Projects {base}/bob"),
            &format!("Open {base}/cat"),
            &format!("Open {base}/abe"),
            &format!("Known {base}/cat"),
            &format!("Known {base}/abe"),
            &format!("Projects {base}/cat"),
            &format!("Projects {base}/abe"),
            "finished",
        ]
    );
    // Nothing is touched once the time is up.
    let late = scanned(&system, &order, Some(Instant::now()));
    assert_eq!(late, [&*far, "finished"]);
}
