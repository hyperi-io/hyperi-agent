// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/helper/tests.rs
// Purpose:   Tests of one pass over the homes of a system
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use super::super::way::mount;
use super::*;

const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");

/// A scan of `system` with no end and no access lists.
fn scan(system: &System) -> Scan<'_> {
    Scan {
        system,
        finder: TokenFinder::new().unwrap(),
        grants: &|_, _| false,
        limits: Limits::default(),
        until: None,
        most: MOST_HOMES,
    }
}

/// What `scan` comes across in `folders` and the homes in `order`, a line for each.
fn scanned(scan: Scan<'_>, folders: &[PathBuf], order: &Order) -> Vec<String> {
    let mut places = Vec::new();
    let mut lines = Vec::new();
    let homes = Homes::find(scan.system, folders);
    scan.run(homes, order, &mut |seen| {
        lines.push(match seen {
            Seen::Homes(homes) => {
                places.extend(homes.iter().map(|home| home.place.display().to_string()));
                return Ok(());
            }
            Seen::Omitted(home, why) => format!("omitted {} {why}", home.display()),
            Seen::Unlisted(list, why) => format!("unlisted {} {why}", list.display()),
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
    let folders = ["/work".into()];
    assert_eq!(
        scanned(scan(&system), &folders, &order),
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
    let mut late = scan(&system);
    late.until = Some(Instant::now());
    assert_eq!(scanned(late, &folders, &order), [&*far, "finished"]);

    // With too many homes, those that hung are still among the ones it takes on.
    let mut few = scan(&system);
    few.most = 3;
    let lines = scanned(few, &folders, &order);
    let opened = lines.iter().filter(|line| line.starts_with("Open"));
    let opened: Vec<_> = opened.map(String::as_str).collect();
    let names = ["ann", "cat", "abe"].map(|name| format!("Open {base}/{name}"));
    assert_eq!(opened, names);
    let is_left = |line: &&String| line.ends_with(TOO_MANY);
    assert_eq!(lines.iter().filter(is_left).count(), 5);
}

/// Two homes with a token in each, on a system whose `/etc/passwd` knows who runs the test.
fn two_homes() -> (tempfile::TempDir, System) {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let is_mac = cfg!(target_os = "macos");
    let below = root.join(if is_mac { "Users" } else { "home" });
    for (file, mode) in [("ann/.npmrc", 0o644), ("bob/app/.env", 0o600)] {
        let file = below.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, format!("T={PAT}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let uid = root.metadata().unwrap().uid();
    let other = if uid == 4242 { 4243 } else { 4242 };
    let shell = "/usr/sbin/nologin";
    let passwd = format!("me:x:{uid}:{uid}::/:{shell}\neve:x:{other}:{other}::/:{shell}\n");
    std::fs::create_dir(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/passwd"), passwd).unwrap();
    let mounts = Vec::new();
    (dir, System { root, mounts })
}

#[test]
fn each_answer_has_the_counts_of_its_own_home_and_stage() {
    let (_dir, system) = two_homes();
    let is_mac = cfg!(target_os = "macos");
    let env = if is_mac { "Users" } else { "home" };
    let env = system.root.join(env).join("bob/app/.env");
    let listed = env.metadata().unwrap().ino();
    let has_list = |fd: BorrowedFd<'_>, right| {
        let is_it = |stat: rustix::fs::Stat| u128::from(stat.st_ino) == u128::from(listed);
        right == Right::Read && rustix::fs::fstat(fd).is_ok_and(is_it)
    };
    let mut scan = scan(&system);
    scan.grants = &has_list;
    let mut counts = Counts::new();
    let mut at = None;
    let mut answers = Vec::new();
    let homes = Homes::find(&system, &[]);
    scan.run(homes, &Order::default(), &mut |seen| {
        match told(seen, &mut counts) {
            Some(Told::Started(home, stage)) => at = Some((home, stage)),
            Some(Told::Ended { counts, .. }) => answers.push((at.unwrap(), counts)),
            _ => {}
        }
        Ok(())
    })
    .unwrap();
    let count = |place, others_can_read, unknown| Count {
        owner: "me".into(),
        place,
        rule: "github-pat".into(),
        files: 1,
        others_can_read,
        unknown,
    };
    assert_eq!(
        answers,
        [
            ((0, Stage::Open), vec![]),
            ((1, Stage::Open), vec![]),
            ((0, Stage::Known), vec![count(Place::Login, 1, 0)]),
            ((1, Stage::Known), vec![]),
            ((0, Stage::Projects), vec![]),
            ((1, Stage::Projects), vec![count(Place::Folder, 0, 1)]),
        ]
    );
}

/// What a count says that runs out of time once it starts `stage` of the home at `last`.
fn cut_at(system: &System, last: usize, stage: Stage) -> super::super::Summary {
    let mut time = Duration::from_millis(500);
    loop {
        let mut scan = scan(system);
        let until = Instant::now() + time;
        scan.until = Some(until);
        let mut counts = Counts::new();
        let mut summary = super::super::Summary::default();
        let mut is_there = false;
        let homes = Homes::find(system, &[]);
        scan.run(homes, &Order::default(), &mut |seen| {
            if matches!(seen, Seen::Started(at, started) if (at, started) == (last, stage)) {
                is_there = Instant::now() < until;
                std::thread::sleep(until.saturating_duration_since(Instant::now()));
            }
            if let Some(told) = told(seen, &mut counts) {
                summary.add(told);
            }
            Ok(())
        })
        .unwrap();
        if is_there {
            return summary;
        }
        // A busy host ran out of time on the way.
        time *= 2;
    }
}

#[test]
fn a_count_that_ends_in_a_home_says_so_and_the_next_starts_with_another() {
    let (_dir, system) = two_homes();
    let second = Homes::find(&system, &[]).all[1].place.display().to_string();
    for (last, stage) in [(0, Stage::Known), (1, Stage::Projects)] {
        let mut summary = cut_at(&system, last, stage);
        let mut order = Order::default();
        summary.close(&mut order);
        assert!(!summary.is_whole(), "{stage:?}");
        let covered = summary.homes[last].covered();
        assert_eq!(covered, ("part", Some(OUT_OF_TIME)), "{stage:?}");
        let next = scanned(scan(&system), &[], &order);
        assert_eq!(next[0], format!("Open {second}"), "{stage:?}");
    }
}

#[test]
fn a_file_two_scans_come_to_counts_once_for_each_rule() {
    let (_dir, system) = two_homes();
    let is_mac = cfg!(target_os = "macos");
    let ssh = Path::new(if is_mac { "/Users" } else { "/home" }).join("ann/.ssh");
    let file = system
        .root
        .join(ssh.strip_prefix("/").unwrap())
        .join(".env");
    std::fs::create_dir(file.parent().unwrap()).unwrap();
    let key = "-----BEGIN PRIVATE KEY-----\nMAMCAQA=\n-----END PRIVATE KEY-----\n";
    std::fs::write(&file, format!("{key}T={PAT}\n")).unwrap();
    let mut lines = scanned(scan(&system), &[ssh], &Order::default());
    lines.retain(|line| line.starts_with("found"));
    // The login file, the key, the token in the other home, then what else the key's file has.
    let token = "found github-pat";
    let [key, cut] = ["ssh-key-no-passphrase", "grippo-private-key-unterminated"];
    let [key, cut] = [key, cut].map(|rule| format!("found {rule}"));
    assert_eq!(lines, [token, &key, token, token, &cut]);
}

#[test]
fn a_list_ends_at_the_first_line_that_is_not_written() {
    let (_dir, system) = two_homes();
    let homes = Homes::find(&system, &[]);
    let mut found = 0;
    let said = scan(&system).run(homes, &Order::default(), &mut |seen| {
        if matches!(seen, Seen::Found(..)) {
            found += 1;
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    });
    assert_eq!(said.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(found, 1);
}

#[test]
fn a_site_folder_in_or_at_a_home_takes_no_login_file_from_it() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let base = if cfg!(target_os = "macos") {
        "/Users"
    } else {
        "/home"
    };
    let below = root.join(&base[1..]);
    for file in ["ann/.aws/credentials", "ann/.gemini/.env", "bob/.npmrc"] {
        let file = below.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, format!("T={PAT}\n")).unwrap();
    }
    // A home by another name, which only the site gives.
    symlink(format!("{base}/bob"), root.join("team")).unwrap();
    std::fs::create_dir(root.join("etc")).unwrap();
    symlink("group", root.join("etc/passwd")).unwrap();
    let system = System {
        root,
        mounts: Vec::new(),
    };
    let folders = [
        format!("{base}/ann/.aws"),
        format!("{base}/ann/.gemini"),
        "/team".to_owned(),
    ];
    let folders = folders.map(PathBuf::from);
    let lines = scanned(scan(&system), &folders, &Order::default());
    let lines: Vec<_> = (lines.iter())
        .filter(|line| !line.starts_with("Open") && !line.starts_with("left"))
        .collect();
    assert_eq!(
        lines,
        [
            "unlisted /etc/passwd link",
            "absent",
            "absent",
            &format!("Known {base}/ann"),
            "found aws-login",
            "found github-pat",
            &format!("Known {base}/bob"),
            "found github-pat",
            &format!("Projects {base}/ann"),
            &format!("Projects {base}/bob"),
            &format!("Projects {base}/ann/.aws"),
            &format!("Projects {base}/ann/.gemini"),
            "finished",
        ]
    );
}

#[test]
fn a_path_is_printed_with_no_character_that_hides_part_of_it() {
    let path = "/home/an\u{1b}[2Jn/\u{202e}vne.\u{2066}/it's \u{e9}";
    let want = "/home/an\\u{1b}[2Jn/\\u{202e}vne.\\u{2066}/it\\'s \u{e9}";
    assert_eq!(shown(path), want);
}
