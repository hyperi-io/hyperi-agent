// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/tests.rs
// Purpose:   Tests of the count of tokens in files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::*;

fn homes(places: &[&str]) -> Told {
    Told::Homes(places.iter().map(PathBuf::from).collect())
}

fn ended(files: u64, is_cut: bool) -> Told {
    let count = Count {
        owner: "ann".into(),
        place: Place::Repo,
        rule: "github-pat".into(),
        files,
        others_can_read: 1,
        unknown: 0,
    };
    Told::Ended {
        counts: vec![count],
        left: Left {
            passed: BTreeMap::from([("link".into(), 2)]),
            is_cut,
        },
    }
}

/// What `lines` add up to, each through JSON as the child process sends it.
fn summed(lines: Vec<Told>) -> Summary {
    let mut summary = Summary::default();
    for told in lines {
        let line = serde_json::to_vec(&told).unwrap();
        summary.add(serde_json::from_slice(&line).unwrap());
    }
    summary
}

#[test]
fn a_record_has_the_sums_and_nothing_that_sounds_like_an_alarm() {
    let mut summary = summed(vec![
        Told::Omitted("not_a_local_disk".into()),
        homes(&[
            "/home/ann",
            "/home/bob",
            "/home/cat",
            "/home/dan",
            "/data/ann",
        ]),
        Told::Started(0, Stage::Known),
        ended(1, false),
        Told::Started(0, Stage::Projects),
        ended(3, false),
        Told::Started(1, Stage::Projects),
        ended(1, true),
        Told::Started(2, Stage::Open),
        Told::Passed(2, "link".into()),
        Told::Started(3, Stage::Known),
        ended(0, false),
        Told::Started(3, Stage::Projects),
        Told::Passed(3, "unread".into()),
        Told::Started(4, Stage::Open),
        Told::Absent(4),
        Told::Finished,
    ]);
    let mut order = Order {
        done: vec!["/home/ann".into()],
        stuck: vec!["/home/bob".into()],
    };
    summary.close(&mut order);
    assert_eq!(order, Order::default());
    assert!(summary.is_whole());
    let event = summary.event(Status::Done);
    assert_eq!(
        event["counts"],
        json!([{ "owner": "ann", "place": "repo", "rule": "github-pat", "files": 5,
            "others_can_read": 4, "unknown": 0 }])
    );
    // Reasons and numbers, and never whose home it is.
    assert_eq!(event["homes"], json!({ "whole": 1, "part": 2, "none": 2 }));
    assert_eq!(
        event["homes_left"],
        json!({ "link": 1, "not_a_local_disk": 1, "too_large": 1, "unread": 1 })
    );
    assert!(!event.to_string().contains("/home"));
    assert_eq!(event["passed_over"], json!({ "link": 8 }));
    assert_eq!(
        (&event["kind"], &event["status"]),
        (&json!("state"), &json!("done"))
    );
    let text = event.to_string().to_lowercase();
    for word in [
        "leak",
        "breach",
        "exposed",
        "compromised",
        "critical",
        "alert",
    ] {
        assert!(!text.contains(word), "{word}");
    }
    // A sink that scrubs leaves it as it is.
    let fields = |event: &Value| {
        let fields = event.as_object().unwrap().iter();
        fields
            .map(|(name, value)| (name.clone(), value.to_string()))
            .collect()
    };
    assert_eq!(crate::scrub::secret_fields(fields(&event)), [].into());
}

#[test]
fn the_next_count_starts_with_what_this_one_did_not_get_to() {
    let paths = |homes: &[&str]| homes.iter().map(PathBuf::from).collect::<Vec<_>>();
    let known = |at| [Told::Started(at, Stage::Known), ended(0, false)];
    let mut order = Order {
        done: paths(&["/c", "/a", "/gone"]),
        stuck: paths(&["/d"]),
    };
    // The projects of the second were not read, so it isn't done.
    let mut lines = vec![homes(&["/b", "/c", "/a", "/d"])];
    lines.extend((0..3).flat_map(known));
    lines.extend([Told::Started(0, Stage::Projects), ended(0, false)]);
    lines.push(Told::Finished);
    let mut late = summed(lines);
    late.close(&mut order);
    assert!(!late.is_whole());
    assert_eq!(order.done, paths(&["/c", "/a", "/gone", "/b"]));
    assert_eq!(order.stuck, paths(&["/d"]));
    let event = late.event(Status::Partial);
    assert_eq!(event["homes"], json!({ "whole": 1, "part": 2, "none": 1 }));
    assert_eq!(event["homes_left"], json!({ OUT_OF_TIME: 3 }));

    // One the child process never came back from goes after all others.
    let mut hung = summed(vec![homes(&["/c", "/a"]), Told::Started(0, Stage::Open)]);
    hung.close(&mut order);
    assert!(!hung.is_whole());
    assert_eq!(order.done, paths(&["/a", "/gone", "/b"]));
    assert_eq!(order.stuck, paths(&["/d", "/c"]));
    let event = hung.event(Status::Partial);
    assert_eq!(event["homes_left"], json!({ NO_ANSWER: 1, OUT_OF_TIME: 1 }));

    // More homes than one scan takes on are left for the next, and one that isn't there goes
    // behind them.
    let mut many = summed(vec![
        Told::Omitted(TOO_MANY.into()),
        homes(&["/none"]),
        Told::Started(0, Stage::Open),
        Told::Absent(0),
        Told::Finished,
    ]);
    many.close(&mut order);
    assert!(!many.is_whole());
    assert_eq!(order.done, paths(&["/a", "/gone", "/b", "/none"]));
}

#[test]
fn a_system_folder_is_no_place_for_a_home() {
    for (path, is) in [
        ("/", true),
        ("/usr/games", true),
        ("/etc", true),
        ("/run/user/1000", true),
        ("/private/tmp/x", true),
        ("/private/var/tmp", true),
        ("/var/tmp/x", true),
        ("/LIBRARY/x", cfg!(target_os = "macos")),
        ("/usrlocal", false),
        ("/home/ann", false),
        ("/var/lib/postgresql", false),
        ("/projects", false),
    ] {
        assert_eq!(is_system(Path::new(path)), is, "{path}");
    }
}
