// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/checks.rs
// Purpose:   The periodic checks against the shared cases, the schemas and a real pipeline
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The periodic checks against `compliance/`, and through a real pipeline.

use std::fs;
use std::path::{Path, PathBuf};

use agent_core::checks::facts::{End, Fact, Found, Kind, Method, Target, TargetId, Unreadable};
use agent_core::checks::judge::{Device, Scan};
use agent_core::checks::state::{State, stamp};
use agent_core::checks::{Loose, Plan, Set, Shared};
use agent_core::secret::Distrust;
use scalo::crypto::CryptoProfile;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::json_schema::problems;

/// Largest record, as compact JSON.
const MAX_RECORD: usize = 7000;

fn compliance(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../compliance")
        .join(path)
}

fn json_file(path: PathBuf) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

pub fn schema(name: &str) -> Value {
    json_file(compliance(&format!("schema/{name}.schema.json")))
}

fn read<T: for<'de> Deserialize<'de>>(value: &Value) -> T {
    T::deserialize(value).unwrap()
}

/// The fact a case file holds.
fn fact(doc: &Value) -> Fact {
    let target = &doc["target"];
    let text = |key: &str| target[key].as_str().unwrap_or_default().to_owned();
    let words = |key: &str| doc.get(key).map(read::<Vec<String>>);
    let found = if doc["off"] == true {
        Found::Off
    } else if let Some(why) = doc.get("unreadable") {
        Found::Unreadable(read::<Unreadable>(why))
    } else {
        Found::Values(words("values").unwrap())
    };
    let id = TargetId::new(&text("id")).unwrap();
    let target = Target {
        version: text("version"),
        path: text("path"),
        role: target.get("role").map(read::<End>),
        ..Target::new(id, text("name"), read::<Kind>(&target["kind"]))
    };
    Fact {
        fixed: doc["fixed"] == true,
        available: words("available"),
        ..Fact::new(
            target,
            doc["check"].as_str().unwrap(),
            read::<Method>(&doc["method"]),
            found,
        )
    }
}

fn state_doc(state: &State) -> Value {
    json!({
        "schema": 1,
        "boot": state.boot,
        "full": stamp(state.full),
        "results": state.results,
    })
}

/// The records of a case and the state after it.
fn run_case(shared: &Shared, case: &Value) -> (Vec<Value>, Value) {
    let text = |path: &str| case.pointer(path).and_then(Value::as_str).unwrap();
    let now = OffsetDateTime::parse(text("/now"), &Rfc3339).unwrap();
    let device = Device::new(
        text("/device/hostname"),
        text("/device/uid"),
        text("/device/os/name"),
        text("/device/os/type"),
    );
    let scan = Scan {
        now,
        boot: text("/boot"),
        interval_secs: case["interval_secs"].as_u64().unwrap(),
        scan_uid: text("/scan_uid"),
        checker_hash: text("/checker_hash"),
        product: (text("/product/name"), text("/product/version")),
        device: &device,
    };
    let before = case.get("state").and_then(|state| {
        let results = state["results"].as_object()?;
        let rows = results.iter().map(|(row, one)| (row.as_str(), one.clone()));
        let read = State::read(state["boot"].as_str()?, state["full"].as_str()?, rows, now);
        // The agent keeps no `schema` number with its state.
        if state["schema"].as_f64() != Some(1.0) {
            return None;
        }
        let wrong = problems(&schema("state"), state);
        assert!(read.is_none() || wrong.is_empty(), "{wrong:?}");
        read
    });
    if let Some(untrusted) = case.get("untrusted") {
        let loose = Loose {
            path: Path::new(text("/untrusted/path")),
            why: match untrusted["why"].as_str().unwrap() {
                "writable" => Distrust::Writable,
                "link" => Distrust::Link,
                "unread" => Distrust::Unread,
                "mismatch" => Distrust::Mismatch,
                other => panic!("no such reason: {other}"),
            },
        };
        let mut sets = [Set::Tls, Set::Site].into_iter();
        let set = sets.find(|set| set.as_str() == case["set"]).unwrap();
        // It takes no state, so what is stored stays, a damaged one included.
        let state = case.get("state").cloned().unwrap_or_default();
        return (vec![scan.untrusted(shared, set, loose)], state);
    }
    let plan = case.get("checks").map_or_else(
        || Plan::tls(shared, &case["profile"]),
        |checks| Plan::site(shared, checks, text("/checks_hash").to_owned()),
    );
    match plan {
        Ok(plan) => {
            let facts: Vec<Fact> = case["facts"].as_array().unwrap().iter().map(fact).collect();
            let judged = scan.judge(shared, &plan, &facts, before.as_ref());
            let checked = judged.records.into_iter().map(|(_, record)| record);
            (
                checked.chain([judged.summary]).collect(),
                state_doc(&judged.state),
            )
        }
        Err(refusal) => (
            vec![scan.refused(&refusal, before.as_ref())],
            before.as_ref().map_or(Value::Null, state_doc),
        ),
    }
}

/// Where `got` and `want` first differ.
fn difference(at: &str, got: &Value, want: &Value) -> Option<String> {
    match (got, want) {
        (Value::Object(ours), Value::Object(theirs)) => {
            let mut keys = ours.keys().chain(theirs.keys());
            keys.find_map(|key| {
                let at = format!("{at}.{key}");
                match (ours.get(key), theirs.get(key)) {
                    (Some(one), Some(other)) => difference(&at, one, other),
                    (one, _) => Some(format!("{at} is {}", one.map_or("missing", |_| "extra"))),
                }
            })
        }
        (Value::Array(ours), Value::Array(theirs)) if ours.len() == theirs.len() => (ours.iter())
            .zip(theirs)
            .enumerate()
            .find_map(|(n, (one, other))| difference(&format!("{at}[{n}]"), one, other)),
        _ => (got != want).then(|| format!("{at} is {got}, not {want}")),
    }
}

/// What is wrong with a record by the schema and the size limit.
pub fn record_problems(record: &Value, schema: &Value) -> Vec<String> {
    let mut found = problems(schema, record);
    let size = record.to_string().len();
    if size > MAX_RECORD {
        found.push(format!("a record is {size} bytes"));
    }
    found
}

#[test]
fn every_shared_case_gives_the_same_records_and_state() {
    let shared = Shared::built_in().unwrap();
    let record = schema("record");
    let mut failures = Vec::new();
    let mut names: Vec<PathBuf> = fs::read_dir(compliance("cases"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "there are no cases");
    for path in &names {
        let name = path.file_name().unwrap().to_string_lossy();
        let case = json_file(path.clone());
        let (records, state) = run_case(&shared, &case);
        for sent in &records {
            failures.extend(
                record_problems(sent, &record)
                    .into_iter()
                    .map(|problem| format!("{name}: {problem}")),
            );
        }
        let pairs = [
            ("records", json!(records), &case["records"]),
            ("state_after", state, &case["state_after"]),
        ];
        for (part, got, want) in pairs {
            failures.extend(difference(part, &got, want).map(|why| format!("{name}: {why}")));
        }
    }
    println!("{} cases, {} problems", names.len(), failures.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Each axis the TLS library has a list for, as the profile the agent's own connections use has
/// it.
#[test]
fn the_built_in_profiles_take_what_the_agents_own_connections_offer() {
    let profiles = json_file(compliance("compliance.json"))["profiles"].take();
    for profile in [CryptoProfile::Cnsa2, CryptoProfile::Cnsa2Strict] {
        let lists = profile.openssl_lists();
        for (axis, offered) in [
            ("versions", lists.min_protocol),
            ("ciphers", lists.tls13_ciphersuites),
            ("groups", lists.groups),
            ("signatures", lists.sigalgs),
        ] {
            let limits = &profiles[profile.as_str()][axis];
            let mut taken = Vec::new();
            taken.extend(limits.as_str().or_else(|| limits["allow"].as_str()));
            let dated = limits["until"].as_array().into_iter().flatten();
            taken.extend(dated.filter_map(|entry| entry["name"].as_str()));
            taken.sort_unstable();
            let mut offered: Vec<&str> = offered.split(':').collect();
            offered.sort_unstable();
            assert_eq!(taken, offered, "{profile} {axis}");
        }
    }
}

/// `profile` with `changes` made to it, a null taking the key away.
fn changed(profile: &Value, changes: &Value) -> Value {
    let mut doc = profile.clone();
    for (key, value) in changes.as_object().unwrap() {
        if value.is_null() {
            doc.as_object_mut().unwrap().remove(key);
        } else {
            doc[key] = value.clone();
        }
    }
    doc
}

/// The loader refuses what the schema refuses, and what is right by the schema alone is refused
/// only for a name.
#[test]
fn a_profile_loads_or_names_its_first_mistake() {
    let shared = Shared::built_in().unwrap();
    let schema = schema("profile");
    let good = json!({ "schema": 1, "name": "site-web", "version": "2027.1", "groups": "x25519" });
    let names = json_file(compliance("compliance.json"))["names"]["ciphers"].take();
    let suites: Vec<&String> = names.as_object().unwrap().keys().collect();
    let list = |n: usize| json!(suites[..n]);
    let many = |n: usize| json!({ "ciphers": list(n) });
    let own = |row: Value| json!({ "groups": "newkem", "names": { "groups": { "newkem": row } } });
    let dated = |date: &str| json!({ "groups": { "until": [{ "name": "x25519", "date": date }] } });
    let needed = |needs: Value| json!({ "groups": { "require": needs } });

    let loads = [
        json!({}),
        json!({ "groups": [] }),
        json!({ "groups": {} }),
        json!({ "schema": 1.0 }),
        json!({ "extends": "cnsa2", "groups": { "allow": "0x001D", "replace": true } }),
        many(128),
        json!({ "certificates": ["RSA-3072", "ec p384"] }),
        json!({ "signatures": "RSAE-PSS/SHA256" }),
        json!({ "title": "Web", "source": "https://example.com/a" }),
        dated("2027-06-30"),
        needed(json!("x25519")),
        needed(json!(["x25519", { "name": "x448", "from": "2030-01-01" }])),
        own(json!({})),
        own(json!({ "code": "0xFE99", "also": ["fastkem"] })),
    ];
    for changes in loads {
        let doc = changed(&good, &changes);
        assert_eq!(problems(&schema, &doc), Vec::<String>::new(), "{changes}");
        let loaded = Plan::tls(&shared, &doc);
        assert!(loaded.is_ok(), "{changes}: {}", loaded.unwrap_err().detail);
    }

    let unknown = [
        (
            json!({ "certificates": "RSA-03072" }),
            "certificates: RSA-03072 is not a known name",
        ),
        (
            json!({ "certificates": { "until": [{ "name": "RSA-PSS", "date": "2030-01-01" }] } }),
            "certificates: RSA-PSS is not a known name",
        ),
        (
            json!({ "groups": "x2519" }),
            "groups: x2519 is not a known name",
        ),
        (
            json!({ "names": { "ciphers": { "new-suite": {} } }, "groups": "new-suite" }),
            "groups: new-suite is not a known name",
        ),
        (
            json!({ "names": { "ciphers": { "newsuite": {} } } }),
            "names is not valid",
        ),
        (
            json!({ "names": { "ciphers": { "NEW+SUITE-1": {} } } }),
            "names is not valid",
        ),
        (
            json!({ "name": "cnsa2" }),
            "name: cnsa2 is a built-in profile's",
        ),
    ];
    for (changes, detail) in unknown {
        let doc = changed(&good, &changes);
        assert_eq!(problems(&schema, &doc), Vec::<String>::new(), "{changes}");
        assert_eq!(Plan::tls(&shared, &doc).unwrap_err().detail, detail);
    }

    let whole = "the profile is not valid";
    let wrong = [
        (json!({ "schema": null }), whole),
        (json!({ "name": null }), whole),
        (json!({ "version": null, "groups": 7 }), whole),
        (
            json!({ "schema": null, "zebra": 1, "alpha": 1 }),
            "alpha is not a key of a profile",
        ),
        (json!({ "schema": 2, "name": "" }), "schema is not valid"),
        (json!({ "schema": "1" }), "schema is not valid"),
        (json!({ "name": "Site" }), "name is not valid"),
        (json!({ "name": "-web" }), "name is not valid"),
        (json!({ "name": "a".repeat(64) }), "name is not valid"),
        (json!({ "name": "web\n" }), "name is not valid"),
        (json!({ "version": 2027.1 }), "version is not valid"),
        (json!({ "version": "a b" }), "version is not valid"),
        (json!({ "title": "caf\u{e9}" }), "title is not valid"),
        (
            json!({ "source": "http://example.com" }),
            "source is not valid",
        ),
        (json!({ "extends": "public-web" }), "extends is not valid"),
        (json!({ "extends": ["cnsa2"] }), "extends is not valid"),
        (json!({ "names": { "curves": {} } }), "names is not valid"),
        (own(json!({ "code": "0xfe99" })), "names is not valid"),
        (own(json!({ "code": null })), "names is not valid"),
        (own(json!({ "alias": "a" })), "names is not valid"),
        (own(json!([])), "names is not valid"),
        (own(json!({ "also": list(17) })), "names is not valid"),
        (
            json!({ "groups": 7, "versions": 7 }),
            "versions is not valid",
        ),
        (many(129), "ciphers is not valid"),
        (json!({ "groups": "../x25519" }), "groups is not valid"),
        (
            json!({ "groups": { "allow": null } }),
            "groups is not valid",
        ),
        (json!({ "groups": { "deny": [] } }), "groups is not valid"),
        (
            json!({ "groups": { "replace": "yes" } }),
            "groups is not valid",
        ),
        (dated("2027-02-30"), "groups is not valid"),
        (dated("2027-W10-1"), "groups is not valid"),
        (dated("20270630"), "groups is not valid"),
        (dated("1999-12-31"), "groups is not valid"),
        (needed(list(17)), "groups is not valid"),
        (needed(json!([{ "name": "x25519" }])), "groups is not valid"),
        (
            needed(json!([["x25519", "2030-01-01"]])),
            "groups is not valid",
        ),
    ];
    for (changes, detail) in wrong {
        let doc = changed(&good, &changes);
        assert!(!problems(&schema, &doc).is_empty(), "{changes} is right");
        assert_eq!(
            Plan::tls(&shared, &doc).unwrap_err().detail,
            detail,
            "{changes}"
        );
    }
    for doc in [json!(7), json!(null), json!([]), json!(["schema"])] {
        assert_eq!(Plan::tls(&shared, &doc).unwrap_err().detail, whole, "{doc}");
    }
}

/// The check `id` reading `read`, wanting `want`.
fn site_check(id: &str, read: &Value, want: &Value) -> Value {
    json!({ "id": id, "title": "A check", "read": read, "want": want })
}

#[test]
fn a_sites_check_loads_only_as_the_schema_has_it() {
    let shared = Shared::built_in().unwrap();
    let schema = schema("checks");
    let detail = |checks: &Value| {
        let plan = Plan::site(&shared, checks, String::new());
        plan.err().map(|refused| refused.detail)
    };
    let is_right = |row: &Value| {
        let doc = json!({ "schema": 1, "checks": [row] });
        problems(&schema, &doc).is_empty()
    };
    let owner = json!({ "file": { "path": "/etc/passwd", "property": "owner" } });
    let root = json!({ "one_of": "root" });
    let file = |path: &str| json!({ "file": { "path": path, "property": "mode" } });
    let key = |key: &str| json!({ "registry": { "key": key, "value": "Enabled" } });
    let setting = |more: Value| {
        let base = json!({ "file": "/etc/a.conf", "format": "ini", "key": "a" });
        json!({ "setting": changed(&base, &more) })
    };

    let reads = [
        (owner.clone(), true),
        (setting(json!({})), true),
        (setting(json!({ "section": "s", "default": false })), true),
        (setting(json!({ "default": 7 })), true),
        (setting(json!({ "default": 7.0 })), false),
        (setting(json!({ "default": 7.5 })), false),
        (setting(json!({ "default": [] })), false),
        (setting(json!({ "format": "toml" })), false),
        (setting(json!({ "key": "" })), false),
        (setting(json!({ "key": null })), false),
        (setting(json!({ "run": "id" })), false),
        (setting(json!({ "service": "nginx", "file": null })), false),
        (
            setting(json!({ "service": "nginx", "file": null, "format": null })),
            true,
        ),
        (
            setting(json!({ "service": "../nginx", "file": null, "format": null })),
            false,
        ),
        (setting(json!({ "service": "nginx" })), false),
        (setting(json!({ "format": null })), false),
        (key(r"HKLM\SOFTWARE\Site"), true),
        (key(r"HKLM\SYSTEM\Site"), true),
        (key(r"HKLM\SAM\Site"), false),
        (key(r"HKCU\SOFTWARE\Site"), false),
        (key(r"HKLM\SOFTWARE\"), false),
        (json!({ "package": { "name": "openssl" } }), true),
        (json!({ "package": { "name": "--root=/tmp" } }), false),
        (
            json!({ "service": { "name": "ssh@1.service", "property": "running" } }),
            true,
        ),
        (
            json!({ "service": { "name": "ssh;id", "property": "running" } }),
            false,
        ),
        (json!({ "command": { "run": "id" } }), false),
        (json!({}), false),
        (
            json!({ "package": { "name": "a" }, "service": { "name": "a", "property": "running" } }),
            false,
        ),
        (json!(["package"]), false),
        (file("/"), false),
        (file("/etc/"), true),
        (file("etc/passwd"), false),
        (file("//host/share"), false),
        (file("/etc//passwd"), false),
        (file("/etc/../root"), false),
        (file("/etc/.."), false),
        (file("/etc/./a"), false),
        (file("/etc/...a"), true),
        (file("/etc/a\n"), false),
        (file(r"C:\Site\a.conf"), true),
        (file(r"C:\Site\"), true),
        (file(r"C:\"), false),
        (file(r"C:Site"), false),
        (file(r"C:\Site\..\a"), false),
        (file(r"C:\Site\a:stream"), false),
        (file(r"C:/Site/a"), false),
        (file(r"\\host\share\a"), false),
        (file(r"\\?\C:\a"), false),
        (file(r"C:\\a"), false),
        (file(r"C:\Site\nul"), false),
        (file(r"C:\Site\COM1.txt"), false),
        (file(r"C:\Site\CON \a"), false),
        (file(r"C:\Site\console"), true),
        (file(r"C:\Site\com10"), true),
    ];
    let wants = [
        (json!({ "present": true }), true),
        (json!({ "one_of": ["a", 1, true] }), true),
        (json!({ "none_of": "" }), true),
        (json!({ "at_least": "3.0.13" }), true),
        (json!({ "at_least": "3.x" }), false),
        (json!({ "at_least": "1.2.3.4.5.6.7.8.9" }), false),
        (json!({ "at_least": 3 }), false),
        (json!({ "one_of": [] }), false),
        (json!({ "one_of": vec!["a"; 65] }), false),
        (json!({ "one_of": [["a"]] }), false),
        (json!({ "one_of": 1.5 }), false),
        (json!({ "present": "yes" }), false),
        (json!({ "present": true, "one_of": "a" }), false),
        (json!({ "matches": ".*" }), false),
        (json!({}), false),
    ];
    let ids = [
        ("site.a", true),
        ("site.A", false),
        ("site.", false),
        ("site", false),
        ("site.a.b", false),
        ("site.a/b", false),
    ];
    let more = [
        (json!({ "title": "" }), false),
        (json!({ "title": null }), false),
        (json!({ "severity": "critical", "target": "SSH" }), true),
        (json!({ "severity": "worst" }), false),
        (json!({ "severity": { "low": null } }), false),
        (json!({ "target": " SSH" }), false),
        (json!({ "owner": "ops" }), false),
    ];
    let rows = (reads.iter())
        .map(|(read, right)| (site_check("site.a", read, &root), *right))
        .chain((wants.iter()).map(|(want, right)| (site_check("site.a", &owner, want), *right)))
        .chain((ids.iter()).map(|(id, right)| (site_check(id, &owner, &root), *right)))
        .chain((more.iter()).map(|(more, right)| {
            let row = changed(&site_check("site.a", &owner, &root), more);
            (row, *right)
        }));
    for (row, right) in rows {
        assert_eq!(is_right(&row), right, "the schema on {row}");
        let mistake = (!right).then(|| "check 1 is not valid".to_owned());
        assert_eq!(detail(&json!([row])), mistake, "{row}");
    }

    let good = site_check("site.a", &owner, &root);
    let cases = [
        (json!({ "checks": [] }), "the file is not valid"),
        (json!("site.a"), "the file is not valid"),
        (json!(vec![good.clone(); 201]), "the file is not valid"),
        (json!([good, good]), "site.a is there twice"),
        (
            json!([site_check("tls.a", &owner, &root)]),
            "tls.a is not a site's own check",
        ),
        (
            json!([changed(&good, &json!({ "read": null }))]),
            "site.a is not a site's own check",
        ),
        (
            json!([site_check(
                "site.a",
                &owner,
                &json!({ "profile": "groups" })
            )]),
            "site.a asks for a profile",
        ),
    ];
    for (checks, want) in cases {
        assert_eq!(detail(&checks).as_deref(), Some(want), "{checks}");
    }
}

/// A value is told as a config file writes it.
#[test]
fn a_boolean_a_check_wants_is_told_as_yaml_writes_it() {
    let shared = Shared::built_in().unwrap();
    let read = json!({ "setting": { "file": "/etc/a.conf", "format": "yaml", "key": "a" } });
    for (want, found, told) in [
        (
            json!({ "one_of": [true, "on"] }),
            "True",
            ("met", "true, on"),
        ),
        (
            json!({ "none_of": false }),
            "false",
            ("not_allowed", "none of false"),
        ),
    ] {
        let check = site_check("site.a", &read, &want);
        let plan = Plan::site(&shared, &json!([check]), String::new()).unwrap();
        let target = Target::new(TargetId::new("a").unwrap(), "A".into(), Kind::Site);
        let found = Found::Values(vec![found.into()]);
        let fact = Fact::new(target, "site.a", Method::Config, found);
        let scan = Scan {
            now: OffsetDateTime::UNIX_EPOCH,
            boot: "boot-1",
            interval_secs: 3600,
            scan_uid: "scan-1",
            checker_hash: "",
            product: ("hyperi-agent", "0"),
            device: &Device::new("web1", "1", "Linux", "linux"),
        };
        let judged = scan.judge(&shared, &plan, &[fact], None);
        let (_, record) = &judged.records[0];
        assert_eq!(record["compliance"]["status_code"], told.0, "{want}");
        assert_eq!(record["check"]["wanted"], told.1, "{want}");
    }
}
