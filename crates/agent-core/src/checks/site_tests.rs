// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/site_tests.rs
// Purpose:   Tests of what a site's own checks read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs;
use std::time::Instant;

use serde_json::json;

use super::*;
use crate::checks::Shared;
use crate::checks::service::READING;
use crate::checks::test_host::{Nginx, OneText};
use crate::discover;

/// A host whose files are real and whose other answers are fixed.
struct TestHost;

impl SiteHost for TestHost {
    fn may_look_in(&self, folder: &Path) -> Result<(), Unreadable> {
        let is_share = folder.ends_with("share.d");
        (!is_share).then_some(()).ok_or(Unreadable::Untrusted)
    }

    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        if path.ends_with("private.conf") {
            return Err(Unreadable::PermissionDenied);
        }
        if path == Path::new("/etc/ssh/sshd_config") {
            return Ok(b"Include /none/*.conf\n#PermitRootLogin yes\npermitrootlogin no\n".into());
        }
        fs::read(path).map_err(|_| Unreadable::NotFound)
    }

    fn file(&self, _: &FileProperty) -> Result<String, Unreadable> {
        Ok("0640".to_owned())
    }

    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable> {
        (service.name == "sshd")
            .then_some(true)
            .ok_or(Unreadable::NotFound)
    }

    fn registry(&self, registry: &Registry) -> Result<Vec<String>, Unreadable> {
        if registry.key.ends_with("none") {
            return Ok(Vec::new());
        }
        Err(Unreadable::Error)
    }

    fn package_versions(&self, names: &[&str]) -> Result<BTreeMap<String, Installed>, Unreadable> {
        assert_eq!(names, ["agent", "telnetd"]);
        // Another copy that wasn't read doesn't matter to a check that asks for one alone.
        let copies = Installed {
            versions: vec!["0.3.12".to_owned()],
            unread: Some(Unreadable::Error),
        };
        Ok(BTreeMap::from([("agent".to_owned(), copies)]))
    }
}

/// The checks whose `read` parts are `reads`.
fn checks(reads: &[Value]) -> Vec<Check> {
    let check = |(n, read): (usize, &Value)| {
        let check = json!({"id": format!("site.c{n}"), "title": "One", "read": read, "want": {"present": true}});
        Check::parse(&check).unwrap_or_else(|| panic!("{read}"))
    };
    reads.iter().enumerate().map(check).collect()
}

/// What each fact found, `!` before a reason it was not read.
fn found(facts: &[Fact]) -> Vec<String> {
    let said = |fact: &Fact| match &fact.found {
        Found::Values(values) => values.join("|"),
        Found::Unreadable(why) => format!("!{}", why.code()),
        Found::Off => "off".to_owned(),
    };
    facts.iter().map(said).collect()
}

/// What `text` in `format` gives the key `mode`, with the default `unset`.
fn read(format: &str, section: Option<&str>, text: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("app.conf");
    for folder in ["app.d", "near.d"] {
        fs::create_dir(dir.path().join(folder)).unwrap();
    }
    for (name, text) in [
        ("app.conf", text),
        ("app.d/one.conf", "mode = one\n"),
        ("app.d/two.conf", "mode two\n"),
        ("app.d/.hidden.conf", "mode = hidden\n"),
        ("near.d/one.conf", "include app.conf\n"),
        ("latin.conf", "\u{e9}\n"),
        ("private.conf", "mode = secret\n"),
        ("loop.conf", "include loop.conf\n"),
        ("moved.conf", "[b]\n"),
        ("note.conf", "# ours\n"),
    ] {
        let bytes = if name == "latin.conf" {
            vec![0xe9, b'\n']
        } else {
            text.into()
        };
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    // A Windows temporary path has a `~`, which the schema takes.
    let mut setting = json!({"file": file, "format": format, "key": "mode", "default": "unset"});
    if let Some(section) = section {
        setting["section"] = json!(section);
    }
    found(&site_facts(
        &checks(&[json!({"setting": setting})]),
        &TestHost,
    ))
}

#[test]
fn every_value_a_line_format_gives_a_key_is_found() {
    for (format, section, text, expected) in [
        (
            "words",
            None,
            "# mode no\nMode yes\nmode  no # ours\n",
            &["yes|no"][..],
        ),
        (
            "words",
            None,
            "mode=yes\nmode = \"no\"\nmodes x\n",
            &["yes|no"],
        ),
        ("words", None, "mode C:\\dir one\n", &["C:\\dir one"]),
        ("words", None, "\"Mode\" yes\nmode no\n", &["yes|no"]),
        ("words", None, "\"Include\" gone.conf\n", &["!not_found"]),
        ("words", None, "\"Mode\"x no\n", &["!error", "x no"]),
        ("words", None, "\"Mo\"de no\n", &["!error"]),
        ("words", None, "\"Inc\"lude app.conf\n", &["!error"]),
        ("words", None, "\"x\"mode no\nmode a\n", &["a"]),
        ("words", None, "Banner x\\\nmode yes\n", &["!error", "yes"]),
        ("words", None, "mode = \\\nmd5\n", &["!error", "\\"]),
        ("words", None, "mode no\t# ours\n", &["no"]),
        ("words", None, "mode 'a # b'\n", &["a # b"]),
        ("words", None, "mode \"a\\\" # b\"\n", &["!error", "a\\"]),
        ("words", None, "mode \"a # b\n", &["!error", "\"a"]),
        ("words", None, "mode\n", &[""]),
        (
            "key-value",
            None,
            "mode=a\nMODE = 'b c'\nother=mode\n",
            &["a|b c"],
        ),
        ("key-value", None, "[mode]\n;mode=x\n", &["unset"]),
        ("key-value", None, "mode yes\n", &["!error"]),
        ("key-value", None, "mode = a # b\n", &["!error", "a"]),
        ("key-value", None, "mode = a ; b\n", &["!error", "a ; b"]),
        ("key-value", None, "mode = a;b\n", &["!error", "a;b"]),
        ("key-value", None, "mode=a\t; b\n", &["!error", "a\t; b"]),
        ("key-value", None, "mode=\"a ; b\"\n", &["a ; b"]),
        ("key-value", None, "other=1; mode=a\n", &["!error"]),
        (
            "key-value",
            None,
            "mode=a mode=b\n",
            &["!error", "a mode=b"],
        ),
        (
            "key-value",
            None,
            "mode=a && x=1\n",
            &["!error", "a && x=1"],
        ),
        ("key-value", None, "mode=|/bin/x %P\n", &["|/bin/x %P"]),
        ("key-value", None, "mode= && x=1\n", &["!error", "&& x=1"]),
        ("key-value", None, "mode= || x=1\n", &["!error", "|| x=1"]),
        ("key-value", None, "mode= & x\n", &["!error", "& x"]),
        ("key-value", None, "export other=0 mode=a\n", &["!error"]),
        ("key-value", None, "other=\"a\\\"\"; mode=a\n", &["!error"]),
        ("key-value", None, "other=\"a mode=b\"\n", &["unset"]),
        ("key-value", None, "mo\\\nde=a\n", &["!error"]),
        ("words", None, "mo\\\nde a\n", &["!error"]),
        ("words", None, "Include\n", &["!error"]),
        ("words", None, "mo\"de\" no\n", &["!error"]),
        ("words", None, "mo\\de no\n", &["!error"]),
        ("words", None, "\"Mo\"de: no\n", &["!error"]),
        ("words", None, "inc\"lude\" app.d/two.conf\n", &["!error"]),
        ("words", None, "\"conf\"dir app.d\n", &["!error"]),
        ("words", None, "ot\"her\" no\n", &["unset"]),
        ("ini", None, "[a]\nother=x\n  mode=1\n", &["!error", "1"]),
        ("ini", None, "[a]\n  other=x\n  mode=1\n", &["1"]),
        ("ini", None, "[a\nmode=1\n", &["!error", "1"]),
        // The file leaves another section open.
        (
            "ini",
            Some("a"),
            "[a]\ninclude moved.conf\nmode=1\n",
            &["!error", "1"],
        ),
        (
            "ini",
            Some("a"),
            "[a]\ninclude moved.conf\n[a]\nmode=1\n",
            &["1"],
        ),
        (
            "ini",
            Some("a"),
            "[a]\ninclude moved.conf\ninclude note.conf\nmode=1\n",
            &["!error", "1"],
        ),
        (
            "ini",
            Some("a"),
            "[a]\ninclude moved.conf\n[a]\ninclude moved.conf\nmode=1\n",
            &["!error", "1"],
        ),
        (
            "ini",
            Some("a"),
            "[a]\ninclude moved.conf note.conf\n[a]\ninclude note.conf\nmode=1\n",
            &["1"],
        ),
        // Which section a file that includes itself ends in isn't known.
        (
            "ini",
            Some("a"),
            "[a]\ninclude loop.conf\nmode=1\n",
            &["!error", "1"],
        ),
        (
            "ini",
            Some("b"),
            "[a]\ninclude moved.conf\n\"mode\" = 1\n",
            &["!error"],
        ),
        // PHP and MySQL end a value at a mark with no space before it.
        ("ini", None, "mode = a\\;b\n", &["!error", "a\\;b"]),
        ("ini", None, "mode = \"a;b\"\n", &["a;b"]),
        ("ini", None, "mode = a;b\n", &["!error", "a;b"]),
        ("ini", None, "\"mode\" = 1\n", &["!error"]),
        ("ini", None, "mode = 'a\n", &["!error", "'a"]),
        ("key-value", None, "mode=\"a\n", &["!error", "\"a"]),
        ("ini", None, "[a]\nmode=1\n  mode=2\n", &["!error", "1|2"]),
        ("ini", None, "mode=1\n  more\n", &["!error", "1"]),
        (
            "ini",
            Some("a"),
            "[a]\nmode=1\n  [b]\nmode=2\n",
            &["!error", "1"],
        ),
        ("ini", None, "mode: a=b\n", &["!error"]),
        ("ini", None, "mode = 'a ; b' ; c\n", &["!error", "a ; b"]),
        ("ini", Some("a"), "[b]\nmode yes\n", &["unset"]),
        ("ini", None, "[includeIf \"x\"]\npath = y\n", &["!error"]),
        (
            "ini",
            None,
            "[a]\nmode=1\n[b]\n;mode=2\nmode = 3\nmode\n",
            &["1|3|"],
        ),
        (
            "ini",
            Some("B"),
            "mode=0\n[a]\nmode=1\n[ b ]\nmode = 3\n",
            &["3"],
        ),
        ("ini", Some("c"), "[a]\nmode=1\n", &["unset"]),
        ("ini", None, "\u{feff}mode=1\n", &["1"]),
        ("ini", None, "include_path = x\n", &["unset"]),
    ] {
        assert_eq!(read(format, section, text), expected, "{format} {text}");
    }
}

#[test]
fn a_default_stands_in_only_where_each_include_was_read() {
    for (format, text, expected) in [
        (
            "words",
            "Include app.d/*.conf\nmode yes\n",
            &["one|two|yes"][..],
        ),
        ("ini", "include = app.d/one.conf\n", &["one"]),
        ("key-value", "!include app.d/one.conf\n", &["one"]),
        ("words", "Include none.d/*.conf\n", &["unset"]),
        ("words", "Include none.conf\n", &["!not_found"]),
        (
            "words",
            "Include private.conf\nmode yes\n",
            &["!permission_denied", "yes"],
        ),
        ("words", "Include private.conf\n", &["!permission_denied"]),
        ("words", "Include share.d/*/x*.conf\n", &["!untrusted"]),
        ("words", "Include loop.conf\n", &["unset"]),
        ("words", "Include latin.conf\n", &["!error"]),
        ("words", "Include near.d/one.conf\n", &["!error"]),
        ("words", "Include [.conf\n", &["!error"]),
        ("words", "Include **/*.conf\n", &["!error"]),
        ("words", "Include app.d/one.conf # ours\n", &["one"]),
        ("words", "IncludeOptional none.conf\n", &["unset"]),
        ("words", "$IncludeConfig app.d/one.conf\n", &["one"]),
        ("words", "include: 'app.d/one.conf'\n", &["one"]),
        ("words", "confdir app.d\n", &["!error"]),
        ("words", "includes app.d\n", &["!error"]),
        ("key-value", "!includedir app.d\n", &["!error"]),
        ("ini", "include_dir = 'app.d'\nmode=1\n", &["!error", "1"]),
    ] {
        assert_eq!(read(format, None, text), expected, "{format} {text}");
    }
}

#[test]
fn a_file_counts_in_each_section_it_is_included_in() {
    let text = "[a]\ninclude app.d/one.conf\n[b]\ninclude app.d/one.conf\n";
    for section in ["a", "b"] {
        assert_eq!(read("ini", Some(section), text), ["one"], "{section}");
    }
}

#[cfg(unix)]
#[test]
fn an_include_folder_that_cannot_be_listed_is_unknown() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let (file, folder) = (dir.path().join("app.conf"), dir.path().join("app.d"));
    fs::create_dir(&folder).unwrap();
    fs::write(&file, "include app.d/*.conf\n").unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
    let is_root = fs::read_dir(&folder).is_ok();
    let read = json!({"setting": {"file": file, "format": "ini", "key": "mode", "default": "x"}});
    let facts = site_facts(&checks(&[read]), &TestHost);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    let expected = if is_root { "x" } else { "!permission_denied" };
    assert_eq!(found(&facts), [expected]);
}

#[test]
fn a_tree_gives_a_key_by_its_path_or_wherever_it_is() {
    for (format, section, text, expected) in [
        (
            "yaml",
            None,
            "mode: yes\na:\n  mode: true\n  b: [{mode: 3}]\n",
            &["yes|true|3"][..],
        ),
        ("yaml", Some("a"), "mode: 1\na:\n  mode: true\n", &["true"]),
        (
            "yaml",
            Some("a.b"),
            "a:\n  b: [{mode: 3}, {mode: 4}]\n",
            &["3|4"],
        ),
        ("yaml", Some("a.c"), "a:\n  b: 1\nmode: 2\n", &["unset"]),
        ("yaml", None, "mode:\n", &[""]),
        ("yaml", None, "mode: [a, b]\n", &["a|b"]),
        ("yaml", None, "mode: []\n", &[""]),
        ("yaml", None, "mode: {a: 1}\n", &["!error"]),
        ("yaml", None, "Mode: 1\n", &["unset"]),
        ("yaml", None, "mode: [\n", &["!error"]),
        (
            "json",
            None,
            r#"{"mode": 1024, "a": {"mode": "x"}}"#,
            &["1024|x"],
        ),
        (
            "json",
            Some("a"),
            r#"{"mode": 1, "a": {"mode": false}}"#,
            &["false"],
        ),
        ("json", None, "{", &["!error"]),
        ("json", None, r#"{"mode": 1, "mode": 2}"#, &["!error"]),
        ("json", None, r#"{"mode": [null, -1, 1.5]}"#, &["|-1|1.5"]),
    ] {
        assert_eq!(read(format, section, text), expected, "{format} {text}");
    }
}

/// The YAML example at `n` in docs/site-checks.md.
fn printed(n: usize) -> Value {
    let docs = include_str!("../../../../docs/site-checks.md");
    let yaml = docs.split("```yaml").nth(n + 1).unwrap();
    let yaml = yaml.split("```").next().unwrap();
    let profile = scalo::yaml::Profile::Config;
    let printed = scalo::yaml::from_str_reporting::<Value>(yaml, "docs/site-checks.md", profile);
    printed.unwrap().value
}

#[test]
fn the_service_check_in_the_docs_works_as_printed() {
    let shared = Shared::built_in().unwrap();
    let read = &printed(1)["read"];
    let nginx: [std::sync::Arc<dyn discover::Service>; 1] = [std::sync::Arc::new(Nginx(false))];
    let started: [std::sync::Arc<dyn discover::Service>; 1] = [std::sync::Arc::new(Nginx(true))];
    let set =
        "http { server { ssl_protocols TLSv1.2 TLSv1.3; } server { ssl_protocols TLSv1.3; } }";
    let given = |read: Value, services: &[_], text| {
        let host = OnHost {
            live: false,
            found: services,
            overrides: &BTreeMap::new(),
            files: &OneText(text),
            packages: &|_| Err(Unreadable::Error),
            is_running: &|_| false,
            ends: Instant::now() + READING,
        };
        let checks = checks(&[read]);
        assert_eq!(site_facts(&checks, &TestHost), []);
        let facts = service_facts(&checks, &shared, &host);
        (found(&facts), facts[0].method)
    };
    let both = given(read.clone(), &nginx, set);
    assert_eq!(
        both,
        (vec!["TLSv1.2 TLSv1.3|TLSv1.3".to_owned()], Method::Config)
    );
    let one = |text: &str| vec![text.to_owned()];
    assert_eq!(given(read.clone(), &[], set).0, one("!not_found"));
    // Started with TLS settings of its own, which leaves its other settings as they are.
    assert_eq!(given(read.clone(), &started, set).0, one("!error"));
    let mut other = read.clone();
    other["setting"]["key"] = json!("server_tokens");
    let hidden = "http { server { server_tokens off; } }";
    assert_eq!(given(other, &started, hidden).0, one("off"));
    let mut read = read.clone();
    read["setting"]["default"] = json!("TLSv1.2");
    let unset = given(read.clone(), &nginx, "http { server { } }");
    assert_eq!(unset, (one("TLSv1.2"), Method::Default));
    read["setting"]["service"] = json!("no-such-entry");
    assert_eq!(given(read, &nginx, set).0, one("!error"));
}

#[test]
fn the_check_in_the_docs_works_as_printed() {
    let printed = printed(0);
    let check = Check::parse(&printed["checks"]["site"][0]).unwrap();
    let facts = site_facts(std::slice::from_ref(&check), &TestHost);
    assert_eq!(found(&facts), ["no"]);
    assert_eq!(facts[0].target.name, "SSH server");
}

#[test]
fn each_reader_has_its_fact_and_one_a_host_lacks_is_an_error() {
    let reads = [
        json!({"package": {"name": "agent"}}),
        json!({"package": {"name": "telnetd"}}),
        json!({"file": {"path": "/etc/shadow", "property": "mode"}}),
        json!({"service": {"name": "sshd", "property": "running"}}),
        json!({"service": {"name": "none", "property": "enabled"}}),
        json!({"registry": {"key": r"HKLM\SOFTWARE\X", "value": "y", "default": 1}}),
        json!({"registry": {"key": r"HKLM\SOFTWARE\none", "value": "y", "default": 1}}),
        json!({"setting": {"file": "/none/app.conf", "format": "ini", "key": "x", "default": "x"}}),
    ];
    let facts = site_facts(&checks(&reads), &TestHost);
    let expected = [
        "0.3.12",
        "",
        "0640",
        "true",
        "!not_found",
        "!error",
        "1",
        "!not_found",
    ];
    assert_eq!(found(&facts), expected);
    assert_eq!(facts[2].target.path, "/etc/shadow");
    let methods: Vec<Method> = facts.iter().map(|fact| fact.method).collect();
    let (config, api) = (Method::Config, Method::Api);
    assert_eq!(
        methods,
        [
            config,
            config,
            config,
            api,
            api,
            Method::Registry,
            Method::Default,
            config
        ]
    );
    // The built-in checks are not a site's.
    assert_eq!(
        site_facts(&Shared::built_in().unwrap().checks, &TestHost),
        []
    );
}

#[cfg(unix)]
#[test]
fn a_config_another_user_cannot_read_is_not_read() {
    use std::os::unix::fs::PermissionsExt;

    use crate::checks::spec::FileAspect;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("app.conf");
    fs::write(&file, "mode = 1").unwrap();
    let set_mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for (folder, mode) in [(0o755, 0o640), (0o750, 0o644)] {
        set_mode(dir.path(), folder);
        set_mode(&file, mode);
        assert_eq!(config_file(&file), Err(Unreadable::PermissionDenied));
    }
    assert_eq!(
        config_file(&dir.path().join("none")),
        Err(Unreadable::NotFound)
    );
    // Root owns this one on each Unix, and every user can read it.
    config_file(Path::new("/etc/services")).unwrap();

    let property = |path: &str, property| {
        let path = path.to_owned();
        file_property(&FileProperty { path, property })
    };
    assert_eq!(
        property("/etc/passwd", FileAspect::Owner).as_deref(),
        Ok("root")
    );
    assert_eq!(
        property("/etc/passwd", FileAspect::Mode).as_deref(),
        Ok("0644")
    );
    set_mode(&file, 0o4600);
    let path = file.to_str().unwrap();
    assert_eq!(property(path, FileAspect::Mode).as_deref(), Ok("4600"));
    assert_eq!(
        property("/none", FileAspect::Group),
        Err(Unreadable::NotFound)
    );
}
