// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/tests.rs
// Purpose:   Each part of a service definition against a host held in memory
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each part of a service definition against a host held in memory. A case whose paths are
//! Linux paths runs on Unix, where `Path` reads them as absolute.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::config::{FormatSection, SourceSection};

#[derive(Clone)]
enum Reg {
    Text(String),
    Number(u32),
}

/// A host in memory: files, units at `/units/<name>`, registry keys and the environment.
#[derive(Default, Clone)]
struct Mem {
    files: BTreeMap<String, String>,
    keys: BTreeMap<String, BTreeMap<String, Reg>>,
    vars: BTreeMap<String, String>,
}

impl Mem {
    fn file(mut self, path: &str, text: &str) -> Self {
        self.files.insert(path.into(), text.into());
        self
    }

    fn unit(self, name: &str, text: &str) -> Self {
        self.file(&format!("/units/{name}"), text)
    }

    fn reg(mut self, key: &str, name: &str, value: Reg) -> Self {
        let values = self.keys.entry(key.into()).or_default();
        if !name.is_empty() {
            values.insert(name.into(), value);
        }
        self
    }

    fn key(self, key: &str) -> Self {
        self.reg(key, "", Reg::Number(0))
    }

    fn var(mut self, name: &str, value: &str) -> Self {
        self.vars.insert(name.into(), value.into());
        self
    }
}

impl Probe for Mem {
    fn exists(&self, path: &Path) -> bool {
        let path = path.to_string_lossy();
        let folder = format!("{}/", path.trim_end_matches('/'));
        self.files.contains_key(path.as_ref()) || self.files.keys().any(|k| k.starts_with(&folder))
    }

    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        self.files
            .get(path.to_string_lossy().as_ref())
            .cloned()
            .ok_or_else(|| Unread::Failed("cannot be read".into()))
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let folder = format!("{}/", path.to_string_lossy().trim_end_matches('/'));
        let mut names: Vec<String> = self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&folder)?.split('/').next())
            .map(str::to_owned)
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn trust_folder(&self, dir: &Path) -> Result<(), String> {
        if dir.to_string_lossy().contains("open") {
            Err(format!("{} is open", dir.display()))
        } else {
            Ok(())
        }
    }

    fn var(&self, name: &str) -> Option<String> {
        self.vars.get(name).cloned()
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        let path = format!("/units/{name}");
        self.files.contains_key(&path).then(|| PathBuf::from(path))
    }

    fn key_exists(&self, key: &str) -> bool {
        self.keys.contains_key(key)
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        match self.keys.get(key)?.get(name)? {
            Reg::Text(text) => Some(text.clone()),
            Reg::Number(_) => None,
        }
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        match self.keys.get(key)?.get(name)? {
            Reg::Number(n) => Some(*n),
            Reg::Text(_) => None,
        }
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        let values = self.keys.get(key)?.iter();
        Some(
            values
                .filter_map(|(name, value)| match value {
                    Reg::Text(text) => Some((name.clone(), text.clone())),
                    Reg::Number(_) => None,
                })
                .collect(),
        )
    }
}

fn text(value: &str) -> Reg {
    Reg::Text(value.into())
}

/// A definition of id `t` from `body`, which names the OS and the parts under test.
fn service(body: &str, host: &Mem, handlers: &Handlers) -> Result<Arc<dyn Service>, String> {
    let definition =
        parse(&format!("id: t\nname: T\n{body}"), "t.yaml").map_err(|e| e.to_string())?;
    let mut catalogue = Catalogue::default();
    let os = definition.os.as_str();
    catalogue
        .add(definition, Origin::BuiltIn("t.yaml"))
        .map_err(|e| e.to_string())?;
    let probe: Arc<dyn Probe> = Arc::new(host.clone());
    let mut services = catalogue
        .services(os, Vec::new(), &probe, handlers)
        .map_err(|e| e.to_string())?;
    Ok(services.remove(0))
}

/// Each source found, as `<copy>/<part> <what it reads>`, or the first step's error.
fn run(body: &str, host: &Mem) -> Result<Vec<String>, String> {
    let service = service(body, host, &Handlers::new())?;
    let mut lines = Vec::new();
    for copy in service.installed()? {
        let config = service.config_of(&copy)?;
        for log in service.logs_from(&copy, &config)?.sources {
            let reads = match &log.section {
                SourceSection::File(file) => file.paths.join(","),
                SourceSection::Journald(journal) => format!("journal {}", journal.units.join(",")),
                SourceSection::WindowsEventLog(e) => {
                    format!("channel {}", e.channel.as_deref().unwrap_or_default())
                }
            };
            let copy = copy.instance.as_deref().unwrap_or("-");
            lines.push(format!("{copy}/{} {reads}", log.part));
        }
    }
    Ok(lines)
}

/// Asserts `got` is `Ok` of exactly `lines`, or an `Err` holding each of `needles`.
/// The lines a case finds, or the needles its error holds.
type Want<'a> = Result<&'a [&'a str], &'a [&'a str]>;

fn check(case: &str, got: Result<Vec<String>, String>, want: Want<'_>) {
    match (got, want) {
        (Ok(got), Ok(lines)) => assert_eq!(got, lines, "{case}"),
        (Err(why), Err(needles)) => {
            for needle in needles {
                assert!(why.contains(needle), "{case}: `{needle}` not in: {why}");
            }
        }
        (got, want) => panic!("{case}: got {got:?}, wanted {want:?}"),
    }
}

const LOG: &str = "logs: [{ part: p, file: /v/p.log }]";

#[test]
fn each_install_probe_holds_or_the_error_names_every_one_wanted() {
    let host = Mem::default()
        .file("/x/f", "")
        .unit("a.service", "")
        .key(r"SYSTEM\CurrentControlSet\Services\Svc")
        .reg("K", "N", Reg::Number(1));
    let cases: [(&str, Result<&str, &str>); 7] = [
        ("[file: /x/f]", Ok("/x/f exists")),
        ("[dir: /x]", Ok("/x exists")),
        (
            "[unit: a.service]",
            Ok("systemd unit a.service is at /units/a.service"),
        ),
        (
            "[service: Svc]",
            Ok(r"service Svc is registered in HKLM\SYSTEM"),
        ),
        ("[registry_key: K]", Ok(r"HKLM\K exists")),
        (
            "[{ registry_value: { key: K, name: N } }]",
            Ok(r"HKLM\K has N"),
        ),
        (
            "[unit: b.service, file: /nope, service: X, { registry_value: { key: K, name: M } }]",
            Err(r"none of systemd unit b.service, /nope, service X, HKLM\K value M is present"),
        ),
    ];
    for (probes, want) in cases {
        let body = format!("os: linux\ninstalled: {probes}\n{LOG}");
        let got = service(&body, &host, &Handlers::new()).and_then(|s| s.installed());
        match (got, want) {
            (Ok(copies), Ok(detail)) => {
                assert!(copies[0].detail.contains(detail), "{probes}: {copies:?}");
            }
            (Err(why), Err(needle)) => assert_eq!(why, needle, "{probes}"),
            (got, _) => panic!("{probes}: {got:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn each_copy_is_its_own_source_named_by_what_listed_it() {
    let host = Mem::default()
        .file("/etc/pg/16/main/pg.conf", "")
        .file("/etc/pg/17/web/pg.conf", "")
        .reg("Names", "A", text("inst-a"))
        .reg("Names", "B", text("inst-b"))
        .key(r"R\inst-a");
    let glob = "os: linux
copies: { glob: { pattern: '/etc/pg/*/*/pg.conf', instance: '{1}-{2}' } }
config: [file: '{copy}']
logs: [{ part: main, file: '{config_dir}/*.log' }]";
    let values = r"os: windows
copies: { registry_values: Names }
config: [registry_key: 'R\{copy}']
logs: [{ part: p, file: 'D:\{copy}\x.log' }]";
    let none = "os: linux
copies: { glob: { pattern: '/srv/*/x.conf', instance: '{1}' } }
logs: [{ part: p, file: /v/p.log }]";
    let both: &[&str] = &[
        "16-main/main /etc/pg/16/main/*.log",
        "17-web/main /etc/pg/17/web/*.log",
    ];
    check("glob", run(glob, &host), Ok(both));
    let absent: &[&str] = &[r"HKLM\R\inst-b is absent", "discover.overrides.t.config"];
    check("one key absent", run(values, &host), Err(absent));
    check(
        "no copy",
        run(none, &host),
        Err(&["no file matches /srv/*/x.conf"]),
    );
    let host = host.key(r"R\inst-b");
    let both: &[&str] = &[r"A/p D:\inst-a\x.log", r"B/p D:\inst-b\x.log"];
    check("registry values", run(values, &host), Ok(both));
}

#[cfg(unix)]
#[test]
fn config_lookups_take_the_first_that_resolves_and_stop_at_one_that_names_nothing() {
    let unit = |text: &str| Mem::default().unit("a.service", text).file("/c/b.conf", "");
    let arg = "{ unit_arg: { unit: a.service, flag: -c } }";
    let registry = Mem::default()
        .reg("K", "P", text(r"%ROOT%\c.xml"))
        .var("ROOT", "C:")
        .file(r"C:\c.xml", "");
    let unset = Mem::default().reg("K", "P", text(r"%NOPE%\c.xml"));
    let cases: [(String, Mem, Result<&str, &str>); 8] = [
        (
            format!("[{arg}, file: /c/b.conf]"),
            unit("ExecStart=/a -c /c/b.conf"),
            Ok("/c/b.conf"),
        ),
        (
            format!("[{arg}]"),
            unit("ExecStart=/a -c /c/gone.conf"),
            Err("unit a.service names /c/gone.conf, which does not exist"),
        ),
        (
            format!("[{arg}, file: /c/b.conf]"),
            unit("ExecStart=/a"),
            Ok("/c/b.conf"),
        ),
        (
            "[{ unit_env: { unit: a.service, var: D, file: b.conf } }]".into(),
            unit("Environment=D=/c"),
            Ok("/c/b.conf"),
        ),
        (
            "[{ registry: { key: K, name: P } }]".into(),
            registry,
            Ok(r"C:\c.xml"),
        ),
        (
            "[{ registry: { key: K, name: P } }]".into(),
            unset,
            Err(r"HKLM\K P: %NOPE% is not set"),
        ),
        (
            "[registry_key: K]".into(),
            Mem::default().key("K"),
            Ok(r"HKLM\K"),
        ),
        (
            format!("[{arg}, file: /c/none, registry_key: K]"),
            Mem::default(),
            Err(
                r"unit a.service is not installed; /c/none does not exist; HKLM\K is absent: set discover.overrides.t.config",
            ),
        ),
    ];
    for (lookups, host, want) in cases {
        let host = host.file("/x", "");
        let body = format!("os: linux\ninstalled: [file: /x]\nconfig: {lookups}\n{LOG}");
        let got = service(&body, &host, &Handlers::new()).and_then(|s| {
            let copy = s.installed()?.remove(0);
            s.config_of(&copy).map(|p| p.display().to_string())
        });
        let want = want.map(str::to_owned).map_err(str::to_owned);
        assert_eq!(got, want, "{lookups}");
    }
}

#[cfg(unix)]
#[test]
fn each_format_is_read_with_its_includes_and_a_selector_picks_from_it() {
    let host = Mem::default()
        .file(
            "/c/nginx.conf",
            "http {\n access_log /v/a.log;\n include /c/inc.conf;\n}\n",
        )
        .file("/c/inc.conf", "server { access_log /v/b.log; }")
        .file(
            "/c/kv.conf",
            "a = /v/k.log\ninclude /c/more.conf\n# a = /v/no.log\n",
        )
        .file("/c/more.conf", "a /v/m.log\n")
        .file(
            "/c/my.ini",
            "[client]\nlog = /v/c.log\n[server]\nlog = /v/s.log\n!includedir /c/d\n",
        )
        .file("/c/d/x.cnf", "[server]\nlog=/v/x.log\n")
        .file("/c/bad.conf", "http {\n");
    let cases: [(&str, &str, &str, Want<'_>); 5] = [
        (
            "nginx",
            "/c/nginx.conf",
            "{ directive: access_log }",
            Ok(&["-/p /v/a.log,/v/b.log"]),
        ),
        (
            "nginx",
            "/c/nginx.conf",
            "{ directive: access_log, parents: [http, server] }",
            Ok(&["-/p /v/b.log"]),
        ),
        (
            "keyvalue",
            "/c/kv.conf",
            "{ setting: a }",
            Ok(&["-/p /v/k.log,/v/m.log"]),
        ),
        (
            "ini",
            "/c/my.ini",
            "{ setting: log, section: server }",
            Ok(&["-/p /v/s.log,/v/x.log"]),
        ),
        (
            "nginx",
            "/c/bad.conf",
            "{ directive: x }",
            Err(&["/c/bad.conf", "no matching `}`"]),
        ),
    ];
    for (format, path, each, want) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: {path}]\nconfig: [file: {path}]\nformat: {format}\n\
             logs: [{{ part: p, each: {each} }}]"
        );
        check(each, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn a_value_is_selected_defaulted_expanded_made_absolute_and_escaped() {
    let host = Mem::default()
        .key("K")
        .reg("K", "N", text("t"))
        .reg("K", "D", Reg::Number(7))
        .var("HOME", "h")
        .var("R", "/r")
        .file("/c/x.conf", "");
    let registry = "installed: [registry_key: K]\nconfig: [registry_key: K]";
    let file = "installed: [file: /c/x.conf]\nconfig: [file: /c/x.conf]";
    let cases: [(&str, &str, &str, Result<&str, &str>); 12] = [
        (registry, "{ const: x }", "/v/{a}.log", Ok("/v/x.log")),
        (registry, "{ env: HOME }", "/v/{a}.log", Ok("/v/h.log")),
        (registry, "{ registry: N }", "/v/{a}.log", Ok("/v/t.log")),
        (
            registry,
            "{ registry_dword: D }",
            "/v/{a}.log",
            Ok("/v/7.log"),
        ),
        (
            registry,
            "{ registry: M, default: d }",
            "/v/{a}.log",
            Ok("/v/d.log"),
        ),
        (
            registry,
            "{ registry: M }",
            "/v/{a}.log",
            Err("p log not read: a is not set"),
        ),
        (
            registry,
            "{ const: rel, relative_to: /base }",
            "{a}/x.log",
            Ok("/base/rel/x.log"),
        ),
        (
            registry,
            "{ const: /abs, relative_to: /base }",
            "{a}/x.log",
            Ok("/abs/x.log"),
        ),
        (
            registry,
            "{ const: '$R/y', expand_env: true }",
            "{a}.log",
            Ok("/r/y.log"),
        ),
        (
            registry,
            "{ const: '$NOPE/y', expand_env: true }",
            "{a}.log",
            Err("names a variable the agent's environment does not set"),
        ),
        (
            registry,
            "{ const: '[old] log-%Y', variables: percent }",
            "/v/{a}",
            Ok("/v/[[]old] log-*"),
        ),
        (
            file,
            "{ registry: N }",
            "/v/{a}.log",
            Err("/c/x.conf is a file, and this service's config is a registry key"),
        ),
    ];
    for (setup, value, template, want) in cases {
        let body = format!(
            "os: linux\n{setup}\nvalues: {{ a: {value} }}\nlogs: [{{ part: p, file: '{template}' }}]"
        );
        let line = want.map(|path| format!("-/p {path}"));
        let got = run(&body, &host);
        match (&got, &line) {
            (Ok(lines), Ok(line)) => assert_eq!(lines, std::slice::from_ref(line), "{value}"),
            (Err(why), Err(needle)) => assert!(why.contains(needle), "{value}: {why}"),
            _ => panic!("{value}: got {got:?}, wanted {line:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn the_first_rule_that_fits_a_value_decides_and_a_skip_says_why() {
    let rules = r#"[
      { match: "off", skip: true },
      { match: stderr, journal: true },
      { match: "remote:*", skip: "goes to a remote host" },
      { match: "/*", file: "{value}", variables: dollar }
    ]"#;
    let journal =
        "log `stderr` goes to the journal, but no systemd unit of this service is installed";
    let cases: [(&str, bool, Want<'_>); 5] = [
        (
            "log /v/a$host.log; log off; log stderr;",
            true,
            Ok(&["-/p /v/a*.log", "-/journal journal a.service"]),
        ),
        ("log off;", true, Err(&["it names no log"])),
        (
            "log remote:1; log rel;",
            true,
            Err(&[
                "log `remote:1` goes to a remote host",
                "log `rel` fits no rule",
            ]),
        ),
        ("log stderr;", false, Err(&[journal])),
        ("log /v/[x].log;", true, Ok(&["-/p /v/[[]x].log"])),
    ];
    for (conf, unit, want) in cases {
        let mut host = Mem::default().file("/c/n.conf", conf);
        if unit {
            host = host.unit("a.service", "");
        }
        let body = format!(
            "os: linux\ninstalled: [unit: a.service, file: /c/n.conf]\nconfig: [file: /c/n.conf]\n\
             format: nginx\nlogs: [{{ part: p, each: {{ directive: log }}, rules: {rules} }}]"
        );
        check(conf, run(&body, &host), want);
    }
    let body = "os: linux\ninstalled: [file: /c/n.conf]\nconfig: [file: /c/n.conf]\nformat: nginx
logs: [{ part: p, each: { directive: log }, file: '{value}/*.log' }]";
    let host = Mem::default().file("/c/n.conf", "log relative;");
    let relative = "p log `relative/*.log` is not an absolute path";
    check("each without rules", run(body, &host), Err(&[relative]));
    let host = Mem::default().file("/c/n.conf", "log /v/one;");
    check(
        "each without rules",
        run(body, &host),
        Ok(&["-/p /v/one/*.log"]),
    );
}

#[cfg(unix)]
#[test]
fn a_log_reads_files_with_their_settings_the_journal_or_a_channel() {
    let host = Mem::default()
        .file("/x", "")
        .file("/v/open/old.log", "")
        .unit("a.service", "");
    let body = r"os: linux
installed: [file: /x, unit: a.service]
logs:
  - part: app
    file: [/v/a.log, /v/b.log]
    include: ['^\d']
    exclude: [debug]
    multiline: { start: '^\d' }
    fields: w3c
  - { part: service, journal: true }
  - { part: open, file: /v/open/x.log }
  - { part: admin, eventlog: { channel: 'AD FS/Admin', optional: true } }";
    let service = service(body, &host, &Handlers::new()).unwrap();
    let copy = service.installed().unwrap().remove(0);
    let logs = service.logs_from(&copy, Path::new("/x")).unwrap();
    let parts: Vec<&str> = logs.sources.iter().map(|l| l.part.as_str()).collect();
    assert_eq!(parts, ["app", "service", "admin"]);
    let SourceSection::File(app) = &logs.sources[0].section else {
        panic!("app is a file")
    };
    assert_eq!(app.paths, ["/v/a.log", "/v/b.log"]);
    assert_eq!(app.include, [r"^\d"]);
    assert_eq!(app.exclude, ["debug"]);
    assert_eq!(
        app.multiline.as_ref().map(|m| m.start.as_str()),
        Some(r"^\d")
    );
    assert_eq!(app.format, FormatSection::W3c);
    let SourceSection::WindowsEventLog(admin) = &logs.sources[2].section else {
        panic!("admin is a channel")
    };
    assert_eq!(admin.optional_channels, ["AD FS/Admin"]);
    assert_eq!(
        logs.refused,
        ["open log /v/open/x.log not read: its folder fails the log folder check: /v/open is open"]
    );
    let journal = "os: linux\ninstalled: [file: /x]\nlogs: [{ part: service, journal: true }]";
    let why = "the service log is the journal, but no systemd unit";
    check("no unit", run(journal, &host), Err(&[why]));
}

#[test]
fn a_when_reads_its_value_and_says_what_it_was_when_it_fails() {
    let host = Mem::default()
        .file("/x", "")
        .var("ON", "Yes")
        .var("ZERO", "0")
        .var("WORD", "abc");
    let cases: [(&str, Option<&str>); 12] = [
        ("{ env: ON, is: on }", None),
        ("{ env: ZERO, is: off }", None),
        ("{ env: ZERO, is: on }", Some("ZERO is 0")),
        ("{ env: NONE, is: unset }", None),
        ("{ env: NONE, is: set }", Some("NONE is unset")),
        ("{ env: WORD, equals: abc }", None),
        ("{ env: WORD, equals: abd }", Some("WORD is abc")),
        ("{ env: WORD, contains: b }", None),
        ("{ env: NONE, not: 0 }", None),
        ("{ env: ZERO, not: 0 }", Some("ZERO is 0")),
        ("{ value: v, is: set }", None),
        ("{ value: w, is: set }", Some("w is unset")),
    ];
    for (test, fails) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: /x]\nvalues: {{ v: {{ const: x }}, w: {{ env: NONE }} }}\n\
             logs: [{{ part: p, file: /v/p.log, when: [{test}] }}]"
        );
        let got = service(&body, &host, &Handlers::new()).and_then(|s| {
            let copy = s.installed()?.remove(0);
            s.logs_from(&copy, Path::new("/x"))
                .map(|logs| logs.sources.len())
        });
        let want = fails.map_or(Ok(1), |why| Err(format!("p log not read: {why}")));
        assert_eq!(got, want, "{test}");
    }
}

/// Reads the config's own name with `.log` added.
struct Fixed;

impl Handler for Fixed {
    fn logs_from(
        &self,
        probe: &dyn Probe,
        _installed: &Installed,
        config: &Path,
    ) -> Result<Logs, String> {
        let mut found = found::Found::default();
        found.file("h", format!("{}.log", config.display()));
        found.done(probe, conf::Passed::default())
    }
}

#[test]
fn a_handler_reads_the_logs_and_one_this_build_lacks_is_a_config_error() {
    let host = Mem::default().file("/x", "");
    let body = "os: linux\ninstalled: [file: /x]\nconfig: [file: /x]\nhandler: fixed";
    let handlers: Handlers = BTreeMap::from([("fixed", Arc::new(Fixed) as Arc<dyn Handler>)]);
    let fixed = service(body, &host, &handlers).unwrap();
    let copy = fixed.installed().unwrap().remove(0);
    let logs = fixed
        .logs_from(&copy, &fixed.config_of(&copy).unwrap())
        .unwrap();
    assert_eq!(logs.sources[0].part, "h");
    let why = service(body, &host, &Handlers::new()).err().unwrap();
    assert_eq!(
        why,
        "built in from t.yaml: handler: `fixed` is not a handler this build has. It has: none"
    );
}

#[test]
fn a_definition_that_breaks_a_check_is_refused_naming_its_key() {
    let ok = "os: linux\ninstalled: [file: /x]\n";
    let nginx = format!(
        "{ok}config: [file: /x]\nformat: nginx\nlogs: [{{ part: p, each: {{ directive: d }}, rules: "
    );
    let cases = [
        (format!("{ok}{LOG}\nbogus: 1"), "bogus"),
        (
            format!("{ok}{LOG}").replace("os:", "id: Bad_Id\nos:"),
            "id: `Bad_Id`",
        ),
        (
            format!("os: linux\n{LOG}"),
            "installed: give at least one probe",
        ),
        (ok.to_owned(), "logs: names no log"),
        (
            format!("{ok}handler: h\n{LOG}"),
            "logs: the handler reads the logs",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, journal: true }}]"),
            "logs[0]: give `each`, or exactly one",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, rules: [{{ skip: x }}] }}]"),
            "logs[0]: give `each`",
        ),
        (
            format!("{nginx}[{{ file: /a, journal: true }}] }}]"),
            "logs[0].rules[0]: give exactly one",
        ),
        (
            format!("{nginx}[{{ match: '[', skip: x }}] }}]"),
            "logs[0].rules[0].match",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: '/v/{{nope}}' }}]"),
            "logs[0].file: `{nope}` is not a value here",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, when: [{{ env: X }}] }}]"),
            "logs[0].when[0]: give one test",
        ),
        (
            format!("{ok}values: {{ a: {{ env: X, is: set }} }}\n{LOG}"),
            "values.a: is, equals",
        ),
        (
            format!("{ok}values: {{ a: {{ directive: x }} }}\n{LOG}"),
            "reads `format: nginx`",
        ),
        (
            format!("{ok}values: {{ a: {{ value: b }} }}\n{LOG}"),
            "values.a: `value` names",
        ),
        (
            format!("{ok}values: {{ a: {{ default: x }} }}\n{LOG}"),
            "values.a: names no selector",
        ),
        (
            format!("{ok}values: {{ a: {{ env: X, const: y }} }}\n{LOG}"),
            "more than one selector",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, include: ['('] }}]"),
            "logs[0].include[0]",
        ),
        (
            format!("{ok}config: [file: '{{config_dir}}/x']\n{LOG}"),
            "config[0]",
        ),
        (
            format!("{ok}format: ini\n{LOG}"),
            "format: there is no config to parse",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: '/v/{{copy}}' }}]"),
            "`{copy}` is not a value here, which may use: none",
        ),
    ];
    for (body, needle) in cases {
        let text = if body.starts_with("id:") {
            format!("name: T\n{body}")
        } else {
            format!("id: t\nname: T\n{body}")
        };
        let why = parse(&text, "t.yaml").unwrap_err().to_string();
        assert!(why.contains(needle), "`{needle}` not in: {why}");
        assert!(why.contains("t.yaml"), "{why}");
    }
}

#[test]
fn every_built_in_parses_names_its_file_and_is_compiled_in() {
    let catalogue = Catalogue::built_in().unwrap();
    let probe: Arc<dyn Probe> = Arc::new(Mem::default());
    for os in ["linux", "windows"] {
        let services = catalogue.services(os, Vec::new(), &probe, &Handlers::new());
        assert!(
            services.is_ok(),
            "{os}: a built-in names a handler no build has"
        );
    }
    for (path, _) in BUILT_IN {
        let entry = catalogue
            .entries()
            .iter()
            .find(|e| e.origin == Origin::BuiltIn(path))
            .unwrap();
        assert_eq!(*path, format!("catalogue/{}/{}.yaml", entry.os, entry.id));
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalogue");
    for os in std::fs::read_dir(&root).unwrap() {
        for file in std::fs::read_dir(os.unwrap().path()).unwrap() {
            let file = file.unwrap().path();
            let parts: Vec<String> = file
                .components()
                .rev()
                .take(3)
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let shown = format!("{}/{}/{}", parts[2], parts[1], parts[0]);
            let compiled = BUILT_IN.iter().any(|(path, _)| *path == shown);
            assert!(compiled, "{shown} is not compiled in");
        }
    }
    let ids: Vec<&str> = catalogue.entries().iter().map(|e| e.id.as_str()).collect();
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(ids.len(), unique.len(), "{ids:?}");
}
