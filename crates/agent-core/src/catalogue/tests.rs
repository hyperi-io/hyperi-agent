// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/tests.rs
// Purpose:   Each part of a service definition against a host held in memory
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each part of a service definition against a host held in memory. A case whose paths are
//! Linux paths runs on Unix, where `Path` reads them as absolute.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
#[cfg(unix)]
use crate::config::FormatSection;
use crate::config::SourceSection;

#[derive(Clone)]
enum Reg {
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "only the Unix tests make text values")
    )]
    Text(String),
    Number(u32),
}

/// A host in memory: files, units at `/units/<name>`, registry keys and the environment.
#[derive(Default, Clone)]
struct Mem {
    files: BTreeMap<String, String>,
    /// Paths among `files` that fail the file trust check.
    distrusted: Vec<String>,
    /// The account that owns a distrusted path, which passes when that account is trusted.
    owners: BTreeMap<String, String>,
    keys: BTreeMap<String, BTreeMap<String, Reg>>,
    /// Registry keys the agent's account is refused.
    denied: BTreeSet<String>,
    /// Whether the folders `/shut` and `/units` are closed to the agent.
    is_shut: bool,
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

    #[cfg(unix)]
    fn distrust(mut self, path: &str) -> Self {
        self.distrusted.push(path.into());
        self
    }

    #[cfg(unix)]
    fn owned_by(mut self, path: &str, owner: &str) -> Self {
        self.owners.insert(path.into(), owner.into());
        self.distrust(path)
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

    #[cfg(unix)]
    fn denied(mut self, key: &str) -> Self {
        self.denied.insert(key.into());
        self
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
        if self.distrusted.iter().any(|p| Path::new(p) == path) {
            return Err(Unread::Untrusted("others can write it".into()));
        }
        self.files
            .get(path.to_string_lossy().as_ref())
            .cloned()
            .ok_or_else(|| Unread::Failed("cannot be read".into()))
    }

    fn read_text_owned_by(&self, path: &Path, owner: &str) -> Result<String, Unread> {
        let key = path.to_string_lossy();
        if self.owners.get(key.as_ref()).is_some_and(|o| o == owner) {
            return self
                .files
                .get(key.as_ref())
                .cloned()
                .ok_or_else(|| Unread::Failed("cannot be read".into()));
        }
        self.read_text(path)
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
        if names.is_empty() {
            Err("cannot be listed".into())
        } else {
            Ok(names)
        }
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

    fn unread_key(&self, key: &str) -> Option<String> {
        let is_denied = self.denied.contains(key);
        is_denied.then(|| format!("the agent's account can't open HKLM\\{key}"))
    }

    fn unseen(&self, path: &Path) -> Option<String> {
        let is_shut = self.is_shut && path.starts_with("/shut");
        is_shut.then(|| format!("{}: closed", path.display()))
    }

    fn unseen_unit(&self, name: &str) -> Option<String> {
        self.is_shut.then(|| format!("/units/{name}: closed"))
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

#[cfg(unix)]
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
        .add(definition, Origin::BuiltIn("t.yaml"), Arc::from(""))
        .map_err(|e| e.to_string())?;
    let probe: Arc<dyn Probe> = Arc::new(host.clone());
    let mut services = catalogue
        .services(os, &probe, handlers)
        .map_err(|e| e.to_string())?;
    Ok(services.remove(0))
}

/// Each source found, as `<copy>/<part> <what it reads>`, or the first step's error.
#[cfg(unix)]
fn run(body: &str, host: &Mem) -> Result<Vec<String>, String> {
    let service = service(body, host, &Handlers::new())?;
    let mut lines = Vec::new();
    for copy in service.installed()? {
        let config = service.config_of(&copy)?;
        for log in service.logs_from(&copy, &config)?.sources {
            let reads = match &log.section {
                SourceSection::File(file) if file.owners.is_empty() => file.paths.join(","),
                SourceSection::File(file) => {
                    format!(
                        "{} owned by {}",
                        file.paths.join(","),
                        file.owners.join(",")
                    )
                }
                SourceSection::Journald(journal) => format!("journal {}", journal.units.join(",")),
                SourceSection::WindowsEventLog(e) => {
                    format!("channel {}", e.channel.as_deref().unwrap_or_default())
                }
                SourceSection::HyperiAudit(_)
                | SourceSection::UnifiedLog(_)
                | SourceSection::InstallHistory(_) => {
                    unreachable!("invariant: no catalogue service reads a macOS source")
                }
            };
            let copy = copy.instance.as_deref().unwrap_or("-");
            lines.push(format!("{copy}/{} {reads}", log.part));
        }
    }
    Ok(lines)
}

/// The lines a case finds, or the needles its error holds.
#[cfg(unix)]
type Want<'a> = Result<&'a [&'a str], &'a [&'a str]>;

/// Asserts `got` is `Ok` of exactly `lines`, or an `Err` holding each of `needles`.
#[cfg(unix)]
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
        .unit("t@.service", "")
        .key(r"SYSTEM\CurrentControlSet\Services\Svc")
        .reg("K", "N", Reg::Number(1));
    let cases: [(&str, Result<&str, &str>); 8] = [
        (
            "[unit: 't@1.service']",
            Ok("systemd unit t@1.service is at /units/t@.service"),
        ),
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
        let got = service(&body, &host, &Handlers::new()).unwrap().installed();
        match (got, want) {
            (Ok(copies), Ok(detail)) => {
                assert!(copies[0].detail.contains(detail), "{probes}: {copies:?}");
            }
            (Err(none), Err(needle)) => assert_eq!(none, Missing::sure(needle), "{probes}"),
            (got, _) => panic!("{probes}: {got:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn a_place_that_cannot_be_looked_in_never_says_that_a_service_is_not_there() {
    let mut host = Mem::default()
        .denied("K")
        .denied(r"SYSTEM\CurrentControlSet\Services\X");
    host.is_shut = true;
    let glob = "copies: { glob: [{ pattern: '/shut/*/pg.conf', instance: '{1}' }] }";
    for (how, why) in [
        (
            "installed: [{ registry_value: { key: K, name: N } }]",
            r"none of HKLM\K value N was found: the agent's account can't open HKLM\K",
        ),
        (
            "installed: [file: /nope, registry_key: K]",
            r"none of /nope, HKLM\K was found: the agent's account can't open HKLM\K",
        ),
        (
            "installed: [service: X]",
            r"none of service X was found: the agent's account can't open HKLM\SYSTEM\CurrentControlSet\Services\X",
        ),
        (
            "installed: [file: /nope, file: /shut/f]",
            "none of /nope, /shut/f was found: /shut/f: closed",
        ),
        (
            "installed: [dir: /shut/d]",
            "none of /shut/d was found: /shut/d: closed",
        ),
        (
            "installed: [unit: a.service]",
            "none of systemd unit a.service was found: /units/a.service: closed",
        ),
        (
            "copies: { registry_values: K }",
            r"the agent's account can't open HKLM\K",
        ),
        (glob, "/shut: closed"),
    ] {
        // The definition's own accounts put another view of the host in front of it.
        for owners in ["", "config_owners: [web]\n"] {
            let body = format!("os: linux\n{owners}{how}\n{LOG}");
            let service = service(&body, &host, &Handlers::new()).unwrap();
            let none = service.installed().unwrap_err();
            assert!(!none.is_sure, "{how}: {none:?}");
            assert_eq!(none.why, why, "{how}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_copy_that_is_found_never_hides_a_folder_that_cannot_be_looked_in() {
    let mut host = Mem::default().file("/etc/pg/main/pg.conf", "");
    host.is_shut = true;
    let body = format!(
        "os: linux\ncopies: {{ glob: [{{ pattern: '/etc/pg/*/pg.conf', instance: '{{1}}' }}, \
         {{ pattern: '/shut/*/pg.conf', instance: '{{1}}' }}] }}\n{LOG}"
    );
    let service = service(&body, &host, &Handlers::new()).unwrap();
    assert_eq!(service.installed().unwrap().len(), 1);
    assert_eq!(service.unlisted().as_deref(), Some("/shut: closed"));
}

#[cfg(unix)]
#[test]
fn only_a_path_that_cannot_be_looked_for_is_unseen() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let ring = dir.path().join("ring");
    std::os::unix::fs::symlink(&ring, &ring).unwrap();
    for there in [&file, &file.join("below"), &dir.path().join("nope")] {
        assert_eq!(unseen(there), None, "{}", there.display());
    }
    // A link to itself fails for root too, which no closed folder does.
    assert!(unseen(&ring).unwrap().starts_with(ring.to_str().unwrap()));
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
copies: { glob: [{ pattern: '/etc/pg/*/*/pg.conf', instance: '{1}-{2}' }] }
config: [file: '{copy}']
logs: [{ part: main, file: '{config_dir}/*.log' }]";
    let values = r"os: windows
copies: { registry_values: Names }
config: [registry_key: 'R\{copy}']
logs: [{ part: p, file: 'D:\{copy}\x.log' }]";
    let none = "os: linux
copies: { glob: [{ pattern: '/srv/*/x.conf', instance: '{1}' }] }
logs: [{ part: p, file: /v/p.log }]";
    let both: &[&str] = &[
        "16-main/main /etc/pg/16/main/*.log",
        "17-web/main /etc/pg/17/web/*.log",
    ];
    check("glob", run(glob, &host), Ok(both));
    let one_name = glob.replace("{1}-{2}", "{1}");
    let numbered: &[&str] = &[
        "a/main /etc/pg/a/1/*.log",
        "a-3/main /etc/pg/a/2/*.log",
        "a-2/main /etc/pg/a-2/1/*.log",
    ];
    let alike = Mem::default()
        .file("/etc/pg/a/1/pg.conf", "")
        .file("/etc/pg/a/2/pg.conf", "")
        .file("/etc/pg/a-2/1/pg.conf", "");
    check("one name", run(&one_name, &alike), Ok(numbered));
    let two = glob.replace(
        "{ glob: [{ pattern: '/etc/pg/*/*/pg.conf', instance: '{1}-{2}' }] }",
        "{ glob: [{ pattern: '/etc/pg/*.conf', instance: '{1}' }, \
         { pattern: '/etc/pg/*/*/pg.conf', instance: '{1}-{2}' }] }",
    );
    let flat = host.clone().file("/etc/pg/old.conf", "");
    let all: &[&str] = &["old.conf/main /etc/pg/*.log", both[0], both[1]];
    check("two globs", run(&two, &flat), Ok(all));
    let twice = two.replace(
        "'/etc/pg/*.conf', instance: '{1}'",
        "'/etc/pg/1*/*/pg.conf', instance: '{1}', except: '/etc/pg/*/web/*'",
    );
    check(
        "a path two globs match, and one left out of the first",
        run(&twice, &host),
        Ok(&["16/main /etc/pg/16/main/*.log", both[1]]),
    );
    check(
        "two globs, no copy",
        run(&two, &Mem::default()),
        Err(&["no file matches /etc/pg/*.conf or /etc/pg/*/*/pg.conf"]),
    );
    let absent: &[&str] = &[r"HKLM\R\inst-b is absent", "discover.overrides.t.config"];
    check("one key absent", run(values, &host), Err(absent));
    check(
        "no copy",
        run(none, &host),
        Err(&["no file matches /srv/*/x.conf"]),
    );
    let refused = host.clone().denied(r"R\inst-b");
    let denied: &[&str] = &[r"the agent's account can't open HKLM\R\inst-b"];
    check("one key denied", run(values, &refused), Err(denied));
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
    let cases: [(String, Mem, Result<&str, &str>); 10] = [
        (
            format!("[{arg}, file: /c/b.conf]"),
            unit("ExecStart=/a -c /c/b.conf"),
            Ok("/c/b.conf"),
        ),
        (
            "[{ unit_arg: { unit: [z.service, a.service], flag: [--config, -c] } }]".into(),
            unit("ExecStart=/a -c /c/b.conf"),
            Ok("/c/b.conf"),
        ),
        (
            "[{ unit_arg: { unit: a.service, flag: -d, file: b.conf } }]".into(),
            unit("ExecStart=/a -d /c"),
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
        .file("/c/bad.conf", "http {\n")
        .file(
            "/c/d.json",
            "\u{feff}{\"log\": [\"/v/j.log\", {\"x\": 1}, \"/v/l.log\"], \"other\": \"/v/no.log\"}",
        )
        .file("/c/list.json", "[\"/v/j.log\"]")
        .file(
            "/c/d.ldif",
            "# log: /v/no.log\ndn: cn=config\nlog: /v/a-na\n me.log\nlog:: L3YvbmV4dC5sb2c=\nlog:: /w==\nlog: /v/b.log\n",
        )
        .file("/c/bad.json", "{");
    let cases: [(&str, &str, &str, Want<'_>); 9] = [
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
        (
            "json",
            "/c/d.json",
            "{ setting: log }",
            Ok(&["-/p /v/j.log,/v/l.log"]),
        ),
        (
            "ldif",
            "/c/d.ldif",
            "{ setting: log }",
            Ok(&["-/p /v/a-name.log,/v/next.log,/v/b.log"]),
        ),
        (
            "json",
            "/c/list.json",
            "{ setting: log }",
            Err(&["/c/list.json", "is not a JSON object"]),
        ),
        (
            "json",
            "/c/bad.json",
            "{ setting: log }",
            Err(&["/c/bad.json", "is not valid JSON"]),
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
    let cases: [(&str, &str, &str, Result<&str, &str>); 17] = [
        (registry, "{ const: x }", "/v/{a}.log", Ok("/v/x.log")),
        (
            registry,
            "{ const: 'a b c', word: 2 }",
            "/v/{a}.log",
            Ok("/v/b.log"),
        ),
        (
            registry,
            r#"{ const: '"a b" c', word: 1 }"#,
            "/v/{a}.log",
            Ok("/v/a b.log"),
        ),
        (
            registry,
            "{ const: 'a b', word: 3 }",
            "/v/{a}.log",
            Ok("/v/.log"),
        ),
        (
            registry,
            "{ const: 'daemon:/x', strip_prefix: ['stdio:', 'daemon:'] }",
            "{a}.log",
            Ok("/x.log"),
        ),
        (
            registry,
            "{ env: NONE, default: '{b}/d' }",
            "/v/{a}.log",
            Ok("/v/x/d.log"),
        ),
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
            Ok("/v/[[]old[]] log-*"),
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
            "os: linux\n{setup}\nvalues: {{ b: {{ const: x }}, a: {value} }}\nlogs: [{{ part: p, file: '{template}' }}]"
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
      { match: ["remote:*", "away:*"], skip: "goes to a remote host" },
      { match: "", skip: "is empty" },
      { match: "/*", file: "{value}", variables: dollar }
    ]"#;
    let journal =
        "log `stderr` goes to the journal, but no systemd unit of this service is installed";
    let cases: [(&str, bool, Want<'_>); 7] = [
        (
            "log away:2;",
            true,
            Err(&["log `away:2` goes to a remote host"]),
        ),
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
        ("log /v/[x].log;", true, Ok(&["-/p /v/[[]x[]].log"])),
        (
            "log /v/$site/a.log;",
            true,
            Err(&["`/v/$site/a.log` has a variable for a whole path segment"]),
        ),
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
    check(
        "each without rules, a relative value",
        run(body, &host),
        Err(&[relative]),
    );
    let host = Mem::default().file("/c/n.conf", "log /v/one;");
    check(
        "each without rules, an absolute value",
        run(body, &host),
        Ok(&["-/p /v/one/*.log"]),
    );
}

#[cfg(unix)]
#[test]
fn a_journal_has_the_dataset_of_the_log_that_was_sent_there() {
    let rules = "rules: [{ match: stderr, journal: true }, { match: '/*', file: '{value}' }]";
    let log = |part: &str| {
        format!("{{ part: {part}, dataset: acme.{part}, each: {{ directive: {part} }}, {rules} }}")
    };
    let body = format!(
        "os: linux\ninstalled: [unit: a.service]\nconfig: [file: /c]\nformat: nginx\nlogs: [{}, {}]",
        log("error"),
        log("access")
    );
    for (conf, want) in [
        ("error /v/e.log; access stderr;", "acme.access"),
        ("error stderr; access /v/a.log;", "acme.error"),
        ("error stderr; access stderr;", "acme.error"),
    ] {
        let host = Mem::default().file("/c", conf).unit("a.service", "");
        let service = service(&body, &host, &Handlers::new()).unwrap();
        let copy = service.installed().unwrap().remove(0);
        let config = service.config_of(&copy).unwrap();
        let logs = service.logs_from(&copy, &config).unwrap().sources;
        let named = logs.iter().find_map(|log| match &log.section {
            SourceSection::Journald(journal) => journal.dataset,
            _ => None,
        });
        assert_eq!(named.unwrap().as_str(), want, "{conf}");
    }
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
    let cases: [(&str, Option<&str>); 19] = [
        ("{ env: ON, is: on }", None),
        ("{ env: ON, is: enabled }", None),
        ("{ env: ZERO, is: enabled }", Some("ZERO is 0")),
        ("{ env: NONE, is: enabled }", Some("NONE is unset")),
        ("{ const: '', is: enabled }", None),
        ("{ env: ON, equals: YES }", None),
        ("{ env: WORD, contains: BC }", None),
        ("{ env: WORD, not: ABC }", Some("WORD is abc")),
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
            Ok(s.logs_from(&copy, Path::new("/x"))?.sources.len())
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
    ) -> Result<Logs, Missing> {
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
    let windows = "os: windows\ninstalled: [file: 'C:/x']\n";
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
            format!(
                "{ok}config: [{{ unit_arg: {{ unit: u, flag: -f, every: '*' }} }}]\nformat: ini\n{LOG}"
            ),
            "config[0]: `every` reads `format: keyvalue`",
        ),
        (
            format!(
                "{ok}config: [{{ unit_arg: {{ unit: u, flag: -f, every: '*', file: x }} }}]\nformat: keyvalue\n{LOG}"
            ),
            "config[0]: give `file` or `every`, not both",
        ),
        (
            format!(
                "{ok}config: [{{ unit_arg: {{ unit: u, flag: -f, every: '[' }} }}]\nformat: keyvalue\n{LOG}"
            ),
            "config[0]: Pattern syntax error",
        ),
        (
            format!("{ok}values: {{ a: {{ unit_arg: {{ unit: u, flag: [] }} }} }}\n{LOG}"),
            "values.a: `unit_arg` needs a unit and a flag",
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
            format!("{ok}metrics: iis\n{LOG}"),
            "metrics: its performance counters are on Windows alone",
        ),
        (
            format!("{windows}metrics: sql_server\n{LOG}"),
            "metrics: each instance has its own counters: give `copies`",
        ),
        (
            format!("{windows}metrics: iis\ncopies: {{ registry_values: 'HKLM\\a' }}\n{LOG}"),
            "metrics: its counters are the host's own",
        ),
        (
            format!("{windows}metrics: stub_status\n{LOG}"),
            "metrics: its page is found by a Linux config",
        ),
        (
            format!("{ok}metrics: server_status\n{LOG}"),
            "metrics: its page is found by its config: give `config`",
        ),
        (
            format!("{ok}format: ini\n{LOG}"),
            "format: there is no config to parse",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: '/v/{{copy}}' }}]"),
            "`{copy}` is not a value here, which may use: none",
        ),
        (
            format!("{ok}values: {{ a: {{ const: x, word: 0 }} }}\n{LOG}"),
            "values.a: `word` counts from 1",
        ),
        (
            format!("{ok}values: {{ a: {{ const: x, documented: true }} }}\n{LOG}"),
            "values.a: `documented` reads",
        ),
        (
            format!("{ok}values: {{ a: {{ const: x, default_unless_in: [] }} }}\n{LOG}"),
            "values.a: `default_unless_in` goes with",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a }}, {{ part: p, journal: true }}]"),
            "logs[1].part: part `p` has a file log and a journal log",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a }}, {{ part: p, file: /b, fields: cri }}]"),
            "logs[1].part: part `p` has a file log and a container log",
        ),
        (
            format!(
                "{ok}values: {{ a: {{ const: /x }} }}\nlogs: [{{ part: p, file: /b, fields: cri }}, {{ part: p, each: {{ value: a }} }}]"
            ),
            "logs[1].part: part `p` has a container log and a file log: name each its own, or repeat `fields`",
        ),
        (
            format!(
                "{ok}logs: [{{ part: p, each: {{ const: x }}, rules: [{{ journal: true }}] }}, {{ part: journal, file: /a }}]"
            ),
            "logs[1].part: part `journal` has a journal log and a file log",
        ),
        (
            format!("{ok}values: {{ a: {{ const: x, expand_settings: true }} }}\n{LOG}"),
            "values.a: `expand_settings` reads",
        ),
        (
            format!("{nginx}[{{ journal: true, relative_to: /b }}] }}]"),
            "logs[0].rules[0].relative_to: belongs with `file`",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, when_any: [{{ env: X }}] }}]"),
            "logs[0].when_any[0]: give one test",
        ),
        (
            format!("{ok}logs: [{{ part: p, each: {{ value: nope }}, file: /a }}]"),
            "logs[0].each: no value is named nope",
        ),
        (
            format!("{ok}config: [{{ unit_arg: {{ unit: '{{nope}}', flag: -c }} }}]\n{LOG}"),
            "config[0]",
        ),
        (
            format!("{ok}values: {{ a: {{ unit_arg: {{ unit: '{{nope}}', flag: -c }} }} }}\n{LOG}"),
            "values.a: `{nope}` is not a value here",
        ),
        (
            format!("{windows}config: [file: 'C:/x']\nformat: ini\n{LOG}"),
            "format: follows includes by paths that start at `/`",
        ),
        (
            format!(
                "{windows}copies: {{ glob: [{{ pattern: 'C:/*', instance: '{{1}}' }}] }}\n{LOG}"
            ),
            "copies: `glob` lists paths from `/`",
        ),
        (
            format!("os: linux\ncopies: {{ glob: [] }}\n{LOG}"),
            "copies.glob: give a glob",
        ),
        (
            format!(
                "os: linux\ncopies: {{ glob: [{{ pattern: '/a/*', instance: x, except: '*.old' }}] }}\n{LOG}"
            ),
            "copies.glob[0]: `*.old` is not an absolute path",
        ),
        (
            format!(
                "{ok}values: {{ a: {{ const: 'x,y' }} }}\nlogs: [{{ part: p, each: {{ value: a, split: ',' }} }}]"
            ),
            "`split` goes on an `each` that reads the setting itself",
        ),
        (
            format!("os: linux\ncopies: {{ glob: [{{ patern: '/a/*', instance: x }}] }}\n{LOG}"),
            "patern",
        ),
        (
            format!("{ok}config: [optional_files: []]\nformat: ini\n{LOG}"),
            "config[0]: give a file",
        ),
        (
            format!("{ok}config: [unit_env: {{ unit: [], var: A }}]\nformat: ini\n{LOG}"),
            "config[0]: give a unit and a variable",
        ),
        (
            format!("{ok}config: [unit_arg: {{ unit: [], flag: -c }}]\nformat: ini\n{LOG}"),
            "config[0]: give a unit and a flag",
        ),
        (
            format!(
                "{ok}config: [file: /a]\nformat: ini\nvalues: {{ a: {{ setting: b, section_as: '' }} }}\n{LOG}"
            ),
            "values.a: `section_as` is empty",
        ),
        (
            format!("{ok}values: {{ a: {{ const: '/a:/b', split: ':' }} }}\n{LOG}"),
            "values.a: `split` can make more than one value",
        ),
        (
            format!("{ok}config: [optional_files: [/a]]\nformat: xml\n{LOG}"),
            "config[0]: `optional_files` reads `format: ini` or `keyvalue`",
        ),
        (
            format!(
                "{ok}logs: [{{ part: p, file: /a, multiline: {{ start: '^x', max_lines: 0 }} }}]"
            ),
            "logs[0].multiline.max_lines: 0 is below the minimum",
        ),
        (
            format!("{ok}logs: [{{ part: p, file: /a, fields: {{ csv: {{ header: false }} }} }}]"),
            "logs[0].fields.csv.columns: needed when `header` is false",
        ),
        (
            format!("{ok}values: {{ a: {{ registry_matching: '[' }} }}\n{LOG}"),
            "values.a: `[` is not a glob",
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

#[cfg(unix)]
#[test]
fn an_ini_setting_is_found_by_its_folded_name_in_any_listed_section() {
    let conf = "[MySQLD]\nLog-Error = /v/e.log # note\nloose-general_log\ndatadir=/v/d\n\
                [client]\nlog_error = /v/no.log\n[mariadb]\ngeneral-log-file=\"/v/g.log\"\n";
    let host = Mem::default().file("/c/my.cnf", conf);
    let each: [(&str, Want<'_>); 5] = [
        (
            "{ setting: LOG_ERROR, section: mysqld }",
            Ok(&["-/p /v/e.log"]),
        ),
        (
            "{ setting: log_error, section: [mysqld, client] }",
            Ok(&["-/p /v/e.log,/v/no.log"]),
        ),
        ("{ setting: log_error }", Ok(&["-/p /v/e.log,/v/no.log"])),
        (
            "{ setting: general_log_file, section: [mariadb] }",
            Ok(&["-/p /v/g.log"]),
        ),
        (
            "{ setting: log_error, section: mariadb }",
            Err(&["it names no log"]),
        ),
    ];
    let when: [(&str, Want<'_>); 3] = [
        (
            "{ setting: general_log, section: mysqld, is: enabled }",
            Ok(&["-/p /v/on.log"]),
        ),
        (
            "{ setting: log_error, section: mysqld, is: enabled }",
            Err(&["log_error is /v/e.log"]),
        ),
        (
            "{ setting: datadir, section: mysqld, equals: /V/D }",
            Ok(&["-/p /v/on.log"]),
        ),
    ];
    let head = "os: linux\ninstalled: [file: /c/my.cnf]\nconfig: [file: /c/my.cnf]\nformat: ini\n";
    for (each, want) in each {
        let body = format!("{head}logs: [{{ part: p, each: {each} }}]");
        check(each, run(&body, &host), want);
    }
    for (test, want) in when {
        let body = format!("{head}logs: [{{ part: p, file: /v/on.log, when: [{test}] }}]");
        check(test, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn a_keyvalue_config_skips_blocks_documents_defaults_and_names_other_settings() {
    let conf = "#  TAG: acc\n#Default:\n# acc daemon:/var/d.log squid\na: /v/colon.log\n\
                b \"/v/q q.log\" extra\nblk {\n  a /v/inner.log\n}\nbase = /srv\n\
                log = $base/x.log\nbad = $missing/x.log\nlist = /v/1.log:/v/2.log\nloop = $loop/x\n";
    let long = "x".repeat(3000);
    let conf = format!("{conf}long = {long}\ntwice = $long$long\nover = {long}{long}\n");
    let host = Mem::default().file("/c/kv.conf", &conf);
    let cases: [(&str, Want<'_>); 11] = [
        ("{ setting: a }", Ok(&["-/p /v/colon.log"])),
        ("{ setting: b, word: 1 }", Ok(&["-/p /v/q q.log"])),
        (
            "{ setting: acc, word: 1, strip_prefix: ['daemon:'], documented: true }",
            Ok(&["-/p /var/d.log"]),
        ),
        ("{ setting: acc, word: 1 }", Err(&["it names no log"])),
        (
            "{ setting: log, expand_settings: true }",
            Ok(&["-/p /srv/x.log"]),
        ),
        (
            "{ setting: list, split: ':' }",
            Ok(&["-/p /v/1.log,/v/2.log"]),
        ),
        (
            "{ setting: loop, expand_settings: true }",
            Err(&["`$loop/x` names variables that nest too deep"]),
        ),
        (
            "{ setting: bad, expand_settings: true }",
            Err(&["`$missing/x.log` names a variable the config does not set"]),
        ),
        (
            "{ setting: twice, expand_settings: true }",
            Err(&["a setting is over 4096 bytes with its variables filled"]),
        ),
        (
            "{ setting: over, expand_settings: true }",
            Err(&["a setting is over 4096 bytes with its variables filled"]),
        ),
        (
            "{ setting: none, default: /v/dflt.log }",
            Ok(&["-/p /v/dflt.log"]),
        ),
    ];
    for (each, want) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: /c/kv.conf]\nconfig: [file: /c/kv.conf]\n\
             format: keyvalue\nlogs: [{{ part: p, each: {each} }}]"
        );
        check(each, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn a_value_chain_falls_back_through_other_values_and_each_reads_a_named_value() {
    let rules = "[{ match: syslog, journal: true }, { match: '/*', file: '{value}' }]";
    let cases: [(&str, Want<'_>); 3] = [
        ("log_path = /v/a.log\n", Ok(&["-/p /v/a.log"])),
        (
            "info_path = /v/i.log\nlog_path = /v/a.log\n",
            Ok(&["-/p /v/i.log"]),
        ),
        ("", Err(&["goes to the journal, but no systemd unit"])),
    ];
    for (conf, want) in cases {
        let host = Mem::default().file("/c/d.conf", conf);
        let body = format!(
            "os: linux\ninstalled: [file: /c/d.conf]\nconfig: [file: /c/d.conf]\nformat: keyvalue\n\
             values: {{ log: {{ setting: log_path, default: syslog }}, \
             info: {{ setting: info_path, default: '{{log}}' }} }}\n\
             logs: [{{ part: p, each: {{ value: info }}, rules: {rules} }}]"
        );
        check(conf, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn an_apache_config_follows_includes_defines_and_the_envvars_beside_it() {
    let conf = "ServerRoot /c\nDefine D /v\nInclude inc\nIncludeOptional opt/*.conf\n<IfModule x>\n\
                  errorlog ${D}/e.log\n  ErrorLog ${ENVDIR}/e2.log\n</IfModule>\n";
    let host = Mem::default()
        .file("/c/httpd.conf", conf)
        .file("/c/inc/one.conf", "TransferLog /v/t.log\n")
        .file("/c/envvars", "export ENVDIR=/v/env\nexport SH=$(date)\n");
    let cases: [(&str, Want<'_>); 4] = [
        (
            "{ setting: ErrorLog, word: 1 }",
            Ok(&["-/p /v/e.log,/v/env/e2.log"]),
        ),
        ("{ setting: transferlog }", Ok(&["-/p /v/t.log"])),
        ("{ value: root }", Ok(&["-/p /c"])),
        ("{ setting: SH }", Err(&["it names no log"])),
    ];
    for (each, want) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: /c/httpd.conf]\nconfig: [file: /c/httpd.conf]\n\
             format: apache\nvalues: {{ root: {{ setting: ServerRoot, word: 1 }} }}\n\
             logs: [{{ part: p, each: {each} }}]"
        );
        check(each, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn a_relative_path_is_read_against_one_base_or_the_first_of_several_with_its_folder() {
    let host = Mem::default().file("/base/z", "").file("/c/n.conf", "");
    let cases: [(&str, &str, Want<'_>); 6] = [
        ("x.log", "'/gone'", Ok(&["-/p /gone/x.log"])),
        ("x.log", "['/gone', '/base']", Ok(&["-/p /base/x.log"])),
        ("x.log", "['{none}', '/base']", Ok(&["-/p /base/x.log"])),
        ("/abs/x.log", "['/gone', '/gone2']", Ok(&["-/p /abs/x.log"])),
        (
            "x.log",
            "['/gone', '/gone2']",
            Err(&["is relative and none of /gone, /gone2 has its folder"]),
        ),
        (
            "x.log",
            "'{none}'",
            Err(&["is relative and none is not set"]),
        ),
    ];
    for (value, bases, want) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: /c/n.conf]\nvalues: {{ none: {{ env: NONE }} }}\n\
             logs: [{{ part: p, each: {{ const: '{value}' }}, \
             rules: [{{ file: '{{value}}', relative_to: {bases} }}] }}]"
        );
        check(bases, run(&body, &host), want);
    }
}

#[cfg(unix)]
#[test]
fn a_log_is_read_when_any_of_its_conditions_holds() {
    let host = Mem::default()
        .file("/x", "")
        .var("ON", "Yes")
        .var("ZERO", "0");
    let cases: [(&str, Want<'_>); 2] = [
        (
            "[{ env: NONE, is: set }, { env: ON, is: on }]",
            Ok(&["-/p /v/p.log"]),
        ),
        (
            "[{ env: NONE, is: set }, { env: ZERO, is: on }]",
            Err(&["p log not read: NONE is unset and ZERO is 0"]),
        ),
    ];
    for (any, want) in cases {
        let body = format!(
            "os: linux\ninstalled: [file: /x]\nlogs: [{{ part: p, file: /v/p.log, when_any: {any} }}]"
        );
        check(any, run(&body, &host), want);
    }
}

/// Lists its own copies and configs, and reads the config's name with `.log` added.
struct Listing;

impl Handler for Listing {
    fn installed(&self, probe: &dyn Probe) -> Option<Result<Vec<Installed>, Missing>> {
        let listed = probe.exists(Path::new("/x"));
        Some(Ok(vec![Installed {
            instance: Some("one".into()),
            detail: format!("lists {listed}"),
        }]))
    }

    fn config_of(
        &self,
        _probe: &dyn Probe,
        installed: &Installed,
    ) -> Option<Result<PathBuf, String>> {
        let name = installed.instance.as_deref().unwrap_or_default();
        Some(Ok(PathBuf::from(format!("/{name}"))))
    }

    fn logs_from(
        &self,
        probe: &dyn Probe,
        installed: &Installed,
        config: &Path,
    ) -> Result<Logs, Missing> {
        Fixed.logs_from(probe, installed, config)
    }
}

#[test]
fn a_handler_may_list_the_copies_and_find_their_configs_with_no_probe_of_the_definition() {
    let host = Mem::default().file("/x", "");
    let handlers: Handlers = BTreeMap::from([("listing", Arc::new(Listing) as Arc<dyn Handler>)]);
    let listing = service("os: linux\nhandler: listing", &host, &handlers).unwrap();
    let copies = listing.installed().unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].detail, "lists true");
    let config = listing.config_of(&copies[0]).unwrap();
    assert_eq!(config, Path::new("/one"));
    let logs = listing.logs_from(&copies[0], &config).unwrap();
    let SourceSection::File(file) = &logs.sources[0].section else {
        panic!("the handler reads a file")
    };
    assert_eq!(file.paths, ["/one.log"]);
}

/// A Windows definition of `body`, run against `host`: each source as `<copy>/<part> <paths>`.
#[cfg(unix)]
fn run_windows(body: &str, host: &Mem) -> Result<Vec<String>, String> {
    run(&format!("os: windows\n{body}"), host)
}

#[cfg(unix)]
#[test]
fn a_config_that_does_not_parse_is_no_fault_of_the_container_logs_alone() {
    let body = "os: linux\ninstalled: [file: /c/a.json]\nconfig: [file: /c/a.json]\nformat: json
logs:
  - { part: host, file: /v/host.log, when: [{ setting: host, is: set }] }
  - { part: containers, fields: docker-json, each: { setting: path } }";
    for (text, in_containers) in [(r#"{"host": "yes""#, false), (r#"{"path": "logs"}"#, true)] {
        let host = Mem::default().file("/c/a.json", text);
        let service = service(body, &host, &Handlers::new()).unwrap();
        let copies = service.installed().unwrap();
        let config = service.config_of(&copies[0]).unwrap();
        let missing = service.logs_from(&copies[0], &config).unwrap_err();
        assert_eq!(
            missing.in_containers, in_containers,
            "{text}: {}",
            missing.why
        );
    }
    // Another log is found, so the fault is told beside it.
    let body = format!("{body}\n  - {{ part: fixed, file: /v/fixed.log }}");
    let host = Mem::default().file("/c/a.json", r#"{"host": "yes""#);
    let service = service(&body, &host, &Handlers::new()).unwrap();
    let copies = service.installed().unwrap();
    let config = service.config_of(&copies[0]).unwrap();
    let logs = service.logs_from(&copies[0], &config).unwrap();
    assert_eq!(logs.sources.len(), 1);
    assert_eq!(logs.refused_in_containers, Vec::<String>::new());
    assert!(
        logs.refused.iter().any(|why| why.contains("/c/a.json")),
        "{:?}",
        logs.refused
    );
}

#[cfg(unix)]
#[test]
fn a_container_logs_faults_are_kept_apart_from_the_hosts_journal() {
    let body = "os: linux\ninstalled: [file: /c/n.conf]\nconfig: [file: /c/n.conf]\nformat: nginx
logs:
  - { part: host, file: /v/host.log }
  - part: containers
    fields: docker-json
    each: { directive: log }
    rules: [{ match: journald, journal: true }, { skip: 'writes no file' }]";
    let host = Mem::default().file("/c/n.conf", "log journald; log local;");
    let service = service(body, &host, &Handlers::new()).unwrap();
    let copies = service.installed().unwrap();
    let config = service.config_of(&copies[0]).unwrap();
    let logs = service.logs_from(&copies[0], &config).unwrap();
    assert!(
        matches!(&logs.refused[..], [why] if why.contains("no systemd unit")),
        "{:?}",
        logs.refused
    );
    assert_eq!(
        logs.refused_in_containers,
        ["log `local` writes no file"],
        "a driver's own fault"
    );
}

#[cfg(unix)]
#[test]
fn a_quiet_skip_is_named_only_when_its_log_finds_nothing() {
    let body = "os: linux\ninstalled: [file: /c/n.conf]\nconfig: [file: /c/n.conf]\nformat: nginx
logs:
  - part: p
    each: { directive: arg }
    rules:
      - { match: '/*', file: '{value}' }
      - { quiet_skip: 'is not a path' }";
    let cases: [(&str, Result<usize, &str>); 3] = [
        ("arg /v/a.log; arg -T;", Ok(1)),
        ("arg -T;", Err("arg `-T` is not a path")),
        ("arg /v/a.log;", Ok(1)),
    ];
    for (conf, want) in cases {
        let host = Mem::default().file("/c/n.conf", conf);
        let service = service(body, &host, &Handlers::new()).unwrap();
        let copy = service.installed().unwrap().remove(0);
        let config = service.config_of(&copy).unwrap();
        match (service.logs_from(&copy, &config), want) {
            (Ok(logs), Ok(found)) => {
                assert_eq!(logs.sources.len(), found, "{conf}");
                assert!(logs.refused.is_empty(), "{conf}: {:?}", logs.refused);
            }
            (Err(none), Err(needle)) => assert!(none.why.contains(needle), "{conf}: {none}"),
            (got, want) => panic!("{conf}: got {got:?}, want {want:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn a_file_that_fails_the_trust_check_is_named_in_the_refusals_beside_the_logs_found() {
    let body = "os: linux\ninstalled: [file: /c/httpd.conf]\n\
                config: [{ unit_arg: { unit: a.service, flag: -c } }, file: /c/httpd.conf]\n\
                format: apache\nlogs: [{ part: p, each: { setting: ErrorLog, word: 1 } }]";
    let host = Mem::default()
        .file("/c/httpd.conf", "ErrorLog /v/e.log\n")
        .file("/c/envvars", "export ENVDIR=/v/env\n")
        .unit("a.service", "ExecStart=/a --other\n")
        .file(
            "/etc/systemd/system/a.service.d/x.conf",
            "[Service]\nExecStart=/a -c /c\n",
        )
        .distrust("/c/envvars")
        .distrust("/etc/systemd/system/a.service.d/x.conf");
    let service = service(body, &host, &Handlers::new()).unwrap();
    let copy = service.installed().unwrap().remove(0);
    let config = service.config_of(&copy).unwrap();
    let logs = service.logs_from(&copy, &config).unwrap();
    let refusal = |path: &str| {
        format!("config file {path} not read: it fails the file trust check: others can write it")
    };
    assert_eq!(
        logs.refused,
        [
            refusal("/c/envvars"),
            refusal("/etc/systemd/system/a.service.d/x.conf")
        ]
    );
    let SourceSection::File(file) = &logs.sources[0].section else {
        panic!("a file log")
    };
    assert_eq!(file.paths, ["/v/e.log"]);
}

#[cfg(unix)]
#[test]
fn an_include_that_was_not_read_leaves_the_default_logs_and_a_refused_one_only_some() {
    let each = |lookup: &str| format!("[{{ part: p, each: {lookup} }}]");
    let documented = each("{ setting: acc, word: 1, documented: true }");
    let default = each("{ setting: acc, default: /v/dflt.log }");
    let unset = "[{ part: p, when: [{ setting: acc, is: unset }], file: /v/p.log }]".to_owned();
    let main = "#  TAG: acc\n#Default:\n# acc /v/doc.log\ninclude /c/more.conf\n";
    let read = Mem::default()
        .file("/c/a.conf", main)
        .file("/c/more.conf", "b 1\n");
    // A folder in the file's place fails the read, as a file the agent may not open does.
    let unreadable = Mem::default()
        .file("/c/a.conf", main)
        .file("/c/more.conf/x", "");
    let refused = read.clone().distrust("/c/more.conf");
    for (logs, found, past_refused) in [
        (documented, "-/p /v/doc.log", true),
        (default, "-/p /v/dflt.log", false),
        (unset, "-/p /v/p.log", true),
    ] {
        let body = format!(
            "os: linux\ninstalled: [file: /c/a.conf]\nconfig: [file: /c/a.conf]\n\
             format: keyvalue\nlogs: {logs}"
        );
        check(&logs, run(&body, &read), Ok(&[found]));
        check(&logs, run(&body, &unreadable), Ok(&[found]));
        let want: Want<'_> = if past_refused {
            Ok(&[found])
        } else {
            Err(&["/c/more.conf"])
        };
        check(&logs, run(&body, &refused), want);
    }
}

#[cfg(unix)]
#[test]
fn a_yaml_config_of_comments_alone_sets_nothing_and_its_drop_ins_are_still_read() {
    let body = "os: linux\ninstalled: [file: /c/k.yaml]\nconfig: [file: /c/k.yaml]\n\
                format: yaml\nlogs: [{ part: p, each: { setting: dir, default: /v/dflt } }]";
    for text in ["", "# dir: /v/no\n"] {
        let host = Mem::default().file("/c/k.yaml", text);
        check(text, run(body, &host), Ok(&["-/p /v/dflt"]));
        let host = host.file("/c/k.yaml.d/a.yaml", "dir: /v/drop\n");
        check(text, run(body, &host), Ok(&["-/p /v/drop"]));
    }
}

#[cfg(unix)]
#[test]
fn an_empty_value_unsets_those_before_it_and_not_those_after() {
    let body = "os: linux\ninstalled: [file: /c/a.conf]\nconfig: [file: /c/a.conf]\nformat: keyvalue\n\
                logs: [{ part: p, each: { setting: log, empty_is_unset: true, default: /v/dflt } }]";
    for (text, want) in [
        ("log=/v/a\nlog=/v/b\n", &["-/p /v/a,/v/b"][..]),
        ("log=/v/a\nlog=\nlog=/v/b\n", &["-/p /v/b"]),
        ("log=/v/a\nlog=\n", &["-/p /v/dflt"]),
    ] {
        let host = Mem::default().file("/c/a.conf", text);
        check(text, run(body, &host), Ok(want));
    }
}

#[cfg(unix)]
#[test]
fn a_config_its_service_account_owns_is_read_only_when_the_definition_names_that_account() {
    let body = |owners: &str| {
        format!(
            "os: linux\n{owners}installed: [file: /c/a.conf]\nconfig: [file: /c/a.conf]\n\
             format: keyvalue\nlogs: [{{ part: p, each: {{ setting: log, word: 1 }} }}]"
        )
    };
    let root = Mem::default().file("/c/a.conf", "log /v/a.log\n");
    let svc = root.clone().owned_by("/c/a.conf", "svc");
    let refused: Want<'_> = Err(&[
        "/c/a.conf",
        "fails the file trust check: others can write it",
    ]);
    // A log a config names is held to the account the config was read by trusting.
    let held: Want<'_> = Ok(&["-/p /v/a.log owned by svc"]);
    let free: Want<'_> = Ok(&["-/p /v/a.log"]);
    let unreadable = Mem::default()
        .file("/c/a.conf/x", "")
        .owned_by("/c/a.conf", "svc");
    let cases = [
        (
            "config_owners: [svc, other]\n",
            &unreadable,
            Err(&["/c/a.conf: cannot be read"][..]),
        ),
        ("", &svc, refused),
        ("config_owners: [other]\n", &svc, refused),
        ("config_owners: [svc]\n", &svc, held),
        ("config_owners: [other, svc]\n", &svc, held),
        ("config_owners: [svc]\n", &root, free),
    ];
    for (owners, host, want) in cases {
        check(owners, run(&body(owners), host), want);
    }
}

#[test]
fn config_owners_must_be_account_names_and_only_on_linux() {
    let cases = [
        ("os: linux", "[root]", "config_owners[0]"),
        ("os: linux", "[Postgres]", "config_owners[0]"),
        ("os: linux", "[ok, -x]", "config_owners[1]"),
        ("os: windows", "[svc]", "config_owners"),
    ];
    for (os, owners, key) in cases {
        let text = format!(
            "id: t\nname: T\n{os}\nconfig_owners: {owners}\ninstalled: [file: /c/a]\nlogs: [{{ part: p, journal: true }}]"
        );
        let why = parse(&text, "t.yaml").unwrap_err().to_string();
        assert!(why.contains(key), "{owners}: {why}");
    }
}

#[cfg(unix)]
#[test]
fn registry_values_are_read_by_name_glob_in_number_order_and_unnamed_copies_are_skipped() {
    let args = |values: &[(&str, &str)]| {
        let mut host = Mem::default()
            .reg("N", "one", text("I1"))
            .reg("N", "two", text(""))
            .reg("N", "other", Reg::Number(3));
        host.keys
            .entry("N".into())
            .or_default()
            .insert(String::new(), text("UNNAMED"));
        for (name, value) in values {
            host = host.reg(r"P\I1", name, text(value));
        }
        host.key(r"P\I1")
    };
    let body = r"copies: { registry_values: N }
config: [{ registry_key: 'P\{copy}' }]
logs:
  - part: e
    each: { registry_matching: 'A[0-9]*', strip_prefix: ['-e'] }
    rules:
      - { match: '?:*', file: '{value}' }
      - { skip: 'is not -e' }";
    let cases: [(&[(&str, &str)], Want<'_>); 5] = [
        (
            &[
                ("A10", r"-eC:\ten"),
                ("A2", r"-eC:\two"),
                ("a1", r"-dC:\data"),
            ],
            Ok(&[r"one/e C:\two,C:\ten"]),
        ),
        (&[("A0", "-e"), ("A1", "-T1117")], Err(&["is not -e"])),
        (
            &[("AX", r"-eC:\x"), ("B1", r"-eC:\y")],
            Err(&["names no log"]),
        ),
        (&[("a3", r"-eC:\lower")], Ok(&[r"one/e C:\lower"])),
        (&[], Err(&["names no log"])),
    ];
    for (values, want) in cases {
        check(
            &format!("{values:?}"),
            run_windows(body, &args(values)),
            want,
        );
    }
}

#[cfg(unix)]
#[test]
fn a_config_that_is_closed_to_the_agent_leaves_the_defaults_and_is_told_of() {
    let mut host = Mem::default().file("/there", "");
    for (is_shut, told) in [
        (false, None),
        (
            true,
            Some("config /shut/c: closed: what it sets is not known"),
        ),
    ] {
        host.is_shut = is_shut;
        for format in ["xml", "json", "yaml"] {
            let body = format!(
                "os: linux
installed: [file: /there]
config: [{{ optional_file: /shut/c }}]
format: {format}
values: {{ dir: {{ setting: dir, default: /def }} }}
logs: [{{ part: p, file: '{{dir}}/*.log' }}]"
            );
            let service = service(&body, &host, &Handlers::new()).unwrap();
            let copy = service.installed().unwrap().remove(0);
            let config = service.config_of(&copy).unwrap();
            let logs = service.logs_from(&copy, &config).unwrap();
            let SourceSection::File(file) = &logs.sources[0].section else {
                panic!("not a file source")
            };
            assert_eq!(file.paths, ["/def/*.log"], "{format}");
            assert_eq!(logs.refused, Vec::from_iter(told), "{format}");
        }
    }
    for (lookup, why) in [
        ("file: /shut/c", "/shut/c: closed: set"),
        (
            "unit_arg: { unit: a.service, flag: -c }",
            "unit a.service names /shut/c: closed",
        ),
    ] {
        let host = host
            .clone()
            .unit("a.service", "[Service]\nExecStart=/a -c /shut/c\n");
        let body = format!("os: linux\ninstalled: [file: /there]\nconfig: [{{ {lookup} }}]\n{LOG}");
        let service = service(&body, &host, &Handlers::new()).unwrap();
        let copy = service.installed().unwrap().remove(0);
        let told = service.config_of(&copy).unwrap_err();
        assert!(told.contains(why), "{told}");
    }
}

#[cfg(unix)]
#[test]
fn an_xml_config_is_read_by_element_name_and_an_absent_optional_file_leaves_the_defaults() {
    let body = r"installed: [{ service: S }]
config: [{ optional_file: '%ROOT%\c.xml' }]
format: xml
values: { dir: { setting: Log_File_Directory, default: 'C:\def', expand_env: true } }
logs: [{ part: p, file: '{dir}\IN*.log' }]";
    let host = |xml: Option<&str>| {
        let host = Mem::default()
            .key(r"SYSTEM\CurrentControlSet\Services\S")
            .var("ROOT", "C:");
        match xml {
            Some(xml) => host.file(r"C:\c.xml", xml),
            None => host,
        }
    };
    let cases: [(Option<&str>, Want<'_>); 10] = [
        (
            Some(r#"<R><Log_File_Directory value="E:\a"/></R>"#),
            Ok(&[r"-/p E:\a\IN*.log"]),
        ),
        (
            Some(r"<R><Log_File_Directory>E:\b</Log_File_Directory></R>"),
            Ok(&[r"-/p E:\b\IN*.log"]),
        ),
        (
            Some(r#"<R><P name="Log File Directory"><Value>E:\c</Value></P></R>"#),
            Ok(&[r"-/p E:\c\IN*.log"]),
        ),
        (
            Some("\u{feff}<R><LOG_FILE_DIRECTORY Value=\"%ROOT%\\d\"/></R>"),
            Ok(&[r"-/p C:\d\IN*.log"]),
        ),
        (
            Some(r"<R><Log_File_Directory> </Log_File_Directory></R>"),
            Ok(&[r"-/p C:\def\IN*.log"]),
        ),
        (
            Some("<R><Other>E:\\e</Other></R>"),
            Ok(&[r"-/p C:\def\IN*.log"]),
        ),
        (None, Ok(&[r"-/p C:\def\IN*.log"])),
        (Some("<R>"), Err(&["is not valid XML"])),
        (
            Some(r#"<R><Log_File_Directory value="%NOPE%\x"/></R>"#),
            Err(&["%NOPE% is not set"]),
        ),
        (Some(""), Err(&["is not valid XML"])),
    ];
    for (xml, want) in cases {
        check(&format!("{xml:?}"), run_windows(body, &host(xml)), want);
    }
}

#[cfg(unix)]
#[test]
fn a_registry_path_loses_its_trailing_separators_and_suffix() {
    let cases = [
        (r"C:\Ex", &[][..], r"C:\Ex"),
        (r"C:\Ex\", &[][..], r"C:\Ex"),
        (r"C:\Ex\bin", &[r"\bin"][..], r"C:\Ex"),
        (r"C:\Ex\BIN\", &[r"\bin"][..], r"C:\Ex"),
        (r"C:\Ex\binary", &[r"\bin"][..], r"C:\Ex\binary"),
        (r"C:\", &[][..], r"C:\"),
        (r"C:\Ex\bin", &[r"\sbin", r"\bin"][..], r"C:\Ex"),
    ];
    for (raw, suffixes, want) in cases {
        let listed: Vec<String> = suffixes.iter().map(|s| format!("'{s}'")).collect();
        let body = format!(
            "os: windows\ninstalled: [{{ registry_value: {{ key: K, name: P }} }}]\n\
             config: [{{ registry: {{ key: K, name: P, strip_suffix: [{}] }} }}]\n{LOG}",
            listed.join(", ")
        );
        let host = Mem::default().reg("K", "P", text(raw)).file(want, "");
        let got = service(&body, &host, &Handlers::new()).and_then(|s| {
            let copy = s.installed()?.remove(0);
            s.config_of(&copy).map(|p| p.display().to_string())
        });
        assert_eq!(got, Ok(want.to_owned()), "{raw} {suffixes:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_log_is_read_only_where_its_template_names_a_folder_this_host_has() {
    let body = r"installed: [{ registry_key: K }]
config: [{ registry: { key: K, name: P } }]
values:
  a: { path: '{config}\A' }
  b: { path: '{config}\B' }
logs:
  - { part: a, when: [{ value: a, is: existing }], file: '{a}\a*.log', encoding: utf-16le }
  - { part: b, when: [{ value: b, is: existing }], file: '{b}\b*.log' }";
    let host = |folders: &[&str]| {
        folders.iter().fold(
            Mem::default()
                .key("K")
                .reg("K", "P", text(r"C:\Ex"))
                .file(r"C:\Ex", ""),
            |host, folder| host.file(folder, ""),
        )
    };
    let cases: [(&[&str], Want<'_>); 4] = [
        (&[r"C:\Ex\A"], Ok(&[r"-/a C:\Ex\A\a*.log"])),
        (
            &[r"C:\Ex\B", r"C:\Ex\A"],
            Ok(&[r"-/a C:\Ex\A\a*.log", r"-/b C:\Ex\B\b*.log"]),
        ),
        (&[r"C:\Ex\B"], Ok(&[r"-/b C:\Ex\B\b*.log"])),
        (
            &[],
            Err(&[r"C:\Ex\A does not exist", r"C:\Ex\B does not exist"]),
        ),
    ];
    for (folders, want) in cases {
        check(
            &format!("{folders:?}"),
            run_windows(body, &host(folders)),
            want,
        );
    }
    let service = service(
        &format!("os: windows\n{body}"),
        &host(&[r"C:\Ex\A"]),
        &Handlers::new(),
    )
    .unwrap();
    let copy = service.installed().unwrap().remove(0);
    let config = service.config_of(&copy).unwrap();
    let logs = service.logs_from(&copy, &config).unwrap().sources;
    let SourceSection::File(file) = &logs[0].section else {
        panic!("a file log")
    };
    assert_eq!(file.encoding, crate::config::EncodingSection::Utf16Le);
}

#[test]
fn every_built_in_parses_names_its_file_and_is_compiled_in() {
    let catalogue = Catalogue::built_in().unwrap();
    let probe: Arc<dyn Probe> = Arc::new(Mem::default());
    let held = ["bind", "iis", "postgresql"];
    let handlers: Handlers = held
        .into_iter()
        .map(|name| (name, Arc::new(Fixed) as Arc<dyn Handler>))
        .collect();
    for os in ["linux", "windows"] {
        let services = catalogue.services(os, &probe, &handlers);
        assert!(
            services.is_ok(),
            "{os}: a built-in names a handler the OS crates do not hold: {held:?}"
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
    for id in crate::checks::Shared::built_in().unwrap().services.keys() {
        let defined = catalogue.entry_on(id, "linux").is_some();
        assert!(
            defined,
            "the TLS check reads `{id}`, which no definition finds"
        );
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
    assert_eq!(catalogue.entries().len(), BUILT_IN.len());
    for os in ["linux", "windows"] {
        let docker = catalogue.entry_on("docker", os).unwrap();
        assert_eq!(docker.os, os);
    }
    let here = std::env::consts::OS;
    let want = if here == "windows" { here } else { "linux" };
    assert_eq!(catalogue.entry("docker").unwrap().os, want);
}
