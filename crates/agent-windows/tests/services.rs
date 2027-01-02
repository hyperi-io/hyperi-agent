// Project:   hyperi-agent
// File:      crates/agent-windows/tests/services.rs
// Purpose:   The Windows catalogue services against a host held in memory
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Windows catalogue services against a host held in memory: the registry, environment
//! and files each service reads are set up per test, so the three discovery steps run on any
//! OS. A service a definition describes is found through the catalogue, and the rest directly.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::{Catalogue, Unread};
use agent_core::config::{
    DateOrderSection, DiscoverSection, EncodingSection, FilterSection, FormatSection,
    ServiceOverride, ServiceSelection, SourceSection,
};
use agent_core::discover::{Installed, LogSource, Service, discover};
use agent_core::filter::RecordFilter;
use agent_core::record::Record;
use agent_windows::services::{Machine, catalogue, iis};
use serde_json::json;

const APPLICATION_HOST: &str = include_str!("fixtures/applicationHost.config");
const IAS: &str = include_str!("fixtures/ias.xml");

const INET_STP: &str = r"SOFTWARE\Microsoft\InetStp";
const HTTP: &str = r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters";
const SQL: &str = r"SOFTWARE\Microsoft\Microsoft SQL Server";
const DHCP_PARAMS: &str = r"SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters";
const EXCHANGE_SETUP: &str = r"SOFTWARE\Microsoft\ExchangeServer\v15\Setup";

#[derive(Debug, Clone)]
enum Value {
    Text(String),
    Number(u32),
}

/// A host in memory. Keys, value names and paths match without regard to case, as on Windows.
#[derive(Default)]
struct Host {
    keys: BTreeMap<String, BTreeMap<String, (String, Value)>>,
    files: BTreeMap<String, String>,
    folders: BTreeSet<String>,
    vars: BTreeMap<String, String>,
}

impl Host {
    fn new() -> Self {
        let mut host = Self::default();
        host.vars.insert("systemdrive".into(), "C:".into());
        host.vars.insert("systemroot".into(), r"C:\Windows".into());
        host.vars.insert("windir".into(), r"C:\Windows".into());
        host.vars
            .insert("programdata".into(), r"C:\ProgramData".into());
        host
    }

    fn key(mut self, key: &str) -> Self {
        self.keys.entry(key.to_lowercase()).or_default();
        self
    }

    fn text(mut self, key: &str, name: &str, value: &str) -> Self {
        self.keys.entry(key.to_lowercase()).or_default().insert(
            name.to_lowercase(),
            (name.into(), Value::Text(value.into())),
        );
        self
    }

    fn number(mut self, key: &str, name: &str, value: u32) -> Self {
        self.keys
            .entry(key.to_lowercase())
            .or_default()
            .insert(name.to_lowercase(), (name.into(), Value::Number(value)));
        self
    }

    fn file(mut self, path: &str, text: &str) -> Self {
        self.files.insert(path.to_lowercase(), text.into());
        self
    }

    fn folder(mut self, path: &str) -> Self {
        self.folders.insert(path.to_lowercase());
        self
    }

    fn machine(self) -> Arc<dyn Machine> {
        Arc::new(self)
    }
}

/// What each role on `host` is set not to write, for a source that reads `query` of `channel`.
fn role_gaps(host: &Host, (channel, query): (&str, &str)) -> Vec<String> {
    let source =
        json!({ "type": "windows_event_log", "name": "w", "channel": channel, "query": query });
    let section: SourceSection = serde_json::from_value(source).unwrap();
    agent_windows::roles::gaps(host, &[&section])
}

#[test]
fn a_role_set_not_to_write_what_is_read_of_it_is_named() {
    const CA: &str = r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration";
    const LOG: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-IIS-Configuration/Operational";
    let issued = ("Security", "*[System[(EventID=4886 or EventID=4887)]]");
    let logins = ("Application", "*[System[(EventID=18456)]]");
    let payroll = ("Application", "*[System[Provider[@Name='MSSQL$PAYROLL']]]");
    let default = ("Application", "*[System[Provider[@Name='MSSQLSERVER']]]");
    let settings = (
        "Application",
        "*[System[Provider[@Name='MSSQL$PAYROLL'] and (EventID=15457)]]",
    );
    let changes = ("Microsoft-IIS-Configuration/Operational", "*");
    let named = || Host::new().text(CA, "Active", "Site CA");
    let ca = || named().key(&format!(r"{CA}\Site CA"));
    let filter = |value| ca().number(&format!(r"{CA}\Site CA"), "AuditFilter", value);
    let instance = |name: &str| {
        let instances = format!(r"{SQL}\Instance Names\SQL");
        Host::new().text(&instances, name, &format!("MSSQL16.{name}"))
    };
    let set = |name: &str, value| {
        let server = format!(r"{SQL}\MSSQL16.{name}\MSSQLServer");
        instance(name).number(&server, "AuditLevel", value)
    };
    let level = |value| set("PAYROLL", value);
    // (the host, what is read, what is said of it)
    for (host, read, want) in [
        (ca(), issued, Some("writes none of its audit events")),
        (named(), issued, None),
        (filter(0), issued, Some("writes none of its audit events")),
        (filter(4), issued, Some("some (AuditFilter is 4)")),
        (filter(127), issued, None),
        (filter(255), issued, None),
        (
            Host::new().text(CA, "Active", "").key(&format!(r"{CA}\")),
            issued,
            None,
        ),
        (ca(), ("Security", "*[System[(EventID=4624)]]"), None),
        (ca(), logins, None),
        (Host::new(), issued, None),
        (level(0), logins, Some("PAYROLL writes no failed login")),
        (level(1), logins, Some("PAYROLL writes no failed login")),
        (level(1), payroll, Some("PAYROLL writes no failed login")),
        (level(1), default, None),
        (
            set("MSSQLSERVER", 1),
            default,
            Some("MSSQLSERVER writes no failed login"),
        ),
        (level(1), settings, None),
        (level(2), logins, None),
        (level(3), logins, None),
        (instance("PAYROLL"), logins, None),
        (
            Host::new().key(LOG),
            changes,
            Some("configuration log is off"),
        ),
        (Host::new().key(LOG), logins, None),
        (Host::new().number(LOG, "Enabled", 1), changes, None),
        (Host::new(), changes, None),
    ] {
        let got = role_gaps(&host, read);
        assert_eq!(got.len(), usize::from(want.is_some()), "{want:?}: {got:?}");
        assert!(
            want.is_none_or(|want| got[0].contains(want)),
            "{want:?}: {got:?}"
        );
    }
}

/// Why the host has none of `service`, which has to be certain.
fn not_there(service: &Arc<dyn Service>) -> String {
    let none = service.installed().unwrap_err();
    assert!(none.is_sure, "{none:?}");
    none.why
}

impl Machine for Host {
    fn key_exists(&self, key: &str) -> bool {
        self.keys.contains_key(&key.to_lowercase())
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        match &self
            .keys
            .get(&key.to_lowercase())?
            .get(&name.to_lowercase())?
            .1
        {
            Value::Text(text) => Some(text.clone()),
            Value::Number(_) => None,
        }
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        match &self
            .keys
            .get(&key.to_lowercase())?
            .get(&name.to_lowercase())?
            .1
        {
            Value::Number(number) => Some(*number),
            Value::Text(_) => None,
        }
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        Some(
            self.keys
                .get(&key.to_lowercase())?
                .values()
                .filter_map(|(name, value)| match value {
                    Value::Text(text) => Some((name.clone(), text.clone())),
                    Value::Number(_) => None,
                })
                .collect(),
        )
    }

    fn var(&self, name: &str) -> Option<String> {
        self.vars.get(&name.to_lowercase()).cloned()
    }

    fn exists(&self, path: &Path) -> bool {
        let path = path.to_string_lossy().to_lowercase();
        self.files.contains_key(&path) || self.folders.contains(&path)
    }

    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        self.files
            .get(&path.to_string_lossy().to_lowercase())
            .cloned()
            .ok_or_else(|| Unread::Failed(format!("{} cannot be read", path.display())))
    }

    fn list_dir(&self, _path: &Path) -> Result<Vec<String>, String> {
        Err("no folder is listed".into())
    }

    fn trust_folder(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }
}

fn built_in() -> Catalogue {
    Catalogue::built_in().unwrap()
}

/// Every built-in Windows service, as `machine` has it.
fn all(machine: &Arc<dyn Machine>) -> Vec<Arc<dyn Service>> {
    catalogue(&built_in(), machine).unwrap()
}

/// The service `id`, which a definition describes.
fn defined(id: &str, machine: &Arc<dyn Machine>) -> Arc<dyn Service> {
    all(machine).into_iter().find(|s| s.id() == id).unwrap()
}

/// DHCP Server.
fn dhcp(machine: &Arc<dyn Machine>) -> Arc<dyn Service> {
    defined("dhcp-server", machine)
}

/// Runs the three steps by hand, returning the first step's error.
fn resolve(service: &dyn Service) -> Result<Vec<(Installed, PathBuf, Vec<LogSource>)>, String> {
    let mut found = Vec::new();
    for copy in service.installed()? {
        let config = service.config_of(&copy)?;
        let logs = service.logs_from(&copy, &config)?.sources;
        for log in logs
            .iter()
            .filter(|log| log.section.kind() != "windows_event_log")
        {
            let dataset = agent_core::tags::service(service.id(), &log.part);
            assert!(
                dataset.is_some(),
                "{} {} has no dataset",
                service.id(),
                log.part
            );
        }
        found.push((copy, config, logs));
    }
    Ok(found)
}

fn files_of(log: &LogSource) -> &agent_core::config::FileSection {
    match &log.section {
        SourceSection::File(file) => file,
        other => {
            panic!("{} is a {} source", log.part, other.kind())
        }
    }
}

fn parts(logs: &[LogSource]) -> Vec<&str> {
    logs.iter().map(|log| log.part.as_str()).collect()
}

fn env(name: &str) -> Option<String> {
    (name.eq_ignore_ascii_case("SystemDrive")).then(|| "C:".to_owned())
}

fn iis_host() -> Host {
    Host::new()
        .text(INET_STP, "InstallPath", r"%windir%\system32\inetsrv")
        .folder(r"C:\Windows\system32\inetsrv")
        .file(
            r"C:\Windows\system32\inetsrv\config\applicationHost.config",
            APPLICATION_HOST,
        )
}

#[test]
fn the_catalogue_has_every_windows_entry_in_order() {
    let services = all(&Host::new().machine());
    let ids: Vec<&str> = services.iter().map(|s| s.id()).collect();
    let catalogue = built_in();
    let want: Vec<&str> = catalogue
        .entries()
        .iter()
        .filter(|entry| entry.os == "windows")
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(ids, want);
    assert_eq!(ids.len(), 9);
}

#[test]
fn iis_reads_each_sites_log_directory_from_application_host_config() {
    let logs = iis::logs_from_application_host(APPLICATION_HOST, &env)
        .unwrap()
        .sources;
    let got: Vec<(&str, Vec<&str>)> = logs
        .iter()
        .map(|log| {
            (
                log.part.as_str(),
                files_of(log).paths.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "w3c",
                vec![
                    r"C:\inetpub\logs\LogFiles\W3SVC*\ex*.log",
                    r"C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log",
                    r"D:\weblogs [[]new[]]\W3SVC2\ex*.log",
                    r"D:\weblogs [[]new[]]\W3SVC2\u_ex*.log",
                ]
            ),
            (
                "ncsa",
                vec![
                    r"C:\inetpub\logs\LogFiles\W3SVC*\nc*.log",
                    r"C:\inetpub\logs\LogFiles\W3SVC*\u_nc*.log",
                ]
            ),
        ]
    );
    assert_eq!(files_of(&logs[0]).format, FormatSection::W3c);
    assert_eq!(files_of(&logs[1]).format, FormatSection::Plain);
}

#[test]
fn iis_application_host_config_cases() {
    type Patterns = Result<[&'static str; 2], &'static str>;

    let wrap = |body: &str| {
        format!(
            "<configuration><system.applicationHost>{body}</system.applicationHost></configuration>"
        )
    };
    let cases: [(&str, String, Patterns); 10] = [
        (
            "central w3c",
            wrap(
                r#"<log centralLogFileMode="CentralW3C"><centralW3CLogFile enabled="true" directory="%SystemDrive%\central" /></log>"#,
            ),
            Ok([r"C:\central\W3SVC\ex*.log", r"C:\central\W3SVC\u_ex*.log"]),
        ),
        (
            "central binary",
            wrap(r#"<log centralLogFileMode="CentralBinary" />"#),
            Err("CentralBinary"),
        ),
        (
            "central w3c off",
            wrap(
                r#"<log centralLogFileMode="CentralW3C"><centralW3CLogFile enabled="false" directory="D:\c" /></log>"#,
            ),
            Err("centralW3CLogFile is disabled"),
        ),
        (
            "etw only",
            wrap(
                r#"<sites><siteDefaults><logFile directory="D:\l" logTargetW3C="ETW" /></siteDefaults></sites>"#,
            ),
            Err("writes W3C logs to ETW"),
        ),
        (
            "file and etw",
            wrap(
                r#"<sites><siteDefaults><logFile directory="D:\l" logTargetW3C="File,ETW" /></siteDefaults></sites>"#,
            ),
            Ok([r"D:\l\W3SVC*\ex*.log", r"D:\l\W3SVC*\u_ex*.log"]),
        ),
        (
            "custom format",
            wrap(
                r#"<sites><siteDefaults><logFile logFormat="Custom" directory="D:\l" /></siteDefaults></sites>"#,
            ),
            Err("Custom format"),
        ),
        (
            "no directory anywhere",
            wrap(r#"<sites><siteDefaults><logFile logFormat="W3C" /></siteDefaults></sites>"#),
            Ok([
                r"C:\inetpub\logs\LogFiles\W3SVC*\ex*.log",
                r"C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log",
            ]),
        ),
        (
            "white space around the default directory",
            wrap(r#"<sites><siteDefaults><logFile directory=" D:\l " /></siteDefaults></sites>"#),
            Ok([r"D:\l\W3SVC*\ex*.log", r"D:\l\W3SVC*\u_ex*.log"]),
        ),
        (
            "relative directory",
            wrap(r#"<sites><siteDefaults><logFile directory="logs" /></siteDefaults></sites>"#),
            Err("`logs` is not an absolute path"),
        ),
        (
            "unknown variable",
            wrap(r#"<sites><siteDefaults><logFile directory="%Nope%\l" /></siteDefaults></sites>"#),
            Err("%Nope% is not set"),
        ),
    ];
    for (label, xml, want) in cases {
        let got = iis::logs_from_application_host(&xml, &env);
        match want {
            Ok(patterns) => {
                let logs = got.unwrap_or_else(|why| panic!("{label}: {why}"));
                assert_eq!(files_of(&logs.sources[0]).paths, patterns, "{label}");
                assert!(logs.refused.is_empty(), "{label}: {:?}", logs.refused);
            }
            Err(needle) => {
                let why = got.err().unwrap_or_else(|| panic!("{label}: found logs"));
                assert!(why.contains(needle), "{label}: {why}");
            }
        }
    }
    let some = wrap(
        r#"<sites><siteDefaults><logFile directory="logs" /></siteDefaults>
        <site name="good" id="1"><logFile directory="D:\l" /></site>
        <site name="off" id="2"><logFile enabled="false" /></site>
        <site name="etw" id="3"><logFile directory="D:\l" logTargetW3C="ETW" /></site>
        <site name="defaults" id="4" /></sites>"#,
    );
    let logs = iis::logs_from_application_host(&some, &env).unwrap();
    assert_eq!(files_of(&logs.sources[0]).paths.len(), 2);
    assert_eq!(
        logs.refused,
        [
            "site etw writes W3C logs to ETW, not to files",
            "site defaults: `logs` is not an absolute path",
        ]
    );

    let why = iis::logs_from_application_host("<configuration/>", &env).unwrap_err();
    assert!(why.contains("system.applicationHost"), "{why}");
    let why = iis::logs_from_application_host("<a>", &env).unwrap_err();
    assert!(why.contains("not valid XML"), "{why}");
}

#[test]
fn iis_is_found_from_its_install_key_and_adds_the_http_sys_error_log() {
    let service = defined("iis", &iis_host().machine());
    let found = resolve(service.as_ref()).unwrap();
    let (copy, config, logs) = &found[0];
    assert!(copy.detail.contains(INET_STP), "{}", copy.detail);
    assert_eq!(config.to_str(), Some(r"C:\Windows\system32\inetsrv"));
    assert_eq!(parts(logs), ["w3c", "ncsa", "httperr"]);
    assert_eq!(
        files_of(&logs[2]).paths,
        [r"C:\Windows\System32\LogFiles\HTTPERR\httperr*.log"]
    );

    let moved = defined(
        "iis",
        &iis_host()
            .text(HTTP, "ErrorLoggingDir", r"E:\http")
            .machine(),
    );
    let logs = resolve(moved.as_ref()).unwrap().remove(0).2;
    assert_eq!(files_of(&logs[2]).paths, [r"E:\http\HTTPERR\httperr*.log"]);

    let relative = defined(
        "iis",
        &iis_host().text(HTTP, "ErrorLoggingDir", "http").machine(),
    );
    let logs = resolve(relative.as_ref()).unwrap().remove(0).2;
    assert_eq!(parts(&logs), ["w3c", "ncsa"]);

    let off = defined(
        "iis",
        &iis_host().number(HTTP, "EnableErrorLogging", 0).machine(),
    );
    assert_eq!(
        parts(&resolve(off.as_ref()).unwrap().remove(0).2),
        ["w3c", "ncsa"]
    );
}

#[test]
fn iis_skip_reasons_name_the_step_that_failed() {
    let none = defined("iis", &Host::new().machine());
    assert!(not_there(&none).contains(INET_STP));

    let no_path = defined("iis", &Host::new().key(INET_STP).machine());
    assert!(not_there(&no_path).contains("InstallPath"));

    let no_config = defined(
        "iis",
        &Host::new()
            .text(INET_STP, "InstallPath", r"D:\inetsrv")
            .folder(r"D:\inetsrv")
            .machine(),
    );
    let copy = no_config.installed().unwrap().remove(0);
    let config = no_config.config_of(&copy).unwrap();
    let logs = no_config.logs_from(&copy, &config).unwrap();
    assert_eq!(parts(&logs.sources), ["httperr"]);
    assert!(
        logs.refused[0].starts_with(r"D:\inetsrv\config\applicationHost.config: "),
        "{:?}",
        logs.refused
    );

    let gone = defined(
        "iis",
        &Host::new()
            .text(INET_STP, "InstallPath", "inetsrv")
            .machine(),
    );
    let why = resolve(gone.as_ref()).unwrap_err();
    assert!(why.contains("inetsrv, which does not exist"), "{why}");
}

#[test]
fn sql_server_every_instance_gets_its_errorlog_from_its_startup_parameters() {
    let host = Host::new()
        .text(&format!(r"{SQL}\Instance Names\SQL"), "", "MSSQL16.UNNAMED")
        .text(
            &format!(r"{SQL}\Instance Names\SQL"),
            "MSSQLSERVER",
            "MSSQL16.MSSQLSERVER",
        )
        .text(
            &format!(r"{SQL}\Instance Names\SQL"),
            "SQLEXPRESS",
            "MSSQL16.SQLEXPRESS",
        )
        .text(
            &format!(r"{SQL}\MSSQL16.MSSQLSERVER\MSSQLServer\Parameters"),
            "SQLArg0",
            r"-dC:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\DATA\master.mdb",
        )
        .text(
            &format!(r"{SQL}\MSSQL16.MSSQLSERVER\MSSQLServer\Parameters"),
            "SQLArg1",
            r"-eC:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Log\ERRORLOG",
        )
        .text(
            &format!(r"{SQL}\MSSQL16.SQLEXPRESS\MSSQLServer\Parameters"),
            "SQLArg1",
            r"-eE:\sqlexpress\ERRORLOG",
        );
    let found = resolve(defined("mssql", &host.machine()).as_ref()).unwrap();
    let got: Vec<(Option<&str>, &str, &str)> = found
        .iter()
        .map(|(copy, _, logs)| {
            (
                copy.instance.as_deref(),
                logs[0].part.as_str(),
                files_of(&logs[0]).paths[0].as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                Some("MSSQLSERVER"),
                "errorlog",
                r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Log\ERRORLOG"
            ),
            (Some("SQLEXPRESS"), "errorlog", r"E:\sqlexpress\ERRORLOG"),
        ]
    );
    for (_, _, logs) in &found {
        assert_eq!(files_of(&logs[0]).encoding, EncodingSection::Utf16Le);
    }
}

#[test]
fn sql_server_startup_argument_cases() {
    type Args<'a> = &'a [(&'a str, &'a str)];
    let cases: [(Args<'_>, &[&str]); 8] = [
        (
            &[
                ("SQLArg0", "-dC:\\m.mdf"),
                ("SQLArg1", r"-eD:\log\ERRORLOG"),
                ("SQLArg2", "-lC:\\m.ldf"),
            ],
            &[r"D:\log\ERRORLOG"],
        ),
        (
            &[("SQLArg10", r"-eD:\ten"), ("SQLArg2", r"-eD:\two")],
            &[r"D:\two", r"D:\ten"],
        ),
        (&[("sqlarg1", r"-eD:\lower")], &[r"D:\lower"]),
        (
            &[("SQLArg1", r"-e%SystemRoot%\sql\ERRORLOG")],
            &[r"C:\Windows\sql\ERRORLOG"],
        ),
        (
            &[("SQLArg1", r"-e\\server\share\ERRORLOG")],
            &[r"\\server\share\ERRORLOG"],
        ),
        (&[("SQLArg0", "-dC:\\m.mdf"), ("SQLArg1", "-T1117")], &[]),
        (&[("SQLArg0", "-e")], &[]),
        (&[("Other", r"-eD:\x"), ("SQLArgX", r"-eD:\y")], &[]),
    ];
    let names = format!(r"{SQL}\Instance Names\SQL");
    let params = format!(r"{SQL}\MSSQL16.MSSQLSERVER\MSSQLServer\Parameters");
    for (values, want) in cases {
        let host = values.iter().fold(
            Host::new()
                .text(&names, "MSSQLSERVER", "MSSQL16.MSSQLSERVER")
                .key(&params),
            |host, (name, value)| host.text(&params, name, value),
        );
        let got = resolve(defined("mssql", &host.machine()).as_ref())
            .ok()
            .map(|mut found| found.remove(0).2)
            .map(|logs| files_of(&logs[0]).paths.clone());
        let want = (!want.is_empty()).then(|| want.iter().map(|p| (*p).to_owned()).collect());
        assert_eq!(got, want, "{values:?}");
    }
}

#[test]
fn sql_server_skip_reasons_name_the_step_that_failed() {
    let none = defined("mssql", &Host::new().machine());
    assert!(not_there(&none).contains("Instance Names"));

    let names = format!(r"{SQL}\Instance Names\SQL");
    let no_params = defined(
        "mssql",
        &Host::new()
            .text(&names, "MSSQLSERVER", "MSSQL16.MSSQLSERVER")
            .machine(),
    );
    let copy = no_params.installed().unwrap().remove(0);
    assert!(
        no_params
            .config_of(&copy)
            .unwrap_err()
            .contains(r"MSSQL16.MSSQLSERVER\MSSQLServer\Parameters is absent")
    );

    let params = format!(r"{SQL}\MSSQL16.MSSQLSERVER\MSSQLServer\Parameters");
    let missing_e = defined(
        "mssql",
        &Host::new()
            .text(&names, "MSSQLSERVER", "MSSQL16.MSSQLSERVER")
            .text(&params, "SQLArg0", "-dC:\\m.mdf")
            .machine(),
    );
    let copy = missing_e.installed().unwrap().remove(0);
    let config = missing_e.config_of(&copy).unwrap();
    assert!(
        missing_e
            .logs_from(&copy, &config)
            .unwrap_err()
            .why
            .contains("is not -e<path>")
    );
    let why = missing_e
        .logs_from(&copy, Path::new(r"C:\sql.conf"))
        .unwrap_err()
        .why;
    assert!(why.contains("discover.overrides.mssql.paths"), "{why}");
}

#[test]
fn dhcp_audit_log_follows_the_registry_path_or_the_default() {
    let base = || {
        Host::new()
            .key(r"SYSTEM\CurrentControlSet\Services\DHCPServer")
            .key(DHCP_PARAMS)
    };
    let cases = [
        (
            "default",
            base(),
            Ok(vec![
                r"C:\Windows\System32\dhcp\DhcpSrvLog-*.log",
                r"C:\Windows\System32\dhcp\DhcpV6SrvLog-*.log",
            ]),
        ),
        (
            "left blank",
            base().text(DHCP_PARAMS, "DhcpLogFilePath", ""),
            Ok(vec![
                r"C:\Windows\System32\dhcp\DhcpSrvLog-*.log",
                r"C:\Windows\System32\dhcp\DhcpV6SrvLog-*.log",
            ]),
        ),
        (
            "moved",
            base().text(DHCP_PARAMS, "DhcpLogFilePath", r"E:\dhcp audit\"),
            Ok(vec![
                r"E:\dhcp audit\DhcpSrvLog-*.log",
                r"E:\dhcp audit\DhcpV6SrvLog-*.log",
            ]),
        ),
        (
            "moved with a variable",
            base().text(DHCP_PARAMS, "DhcpLogFilePath", r"%SystemDrive%\dhcp"),
            Ok(vec![
                r"C:\dhcp\DhcpSrvLog-*.log",
                r"C:\dhcp\DhcpV6SrvLog-*.log",
            ]),
        ),
        (
            "flag on",
            base().number(DHCP_PARAMS, "ActivityLogFlag", 1),
            Ok(vec![
                r"C:\Windows\System32\dhcp\DhcpSrvLog-*.log",
                r"C:\Windows\System32\dhcp\DhcpV6SrvLog-*.log",
            ]),
        ),
        (
            "audit off",
            base().number(DHCP_PARAMS, "ActivityLogFlag", 0),
            Err("ActivityLogFlag is 0"),
        ),
    ];
    for (label, host, want) in cases {
        let got = resolve(dhcp(&host.machine()).as_ref());
        match want {
            Ok(paths) => {
                let (_, config, logs) =
                    got.unwrap_or_else(|why| panic!("{label}: {why}")).remove(0);
                assert_eq!(
                    config.to_str(),
                    Some(format!(r"HKLM\{DHCP_PARAMS}").as_str()),
                    "{label}"
                );
                assert_eq!(files_of(&logs[0]).paths, paths, "{label}");
                assert_eq!(files_of(&logs[0]).include, [r"^\d+,"], "{label}");
            }
            Err(needle) => {
                let why = got.err().unwrap_or_else(|| panic!("{label}: found"));
                assert!(why.contains(needle), "{label}: {why}");
            }
        }
    }
    assert!(
        dhcp(&Host::new().machine())
            .installed()
            .unwrap_err()
            .why
            .contains("DHCPServer")
    );
    let no_params = dhcp(
        &Host::new()
            .key(r"SYSTEM\CurrentControlSet\Services\DHCPServer")
            .machine(),
    );
    assert!(
        resolve(no_params.as_ref())
            .unwrap_err()
            .contains("Parameters is absent")
    );
}

#[test]
fn nps_reads_the_accounting_folder_from_ias_xml_or_its_default() {
    let host = |xml: &str| {
        Host::new()
            .key(r"SYSTEM\CurrentControlSet\Services\IAS")
            .file(r"C:\Windows\System32\ias\ias.xml", xml)
    };
    let cases = [
        (IAS, r"D:\NPSLogs\IN*.log"),
        (
            r#"<Root><Log_File_Directory value="E:\a"/></Root>"#,
            r"E:\a\IN*.log",
        ),
        (
            r"<Root><Log_File_Directory>E:\b</Log_File_Directory></Root>",
            r"E:\b\IN*.log",
        ),
        (
            r#"<Root><Property name="Log File Directory"><Value>E:\c</Value></Property></Root>"#,
            r"E:\c\IN*.log",
        ),
        (
            r"<Root><Log_File_Directory>NPSLogFile</Log_File_Directory></Root>",
            r"C:\Windows\System32\NPSLogFile\IN*.log",
        ),
        (
            r"<Root><Log_File_Directory> </Log_File_Directory></Root>",
            r"C:\Windows\System32\LogFiles\IN*.log",
        ),
        ("<Root/>", r"C:\Windows\System32\LogFiles\IN*.log"),
        (
            r"<Root><Log_File_Directory>%SystemRoot%\nps</Log_File_Directory></Root>",
            r"C:\Windows\nps\IN*.log",
        ),
    ];
    for (xml, want) in cases {
        let service = defined("nps", &host(xml).machine());
        let logs = resolve(service.as_ref()).unwrap().remove(0).2;
        assert_eq!(parts(&logs), ["accounting"], "{xml}");
        assert_eq!(files_of(&logs[0]).paths, [want], "{xml}");
    }
    let broken = defined("nps", &host("<Root>").machine());
    let why = resolve(broken.as_ref()).unwrap_err();
    assert!(why.contains("is not valid XML"), "{why}");
    let absent = defined("nps", &Host::new().machine());
    assert!(not_there(&absent).contains("IAS"));
}

#[test]
fn nps_without_ias_xml_logs_to_its_default_folder() {
    let fresh = Host::new().key(r"SYSTEM\CurrentControlSet\Services\IAS");
    let service = defined("nps", &fresh.machine());
    let (copy, config, logs) = resolve(service.as_ref()).unwrap().remove(0);
    assert_eq!(config.to_str(), Some(r"C:\Windows\System32\ias\ias.xml"));
    let refused = service.logs_from(&copy, &config).unwrap().refused;
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(parts(&logs), ["accounting"]);
    assert_eq!(
        files_of(&logs[0]).paths,
        [r"C:\Windows\System32\LogFiles\IN*.log"]
    );
}

#[test]
fn exchange_reads_its_install_folder_and_keeps_the_log_folders_that_exist() {
    let root = r"C:\Program Files\Microsoft\Exchange Server\V15";
    let tracking = format!(r"{root}\TransportRoles\Logs\MessageTracking");
    let receive = format!(r"{root}\TransportRoles\Logs\Hub\ProtocolLog\SmtpReceive");
    let base = |recorded: &str| {
        Host::new()
            .text(EXCHANGE_SETUP, "MsiInstallPath", recorded)
            .folder(root)
            .folder(&tracking)
            .folder(&receive)
    };
    for recorded in [root.to_owned(), format!(r"{root}\"), format!(r"{root}\bin")] {
        let found = resolve(defined("exchange", &base(&recorded).machine()).as_ref()).unwrap();
        let (_, config, logs) = &found[0];
        assert_eq!(config.to_str(), Some(root), "{recorded}");
        assert_eq!(
            parts(logs),
            ["messagetracking", "smtp-receive"],
            "{recorded}"
        );
        assert_eq!(
            files_of(&logs[0]).paths,
            [format!(r"{tracking}\MSGTRK*.LOG")]
        );
        assert_eq!(files_of(&logs[0]).exclude, ["^#"]);
        assert_eq!(files_of(&logs[1]).paths, [format!(r"{receive}\RECV*.LOG")]);
    }

    let logs = format!(r"{root}\TransportRoles\Logs");
    let whole = base(root)
        .folder(&format!(r"{logs}\Hub\Connectivity"))
        .folder(&format!(r"{logs}\Hub\ProtocolLog\SmtpSend"))
        .folder(&format!(r"{logs}\FrontEnd\ProtocolLog\SmtpReceive"));
    let found = resolve(defined("exchange", &whole.machine()).as_ref()).unwrap();
    let got: Vec<(&str, &str)> = found[0]
        .2
        .iter()
        .map(|log| (log.part.as_str(), files_of(log).paths[0].as_str()))
        .collect();
    let want = [
        ("messagetracking", r"MessageTracking\MSGTRK*.LOG"),
        ("connectivity", r"Hub\Connectivity\CONNECTLOG*.LOG"),
        ("smtp-receive", r"Hub\ProtocolLog\SmtpReceive\RECV*.LOG"),
        ("smtp-send", r"Hub\ProtocolLog\SmtpSend\SEND*.LOG"),
        (
            "frontend-receive",
            r"FrontEnd\ProtocolLog\SmtpReceive\RECV*.LOG",
        ),
    ]
    .map(|(part, file)| (part, format!(r"{logs}\{file}")));
    assert_eq!(
        got,
        want.each_ref().map(|(part, file)| (*part, file.as_str()))
    );

    let by_environment = Host::new()
        .text(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "ExchangeInstallPath",
            &format!(r"{root}\"),
        )
        .folder(root)
        .folder(&tracking);
    let found = resolve(defined("exchange", &by_environment.machine()).as_ref()).unwrap();
    assert!(
        found[0].0.detail.contains("ExchangeInstallPath"),
        "{}",
        found[0].0.detail
    );
    assert_eq!(parts(&found[0].2), ["messagetracking"]);
}

#[test]
fn exchange_skip_reasons_name_the_step_that_failed() {
    let none = defined("exchange", &Host::new().machine());
    assert!(not_there(&none).contains("MsiInstallPath"));

    let gone = defined(
        "exchange",
        &Host::new()
            .text(EXCHANGE_SETUP, "MsiInstallPath", r"D:\Exchange")
            .machine(),
    );
    assert!(
        resolve(gone.as_ref())
            .unwrap_err()
            .contains(r"D:\Exchange, which does not exist")
    );

    let no_logs = defined(
        "exchange",
        &Host::new()
            .text(EXCHANGE_SETUP, "MsiInstallPath", r"D:\Exchange")
            .folder(r"D:\Exchange")
            .machine(),
    );
    let why = resolve(no_logs.as_ref()).unwrap_err();
    assert!(
        why.contains(r"D:\Exchange\TransportRoles\Logs\MessageTracking does not exist"),
        "{why}"
    );
}

#[test]
fn ad_cs_and_ad_fs_read_event_channels() {
    let cs = Host::new()
        .key(r"SYSTEM\CurrentControlSet\Services\CertSvc")
        .key(r"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration");
    let adcs = defined("ad-cs", &cs.machine());
    let logs = resolve(adcs.as_ref()).unwrap().remove(0).2;
    let got: Vec<(&str, &str, bool)> = logs
        .iter()
        .map(|log| {
            let SourceSection::WindowsEventLog(section) = &log.section else {
                panic!("{} is not an Event Log source", log.part)
            };
            (
                log.part.as_str(),
                section.channel.as_deref().unwrap_or_default(),
                section
                    .query
                    .as_deref()
                    .unwrap_or_default()
                    .contains("Microsoft-Windows-CertificationAuthority"),
            )
        })
        .collect();
    // Security selections stay in the shared QueryList.
    assert_eq!(got, [("service", "Application", true)]);

    let unconfigured = Host::new().key(r"SYSTEM\CurrentControlSet\Services\CertSvc");
    let why = resolve(defined("ad-cs", &unconfigured.machine()).as_ref()).unwrap_err();
    assert!(why.contains(r"CertSvc\Configuration is absent"), "{why}");
    let absent = defined("ad-cs", &Host::new().machine());
    assert!(not_there(&absent).contains("CertSvc"));

    let fs = Host::new().key(r"SYSTEM\CurrentControlSet\Services\adfssrv");
    let logs = resolve(defined("ad-fs", &fs.machine()).as_ref())
        .unwrap()
        .remove(0)
        .2;
    let SourceSection::WindowsEventLog(admin) = &logs[0].section else {
        panic!("not Event Log")
    };
    assert_eq!(admin.channel.as_deref(), Some("AD FS/Admin"));
    assert_eq!(admin.optional_channels, ["AD FS/Admin"]);
    assert_eq!(logs.len(), 1, "no Security selection");
    let absent = defined("ad-fs", &Host::new().machine());
    assert!(not_there(&absent).contains("adfssrv"));
}

#[test]
fn docker_reads_its_events_and_the_containers_under_its_data_root() {
    const SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\docker";
    const RUN: &str = r"C:\Windows\system32\dockerd.exe --run-service --service-name docker";
    let default = r"C:\ProgramData\docker\containers\*\*-json.log";
    let moved = r"D:\docker\containers\*\*-json.log";
    let flagged = format!(r"{RUN} --data-root E:\docker");
    let own_config = format!(r"{RUN} --config-file E:\daemon.json");
    let quoted = format!(r#"{RUN} "--data-root=E:\Docker Data""#);
    let own_driver = format!(r"{RUN} --log-driver etwlogs");
    let same_driver = format!(r"{RUN} --log-driver=json-file");
    let quoted_driver = format!(r#"{RUN} --log-driver "json-file""#);
    let cases = [
        (RUN, None, Some(default), None),
        (RUN, Some("{}"), Some(default), None),
        (RUN, Some(r#"{"data-root": ""}"#), Some(default), None),
        (
            RUN,
            Some(r#"{"data-root": "D:\\docker", "log-driver": "json-file"}"#),
            Some(moved),
            None,
        ),
        (
            RUN,
            Some(r#"{"log-driver": "etwlogs"}"#),
            Some(default),
            Some("`etwlogs` writes no file the agent can read"),
        ),
        (&flagged, None, None, Some("use daemon.json instead")),
        (&own_config, None, None, Some("use daemon.json instead")),
        (&quoted, None, None, Some("use daemon.json instead")),
        (
            &own_driver,
            None,
            Some(default),
            Some("only a container set to json-file is read"),
        ),
        (&same_driver, None, Some(default), None),
        (&quoted_driver, None, Some(default), None),
    ];
    for (command, daemon, want, refusal) in cases {
        let mut host = Host::new().text(SERVICE, "ImagePath", command);
        if let Some(text) = daemon {
            host = host.file(r"C:\ProgramData\docker\config\daemon.json", text);
        }
        let service = defined("docker", &host.machine());
        let (copy, config, logs) = resolve(service.as_ref()).unwrap().remove(0);
        let case = format!("{command} {daemon:?}");
        let SourceSection::WindowsEventLog(events) = &logs[0].section else {
            panic!("not Event Log: {case}")
        };
        assert_eq!(events.channel.as_deref(), Some("Application"), "{case}");
        let nested: Vec<&agent_core::config::FileSection> =
            logs[1..].iter().map(files_of).collect();
        let paths: Vec<&str> = nested.iter().map(|file| file.paths[0].as_str()).collect();
        assert_eq!(paths, want.into_iter().collect::<Vec<_>>(), "{case}");
        assert!(
            nested
                .iter()
                .all(|file| file.format == FormatSection::DockerJson),
            "{case}"
        );
        let found = service.logs_from(&copy, &config).unwrap();
        let refused = [found.refused, found.refused_in_containers].concat();
        assert_eq!(refused.len(), usize::from(refusal.is_some()), "{refused:?}");
        assert!(
            refusal.is_none_or(|why| refused[0].contains(why)),
            "{case} {refused:?}"
        );
    }
    let absent = defined("docker", &Host::new().machine());
    assert!(not_there(&absent).contains("docker"));
}

#[test]
fn discovery_names_each_found_log_and_each_skipped_service() {
    let host = iis_host()
        .key(r"SYSTEM\CurrentControlSet\Services\DHCPServer")
        .key(DHCP_PARAMS)
        .key(r"SYSTEM\CurrentControlSet\Services\IAS")
        .text(
            &format!(r"{SQL}\Instance Names\SQL"),
            "SQLEXPRESS",
            "MSSQL16.SQLEXPRESS",
        );
    let services = all(&host.machine());
    let section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    let report = discover(&built_in(), &services, &section, &HashSet::new());
    let mut names: Vec<&str> = report.found.iter().map(|d| d.section.name()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "dhcp-server-audit",
            "iis-httperr",
            "iis-ncsa",
            "iis-w3c",
            "nps-accounting"
        ]
    );
    let skipped = report.skipped.join("\n");
    for needle in [
        "ad-cs: not installed: none of service CertSvc is present",
        "ad-fs: not installed: none of service adfssrv is present",
        r"exchange: not installed: none of HKLM\SOFTWARE\Microsoft\ExchangeServer\v15\Setup value MsiInstallPath",
        r"mssql-SQLEXPRESS: installed, but its config was not found: HKLM\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.SQLEXPRESS\MSSQLServer\Parameters is absent",
    ] {
        assert!(skipped.contains(needle), "{needle}\n{skipped}");
    }
}

#[cfg(windows)]
#[test]
fn the_registry_machine_reads_the_real_registry() {
    use agent_windows::services::RegistryMachine;

    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let machine = RegistryMachine;
    assert!(machine.key_exists(VERSION));
    assert!(!machine.key_exists(r"SOFTWARE\HyperI\NoSuchKey"));
    assert_eq!(machine.unread_key(VERSION), None);
    assert_eq!(machine.unread_key(r"SOFTWARE\HyperI\NoSuchKey"), None);
    // Windows opens this one to SYSTEM alone.
    assert!(!machine.key_exists("SECURITY"));
    let why = machine.unread_key("SECURITY").unwrap();
    assert_eq!(why, r"the agent's account can't open HKLM\SECURITY");
    assert!(
        machine
            .string(VERSION, "ProductName")
            .is_some_and(|name| name.contains("Windows"))
    );
    assert!(
        machine
            .dword(VERSION, "CurrentMajorVersionNumber")
            .is_some_and(|major| major >= 10)
    );
    assert_eq!(machine.string(VERSION, "NoSuchValue"), None);
    assert_eq!(
        machine.string(r"SOFTWARE\HyperI\NoSuchKey", "ProductName"),
        None
    );
    let values = machine.string_values(VERSION).unwrap();
    assert!(values.iter().any(|(name, _)| name == "ProductName"));
    assert_eq!(machine.string_values(r"SOFTWARE\HyperI\NoSuchKey"), None);
    let short_date = machine.string(INTERNATIONAL, "sShortDate");
    assert!(
        short_date.is_some_and(|pattern| pattern.to_lowercase().contains('y')),
        "the LocalSystem short date is read under HKU"
    );
}

const DNS_PARAMS: &str = r"SYSTEM\CurrentControlSet\Services\DNS\Parameters";
const INTERNATIONAL: &str = r"HKU\.DEFAULT\Control Panel\International";

fn dns_host() -> Host {
    Host::new()
        .key(r"SYSTEM\CurrentControlSet\Services\DNS")
        .key(DNS_PARAMS)
}

fn dns_logs(host: Host) -> Result<Vec<LogSource>, String> {
    resolve(defined("dns-server", &host.machine()).as_ref()).map(|mut found| found.remove(0).2)
}

fn dns_order(logs: &[LogSource]) -> DateOrderSection {
    match &files_of(&logs[0]).format {
        FormatSection::WindowsDnsDebug(dns) => dns.date_order,
        other => panic!("not the DNS debug format: {other:?}"),
    }
}

#[test]
fn dns_debug_log_follows_the_level_the_rollover_and_the_path() {
    let on = || dns_host().number(DNS_PARAMS, "LogLevel", 0x8100);
    let default = r"C:\Windows\System32\dns\dns.log";
    let cases = [
        ("level unset", dns_host(), Err("level is 0")),
        (
            "level 0",
            dns_host().number(DNS_PARAMS, "LogLevel", 0),
            Err("level is 0"),
        ),
        ("default path", on(), Ok(default.to_owned())),
        (
            "path left blank",
            on().text(DNS_PARAMS, "LogFilePath", ""),
            Ok(default.to_owned()),
        ),
        (
            "moved",
            on().text(DNS_PARAMS, "LogFilePath", r"E:\dns logs\dns.log"),
            Ok(r"E:\dns logs\dns.log".to_owned()),
        ),
        (
            "moved with a variable",
            on().text(DNS_PARAMS, "LogFilePath", r"%SystemDrive%\dns.log"),
            Ok(r"C:\dns.log".to_owned()),
        ),
        (
            "rollover off",
            on().number(DNS_PARAMS, "EnableLogFileRollover", 0),
            Ok(default.to_owned()),
        ),
        (
            "rollover on",
            on().number(DNS_PARAMS, "EnableLogFileRollover", 1),
            Ok(format!("{default}*")),
        ),
    ];
    for (label, host, want) in cases {
        match (dns_logs(host), want) {
            (Ok(logs), Ok(path)) => {
                assert_eq!(parts(&logs), ["debug"], "{label}");
                assert_eq!(files_of(&logs[0]).paths, [path], "{label}");
            }
            (Err(why), Err(needle)) => assert!(why.contains(needle), "{label}: {why}"),
            (got, want) => panic!("{label}: got {got:?}, want {want:?}"),
        }
    }
    let absent = defined("dns-server", &Host::new().machine());
    assert!(not_there(&absent).contains("DNS"));
}

#[test]
fn dns_dates_are_read_in_the_order_of_the_host_short_date() {
    let on = || dns_host().number(DNS_PARAMS, "LogLevel", 1);
    let cases = [
        ("d/MM/yyyy", DateOrderSection::Dmy),
        ("M/d/yyyy", DateOrderSection::Mdy),
        ("yyyy-MM-dd", DateOrderSection::Ymd),
        ("dd.MM.yyyy", DateOrderSection::Dmy),
        ("odd", DateOrderSection::Mdy),
    ];
    for (pattern, want) in cases {
        let logs = dns_logs(on().text(INTERNATIONAL, "sShortDate", pattern)).unwrap();
        assert_eq!(dns_order(&logs), want, "{pattern}");
    }
    let logs = dns_logs(on()).unwrap();
    assert_eq!(dns_order(&logs), DateOrderSection::Mdy, "unreadable");
    let rolled = dns_logs(on().number(DNS_PARAMS, "EnableLogFileRollover", 1).text(
        INTERNATIONAL,
        "sShortDate",
        "d/MM/yyyy",
    ))
    .unwrap();
    assert_eq!(dns_order(&rolled), DateOrderSection::Dmy, "with rollover");
}

/// A DNS debug record of a packet in `direction` of `kind`, as the file tail emits it.
fn dns_record(direction: &str, kind: &str) -> Record {
    serde_json::from_value(json!({
        "id": "1",
        "collected": "2026-11-23T00:00:00Z",
        "host": {"name": "h", "os": "windows"},
        "agent": {"version": "0", "id": "a"},
        "source": {"type": "file", "name": "dns-server-debug"},
        "event": {"dns": {"type": kind}, "network": {"direction": direction}},
    }))
    .unwrap()
}

#[test]
fn each_dns_profile_keeps_the_legs_it_names() {
    let host = dns_host().number(DNS_PARAMS, "LogLevel", 1);
    let service = defined("dns-server", &host.machine());
    let legs = [
        ("inbound", "query"),
        ("outbound", "answer"),
        ("outbound", "query"),
        ("inbound", "answer"),
    ];
    // None is the definition's default.
    let cases: [(Option<&str>, [bool; 4]); 4] = [
        (None, [true, true, false, false]),
        (Some("targeted"), [true, true, false, false]),
        (Some("standard"), [false, true, false, false]),
        (Some("full"), [true, true, true, true]),
    ];
    let copy = service.installed().unwrap().remove(0);
    let config = service.config_of(&copy).unwrap();
    let found = service.logs_from(&copy, &config).unwrap().sources;
    let default_rules = || found[0].section.filters().to_vec();
    for (profile, kept) in cases {
        let rules = profile.map_or_else(default_rules, |name| {
            service.filters_for(&found[0], name).unwrap()
        });
        let filter = RecordFilter::new(&rules, false, Arc::new(|| {})).unwrap();
        for ((direction, kind), want) in legs.into_iter().zip(kept) {
            let got = filter
                .as_ref()
                .is_none_or(|f| f.apply(&mut dns_record(direction, kind)));
            assert_eq!(got, want, "{profile:?} {direction} {kind}");
        }
    }

    // A dynamic update is a query of the zone's SOA record in every field but its opcode.
    let filter = RecordFilter::new(&default_rules(), false, Arc::new(|| {}))
        .unwrap()
        .unwrap();
    let mut update = dns_record("inbound", "query");
    update.event["dns"]["op_code"] = json!("UPDATE");
    update.event["dns"]["id"] = json!("0a1b");
    assert!(filter.apply(&mut update));
    assert_eq!(
        update.event,
        json!({"dns": {"type": "query", "op_code": "UPDATE"}})
    );

    // Every field the default keeps, beside some it leaves out.
    let kept = json!({
        "dns": {
            "type": "query",
            "op_code": "QUERY",
            "question": {"name": "example.com", "type": "A"},
            "response_code": "NOERROR",
        },
        "network": {"transport": "udp"},
        "source": {"ip": "10.0.0.5"},
        "destination": {"ip": "10.0.0.1"},
        "parse_error": "bad date",
    });
    let mut packet = dns_record("inbound", "query");
    packet.event = kept.clone();
    packet.event["network"]["direction"] = json!("inbound");
    packet.event["dns"]["id"] = json!("0a1b");
    packet.event["message"] = json!("the line");
    assert!(filter.apply(&mut packet));
    assert_eq!(packet.event, kept);

    // A line that isn't a packet has no type, so no rule touches it.
    let mut unread = dns_record("inbound", "query");
    unread.event = json!({"message": "a line", "parse_error": "bad address"});
    let as_read = unread.event.clone();
    assert!(filter.apply(&mut unread));
    assert_eq!(unread.event, as_read);
}

#[test]
fn a_profile_override_picks_the_rules_and_filters_override_it() {
    let host = dns_host().number(DNS_PARAMS, "LogLevel", 1);
    let services = all(&host.machine());
    let run = |over: ServiceOverride| -> Vec<String> {
        let section = DiscoverSection {
            by_profile: ["dns-server".to_owned()].into(),
            overrides: BTreeMap::from([("dns-server".into(), over)]),
            ..DiscoverSection::default()
        };
        let report = discover(&built_in(), &services, &section, &HashSet::new());
        assert_eq!(report.found.len(), 1, "{:?}", report.skipped);
        let rules = report.found[0].section.filters();
        rules.iter().map(|f| f.expression.clone()).collect()
    };
    assert_eq!(
        run(ServiceOverride::default()).len(),
        3,
        "targeted is the default: two drops and the keep"
    );
    let standard = ServiceOverride {
        profile: Some("standard".into()),
        ..ServiceOverride::default()
    };
    assert_eq!(
        run(standard),
        [r#"!(event.network.direction == "outbound" && event.dns.type == "answer")"#]
    );
    let full = ServiceOverride {
        profile: Some("full".into()),
        ..ServiceOverride::default()
    };
    assert_eq!(run(full).len(), 0);
    let both = ServiceOverride {
        profile: Some("full".into()),
        filters: Some(vec![FilterSection::drop(r#"event.dns.type == "query""#)]),
        ..ServiceOverride::default()
    };
    assert_eq!(
        run(both),
        [r#"event.dns.type == "query""#],
        "filters win over a profile"
    );
}
