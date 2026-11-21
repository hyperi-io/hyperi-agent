// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/iis.rs
// Purpose:   IIS: site logs from applicationHost.config, and the HTTP.sys error log
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! IIS: site logs from `applicationHost.config`, and the HTTP.sys error log.
//!
//! The install key names the IIS folder, its `config\applicationHost.config` names each site's
//! log directory, and HTTP.sys's own registry key names where `HTTPERR` goes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FormatSection, SourceSection};
use agent_core::discover::{Installed, LogSource, Logs, Service, escape_glob};
use roxmltree::{Document, Node};

use super::{Machine, absolute_dir, expand, file_log, join};

const INSTALL_KEY: &str = r"SOFTWARE\Microsoft\InetStp";
const HTTP_KEY: &str = r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters";
const HTTPERR_DEFAULT: &str = r"%SystemRoot%\System32\LogFiles";

/// IIS.
pub struct Iis {
    machine: Arc<dyn Machine>,
}

impl Iis {
    /// IIS as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }

    fn install_path(&self) -> Result<String, String> {
        if !self.machine.key_exists(INSTALL_KEY) {
            return Err(format!("HKLM\\{INSTALL_KEY} is absent"));
        }
        self.machine
            .string(INSTALL_KEY, "InstallPath")
            .ok_or_else(|| format!("HKLM\\{INSTALL_KEY} has no InstallPath value"))
    }
}

impl Service for Iis {
    fn id(&self) -> &'static str {
        "iis"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        let path = self.install_path()?;
        Ok(vec![Installed {
            instance: None,
            detail: format!("HKLM\\{INSTALL_KEY} InstallPath is {path}"),
        }])
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let env = |name: &str| self.machine.var(name);
        let root = absolute_dir(&self.install_path()?, &env)?;
        let config = PathBuf::from(join(&root, r"config\applicationHost.config"));
        if self.machine.exists(&config) {
            Ok(config)
        } else {
            Err(format!("{} does not exist", config.display()))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        let env = |name: &str| self.machine.var(name);
        let xml = self.machine.read_text(config)?;
        let mut logs = logs_from_application_host(&xml, &env)?;
        if let Some(dir) = httperr_dir(
            self.machine.dword(HTTP_KEY, "EnableErrorLogging"),
            self.machine.string(HTTP_KEY, "ErrorLoggingDir").as_deref(),
            &env,
        )? {
            logs.push(file_log(
                "httperr",
                vec![join(&escape_glob(&dir), r"HTTPERR\httperr*.log")],
            ));
        }
        Ok(logs.into())
    }
}

/// The folder HTTP.sys writes `HTTPERR` under, or `None` when its error log is off. A missing
/// value is HTTP.sys's own default, `%SystemRoot%\System32\LogFiles`.
///
/// # Errors
///
/// A directory that is not absolute or names an unknown variable.
pub fn httperr_dir(
    enabled: Option<u32>,
    dir: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, String> {
    if enabled == Some(0) {
        return Ok(None);
    }
    absolute_dir(dir.unwrap_or(HTTPERR_DEFAULT), env)
        .map(Some)
        .map_err(|why| format!("HKLM\\{HTTP_KEY} ErrorLoggingDir: {why}"))
}

/// What one site's log files are called, by `logFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    W3c,
    Iis,
    Ncsa,
}

impl Kind {
    fn of(format: &str) -> Option<Self> {
        match format.to_ascii_lowercase().as_str() {
            "w3c" => Some(Self::W3c),
            "iis" => Some(Self::Iis),
            "ncsa" => Some(Self::Ncsa),
            _ => None,
        }
    }

    const fn part(self) -> &'static str {
        match self {
            Self::W3c => "w3c",
            Self::Iis => "iis",
            Self::Ncsa => "ncsa",
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::W3c => "u_ex",
            Self::Iis => "u_in",
            Self::Ncsa => "u_nc",
        }
    }
}

fn child<'a, 'i>(parent: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    parent.children().find(|n| n.has_tag_name(name))
}

fn attr<'a>(
    site: Option<Node<'a, '_>>,
    defaults: Option<Node<'a, '_>>,
    name: &str,
) -> Option<&'a str> {
    site.and_then(|n| n.attribute(name))
        .or_else(|| defaults.and_then(|n| n.attribute(name)))
}

fn is_off(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.eq_ignore_ascii_case("false"))
}

/// The W3C file target is on unless `logTargetW3C` leaves `File` out, as `ETW` alone does.
fn writes_files(target: Option<&str>) -> bool {
    target.is_none_or(|t| t.to_ascii_lowercase().contains("file"))
}

/// The site logs `applicationHost.config` names.
///
/// A site on the default directory is covered by one `W3SVC*` pattern, so a site added later is
/// read without a rescan finding it. A site with its own directory gets its own pattern.
///
/// # Errors
///
/// Why the config names no log the agent can read, naming each site or setting passed over.
pub fn logs_from_application_host(
    xml: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<LogSource>, String> {
    let doc = Document::parse(xml.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("it is not valid XML: {e}"))?;
    let host = doc
        .descendants()
        .find(|n| n.has_tag_name("system.applicationHost"))
        .ok_or("it has no system.applicationHost section")?;
    let log = child(host, "log");
    let mode = log
        .and_then(|l| l.attribute("centralLogFileMode"))
        .unwrap_or("Site");
    match mode.to_ascii_lowercase().as_str() {
        "centralbinary" => {
            Err("centralLogFileMode is CentralBinary, a binary log the agent cannot read".into())
        }
        "centralw3c" => {
            let central = log.and_then(|l| child(l, "centralW3CLogFile"));
            let dir = central
                .and_then(|c| c.attribute("directory"))
                .ok_or("centralLogFileMode is CentralW3C but centralW3CLogFile has no directory")?;
            if is_off(central.and_then(|c| c.attribute("enabled"))) {
                return Err("centralW3CLogFile is disabled".into());
            }
            let dir = absolute_dir(dir, env).map_err(|why| format!("centralW3CLogFile: {why}"))?;
            Ok(vec![w3c_source(
                Kind::W3c,
                [join(&escape_glob(&dir), "u_ex*.log")].into(),
            )])
        }
        _ => site_logs(host, env),
    }
}

fn w3c_source(kind: Kind, patterns: BTreeSet<String>) -> LogSource {
    let mut log = file_log(kind.part(), patterns.into_iter().collect());
    if let (Kind::W3c, SourceSection::File(file)) = (kind, &mut log.section) {
        file.format = FormatSection::W3c;
    }
    log
}

fn site_logs(
    host: Node<'_, '_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<LogSource>, String> {
    let sites = child(host, "sites");
    let defaults = sites
        .and_then(|s| child(s, "siteDefaults"))
        .and_then(|d| child(d, "logFile"));
    let default_dir = defaults
        .and_then(|d| d.attribute("directory"))
        .and_then(|raw| expand(raw, env).ok());
    let mut patterns: BTreeMap<Kind, BTreeSet<String>> = BTreeMap::new();
    let mut passed_over: Vec<String> = Vec::new();

    let mut add = |label: &str, site: Option<Node<'_, '_>>, id: Option<&str>| {
        if is_off(attr(site, defaults, "enabled")) {
            passed_over.push(format!("{label} has logging off"));
            return;
        }
        let format = attr(site, defaults, "logFormat").unwrap_or("W3C");
        let Some(kind) = Kind::of(format) else {
            passed_over.push(format!(
                "{label} logs in {format} format, which the agent cannot read"
            ));
            return;
        };
        if kind == Kind::W3c && !writes_files(attr(site, defaults, "logTargetW3C")) {
            passed_over.push(format!("{label} writes W3C logs to ETW, not to files"));
            return;
        }
        let Some(raw) = attr(site, defaults, "directory") else {
            passed_over.push(format!("{label} has no log directory"));
            return;
        };
        let dir = match absolute_dir(raw, env) {
            Ok(dir) => dir,
            Err(why) => {
                passed_over.push(format!("{label}: {why}"));
                return;
            }
        };
        let own = default_dir
            .as_deref()
            .is_none_or(|d| !d.eq_ignore_ascii_case(&dir));
        let folder = match (own, id) {
            (true, Some(id)) => format!("W3SVC{id}"),
            (true, None) => {
                passed_over.push(format!("{label} has no id"));
                return;
            }
            (false, _) => "W3SVC*".to_owned(),
        };
        patterns.entry(kind).or_default().insert(join(
            &join(&escape_glob(&dir), &folder),
            &format!("{}*.log", kind.prefix()),
        ));
    };

    add("the site defaults", None, None);
    for site in sites
        .into_iter()
        .flat_map(|s| s.children())
        .filter(|n| n.has_tag_name("site"))
    {
        let label = format!("site {}", site.attribute("name").unwrap_or("with no name"));
        add(&label, child(site, "logFile"), site.attribute("id"));
    }

    if patterns.is_empty() {
        return Err(if passed_over.is_empty() {
            "it names no site log".into()
        } else {
            passed_over.join("; ")
        });
    }
    Ok(patterns
        .into_iter()
        .map(|(kind, set)| w3c_source(kind, set))
        .collect())
}
