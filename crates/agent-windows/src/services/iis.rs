// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/iis.rs
// Purpose:   IIS: site logs from applicationHost.config, and the HTTP.sys error log
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! IIS: site logs from `applicationHost.config`, and the HTTP.sys error log.
//!
//! The definition's install key names the IIS folder, its `config\applicationHost.config` names
//! each site's log directory, and HTTP.sys's own registry key names where `HTTPERR` goes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use agent_core::catalogue::{Handler, Probe};
use agent_core::config::{FormatSection, SourceSection};
use agent_core::discover::{Installed, LogSource, Logs, escape_glob};
use roxmltree::{Document, Node};

use super::{absolute_dir, expand, file_log, join};

const HTTP_KEY: &str = r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters";
const HTTPERR_DEFAULT: &str = r"%SystemRoot%\System32\LogFiles";

/// IIS's logs, read from the install folder step 2 found.
pub struct IisLogs;

impl Handler for IisLogs {
    fn logs_from(
        &self,
        probe: &dyn Probe,
        _installed: &Installed,
        config: &Path,
    ) -> Result<Logs, String> {
        let env = |name: &str| probe.var(name);
        let file = PathBuf::from(join(
            &config.to_string_lossy(),
            r"config\applicationHost.config",
        ));
        // Users may read HTTPERR, so it is read where the agent's account can't open IIS's config.
        let sites = probe
            .read_text(&file)
            .map_err(String::from)
            .and_then(|xml| logs_from_application_host(&xml, &env))
            .map_err(|why| format!("{}: {why}", file.display()));
        let (mut logs, mut refused) = match sites {
            Ok(logs) => (logs.sources, logs.refused),
            Err(why) => (Vec::new(), vec![why]),
        };
        match httperr_dir(
            probe.dword(HTTP_KEY, "EnableErrorLogging"),
            probe.string(HTTP_KEY, "ErrorLoggingDir").as_deref(),
            &env,
        ) {
            Ok(Some(dir)) => logs.push(file_log(
                "httperr",
                vec![join(&escape_glob(&dir), r"HTTPERR\httperr*.log")],
            )),
            Ok(None) => {}
            Err(why) => refused.push(why),
        }
        if logs.is_empty() && !refused.is_empty() {
            return Err(refused.join("; "));
        }
        Ok(Logs {
            sources: logs,
            refused,
        })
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

    /// The file names in UTF-8, then those IIS writes with `logInUTF8` off.
    const fn names(self) -> [&'static str; 2] {
        match self {
            Self::W3c => ["u_ex*.log", "ex*.log"],
            Self::Iis => ["u_in*.log", "in*.log"],
            Self::Ncsa => ["u_nc*.log", "nc*.log"],
        }
    }

    /// The patterns that match this kind's files in `folder`.
    fn patterns(self, folder: &str) -> [String; 2] {
        self.names().map(|name| join(folder, name))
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
/// read without a rescan finding it. A site with its own directory gets its own pattern. One the
/// agent can't read is named in `refused`, unless its logging is off.
///
/// # Errors
///
/// Why the config names no log the agent can read, naming each site or setting passed over.
pub fn logs_from_application_host(
    xml: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Logs, String> {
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
            let folder = join(&escape_glob(&dir), "W3SVC");
            let central = w3c_source(Kind::W3c, Kind::W3c.patterns(&folder).into());
            Ok(vec![central].into())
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

/// What a line about `siteDefaults` starts with.
const SITE_DEFAULTS: &str = "the site defaults";

fn site_logs(host: Node<'_, '_>, env: &dyn Fn(&str) -> Option<String>) -> Result<Logs, String> {
    let sites = child(host, "sites");
    let defaults = sites
        .and_then(|s| child(s, "siteDefaults"))
        .and_then(|d| child(d, "logFile"));
    let default_dir = defaults
        .and_then(|d| d.attribute("directory"))
        .and_then(|raw| expand(raw, env).ok());
    let mut patterns: BTreeMap<Kind, BTreeSet<String>> = BTreeMap::new();
    let mut off: Vec<String> = Vec::new();
    let mut passed_over: Vec<String> = Vec::new();

    let mut add = |label: &str, site: Option<Node<'_, '_>>, id: Option<&str>| {
        if is_off(attr(site, defaults, "enabled")) {
            off.push(format!("{label} has logging off"));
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
        patterns
            .entry(kind)
            .or_default()
            .extend(kind.patterns(&join(&escape_glob(&dir), &folder)));
    };

    add(SITE_DEFAULTS, None, None);
    for site in sites
        .into_iter()
        .flat_map(|s| s.children())
        .filter(|n| n.has_tag_name("site"))
    {
        let label = format!("site {}", site.attribute("name").unwrap_or("with no name"));
        add(&label, child(site, "logFile"), site.attribute("id"));
    }

    if patterns.is_empty() {
        off.append(&mut passed_over);
        return Err(if off.is_empty() {
            "it names no site log".into()
        } else {
            off.join("; ")
        });
    }
    // The defaults write no log themselves, and a site that takes them is named itself.
    passed_over.retain(|why| !why.starts_with(SITE_DEFAULTS));
    Ok(Logs {
        sources: patterns
            .into_iter()
            .map(|(kind, set)| w3c_source(kind, set))
            .collect(),
        refused: passed_over,
    })
}
