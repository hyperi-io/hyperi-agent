// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/mod.rs
// Purpose:   The Linux services the catalogue finds, and what each one reads from the host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Linux services the catalogue finds.
//!
//! Each service answers the three discovery steps from the host: is it installed (its config or
//! its systemd unit is present), where is its config (the path its unit names, else the file
//! the distro puts it in), and which logs does that config name. What the host holds is read
//! through [`Host`], so the parsing runs on any OS against fixtures and only [`FsHost`] touches
//! the real file system.
//!
//! A service that logs to syslog or stderr, or whose config names no file, is read from the
//! journal by its unit. No log path is assumed: a service whose config is silent about a log
//! has no source for it, except where the service itself documents its default in the config
//! (Squid), or where a setting's default is a name the config's own settings complete.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FileSection, JournaldSection, SourceSection, StartSection};
use agent_core::discover::{Installed, LogSource, Service};

mod bind;
mod conf;
mod dovecot;
mod haproxy;
mod httpd;
mod mysql;
mod nginx;
mod postfix;
mod postgresql;
mod samba;
mod slapd;
mod squid;
mod unit;

pub use bind::Bind;
pub use dovecot::Dovecot;
pub use haproxy::HaProxy;
pub use httpd::Httpd;
pub use mysql::MySql;
pub use nginx::Nginx;
pub use postfix::Postfix;
pub use postgresql::PostgreSql;
pub use samba::Samba;
pub use slapd::Slapd;
pub use squid::Squid;

use unit::Unit;

/// The folders systemd reads unit files from, highest precedence first.
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Largest config file read.
const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// What a service's discovery reads from the host.
pub trait Host: Send + Sync {
    /// Whether a file or folder exists.
    fn exists(&self, path: &Path) -> bool;

    /// A text file.
    ///
    /// # Errors
    ///
    /// Why the file could not be read.
    fn read_text(&self, path: &Path) -> Result<String, String>;

    /// The names in a folder, sorted.
    ///
    /// # Errors
    ///
    /// Why the folder could not be listed.
    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String>;

    /// The file of the systemd unit `name`, as systemd's own search order finds it.
    fn unit_file(&self, name: &str) -> Option<PathBuf>;
}

/// The host this process runs on.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsHost;

impl Host for FsHost {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_text(&self, path: &Path) -> Result<String, String> {
        let kind = std::fs::metadata(path).map_err(|e| format!("cannot be opened: {e}"))?;
        if !kind.is_file() {
            return Err("is not a regular file".to_owned());
        }
        let file = std::fs::File::open(path).map_err(|e| format!("cannot be opened: {e}"))?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot be read: {e}"))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(format!("is larger than {MAX_CONFIG_BYTES} bytes"));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .map_err(|e| format!("cannot be listed: {e}"))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        UNIT_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.is_file())
    }
}

/// Every Linux catalogue service, in catalogue order.
#[must_use]
pub fn catalogue(host: &Arc<dyn Host>) -> Vec<Arc<dyn Service>> {
    vec![
        Arc::new(Nginx::new(Arc::clone(host))),
        Arc::new(Httpd::new(Arc::clone(host))),
        Arc::new(PostgreSql::new(Arc::clone(host))),
        Arc::new(MySql::new(Arc::clone(host))),
        Arc::new(HaProxy::new(Arc::clone(host))),
        Arc::new(Squid::new(Arc::clone(host))),
        Arc::new(Bind::new(Arc::clone(host))),
        Arc::new(Postfix::new(Arc::clone(host))),
        Arc::new(Dovecot::new(Arc::clone(host))),
        Arc::new(Slapd::new(Arc::clone(host))),
        Arc::new(Samba::new(Arc::clone(host))),
    ]
}

/// Where a service is installed and configured, by distro family.
pub(crate) struct Layout {
    /// The systemd units of the service, tried in order.
    pub units: &'static [&'static str],
    /// The command-line flags that name the config file.
    pub flags: &'static [&'static str],
    /// Config files the distros use, Debian family then RHEL family.
    pub configs: &'static [&'static str],
    /// Whether only a unit shows the service is installed, because a client package ships the
    /// config too.
    pub unit_only: bool,
}

impl Layout {
    /// Step 1: the unit or the config is present.
    pub fn installed(&self, host: &dyn Host) -> Result<Vec<Installed>, String> {
        for name in self.units {
            if let Some(path) = host.unit_file(name) {
                return Ok(vec![Installed {
                    instance: None,
                    detail: format!("systemd unit {name} is at {}", path.display()),
                }]);
            }
        }
        for config in self.configs.iter().filter(|_| !self.unit_only) {
            if host.exists(Path::new(config)) {
                return Ok(vec![Installed {
                    instance: None,
                    detail: format!("{config} exists"),
                }]);
            }
        }
        let mut wanted: Vec<String> = self
            .units
            .iter()
            .map(|u| format!("systemd unit {u}"))
            .collect();
        if !self.unit_only {
            wanted.extend(self.configs.iter().map(|c| (*c).to_owned()));
        }
        Err(format!("none of {} is present", wanted.join(", ")))
    }

    /// Step 2: the config a unit starts the daemon with, else the first distro path present.
    pub fn config(&self, host: &dyn Host) -> Result<PathBuf, String> {
        for name in self.units {
            let named = Unit::read(host, name).and_then(|unit| unit.path_after(self.flags));
            if let Some(path) = named {
                return if host.exists(&path) {
                    Ok(path)
                } else {
                    Err(format!(
                        "unit {name} names {}, which does not exist",
                        path.display()
                    ))
                };
            }
        }
        self.configs
            .iter()
            .map(Path::new)
            .find(|path| host.exists(path))
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                format!(
                    "no unit names one and none of {} exists: set discover.overrides.<id>.config",
                    self.configs.join(", ")
                )
            })
    }

    /// The units of this service that exist, as names.
    pub fn present_units(&self, host: &dyn Host) -> Vec<String> {
        present(host, self.units)
    }
}

/// The names in `units` the host has a unit file for.
pub(crate) fn present(host: &dyn Host, units: &[&str]) -> Vec<String> {
    units
        .iter()
        .filter(|name| host.unit_file(name).is_some())
        .map(|name| (*name).to_owned())
        .collect()
}

/// The logs found in one config, and what was passed over.
#[derive(Default)]
pub(crate) struct Found {
    logs: Vec<LogSource>,
    passed: Vec<String>,
}

impl Found {
    /// A file log: `pattern` joins the log source labelled `part`.
    pub fn file(&mut self, part: &'static str, pattern: String) {
        for log in &mut self.logs {
            if log.part == part
                && let SourceSection::File(file) = &mut log.section
            {
                if !file.paths.contains(&pattern) {
                    file.paths.push(pattern);
                }
                return;
            }
        }
        self.logs.push(LogSource {
            part,
            section: SourceSection::File(FileSection::new("", vec![pattern])),
        });
    }

    /// A file log with its own settings, such as a multi-line record.
    pub fn file_with(&mut self, part: &'static str, pattern: String, tune: fn(&mut FileSection)) {
        let mut section = FileSection::new("", vec![pattern]);
        tune(&mut section);
        self.logs.push(LogSource {
            part,
            section: SourceSection::File(section),
        });
    }

    /// A log the agent passed over, and why.
    pub fn pass(&mut self, why: impl Into<String>) {
        let why = why.into();
        if !self.passed.contains(&why) {
            self.passed.push(why);
        }
    }

    /// The journal of `units`. With no unit to match, it passes over the journal instead of
    /// reading the whole of it.
    pub fn journal(&mut self, units: &[String], reason: &str) {
        if self.logs.iter().any(|log| log.part == "journal") {
            return;
        }
        if units.is_empty() {
            self.pass(format!(
                "{reason}, but no systemd unit of this service is installed"
            ));
            return;
        }
        self.logs.push(LogSource {
            part: "journal",
            section: SourceSection::Journald(JournaldSection {
                name: String::new(),
                matches: Vec::new(),
                units: units.to_vec(),
                start: StartSection::default(),
            }),
        });
    }

    /// The logs, or the reasons there are none.
    pub fn done(self, notes: Vec<String>) -> Result<Vec<LogSource>, String> {
        if self.logs.is_empty() {
            let mut why = self.passed;
            why.extend(notes);
            return Err(if why.is_empty() {
                "it names no log".to_owned()
            } else {
                why.join("; ")
            });
        }
        Ok(self.logs)
    }
}

/// A glob matching what `raw` names. A variable, found by `variable` as the length of the one at
/// the start of its argument (0 for none), becomes `*`, and every other glob character is
/// escaped.
pub(crate) fn glob_pattern(raw: &str, variable: fn(&str) -> usize) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        let len = variable(rest);
        if len > 0 {
            out.push('*');
            rest = &rest[len..];
        } else {
            out.push_str(&conf::escape_glob(&c.to_string()));
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// The length of a `$name` or `${name}` at the start of `rest`, or 0.
pub(crate) fn dollar_variable(rest: &str) -> usize {
    let Some(after) = rest.strip_prefix('$') else {
        return 0;
    };
    if let Some(braced) = after.strip_prefix('{') {
        return braced.find('}').map_or(0, |end| end + 3);
    }
    let name = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    if name == 0 { 0 } else { name + 1 }
}

/// The length of a `%x` at the start of `rest`, or 0.
pub(crate) fn percent_variable(rest: &str) -> usize {
    rest.strip_prefix('%')
        .and_then(|after| after.chars().next())
        .map_or(0, |c| 1 + c.len_utf8())
}

/// `raw` as an absolute path: used as it is when it already is one, else under `base`.
pub(crate) fn absolute(raw: &str, base: Option<&Path>, what: &str) -> Result<PathBuf, String> {
    if raw.starts_with('/') {
        return Ok(PathBuf::from(raw));
    }
    base.map(|dir| conf::resolve(dir, raw)).ok_or_else(|| {
        format!("{what} `{raw}` is relative, and the config names no folder to read it against")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_become_wildcards_and_everything_else_is_literal() {
        let dollar = [
            ("/v/log/$host.access.log", "/v/log/*.access.log"),
            ("/v/${site}/a.log", "/v/*/a.log"),
            ("/v/[old]/a$.log", "/v/[[]old]/a$.log"),
            ("/v/${unclosed", "/v/${unclosed"),
        ];
        for (raw, want) in dollar {
            assert_eq!(glob_pattern(raw, dollar_variable), want, "{raw}");
        }
        let percent = [
            ("/v/log.%m", "/v/log.*"),
            ("postgresql-%Y-%m-%d.log", "postgresql-*-*-*.log"),
            ("/v/100%", "/v/100%"),
        ];
        for (raw, want) in percent {
            assert_eq!(glob_pattern(raw, percent_variable), want, "{raw}");
        }
    }

    #[test]
    fn the_journal_is_never_read_whole_for_want_of_a_unit() {
        let mut found = Found::default();
        found.journal(&[], "it logs to syslog");
        let why = found.done(Vec::new()).unwrap_err();
        assert!(why.contains("no systemd unit"), "{why}");

        let mut found = Found::default();
        found.journal(&["a.service".into()], "it logs to syslog");
        found.journal(&["a.service".into()], "again");
        assert_eq!(found.done(Vec::new()).unwrap().len(), 1);
    }
}
