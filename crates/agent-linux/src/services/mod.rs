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
//! through [`Host`], so the parsing runs on any Unix against fixtures and only [`FsHost`] touches
//! the real file system.
//!
//! Every config file, include, unit file and `envvars` file is read only when nobody besides
//! root and the agent's own user can change it, a folder above it or a link on the way, so a
//! config another user can write cannot point the agent at a file only root may read. A log
//! folder is named by a config that passed that check, so any account may own it, and it is
//! refused only when it or a folder above it is writable by anyone without the sticky bit.
//! Links in a log path are left to the file tail's own checks. A path that fails is named in
//! the discovery report and passed over.
//!
//! A service that logs to syslog or stderr, or whose config names no file, is read from the
//! journal by its unit. No log path is assumed: a service whose config is silent about a log
//! has no source for it, except where the service itself documents its default in the config
//! (Squid), or where a setting's default is a name the config's own settings complete.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FileSection, JournaldSection, SourceSection, StartSection};
use agent_core::discover::{Installed, LogSource, Logs, Service, escape_glob};
use agent_core::secret::check_trusted_path;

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

use conf::Passed;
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

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// Someone besides root and the agent's own user can change it, a folder above it or a
    /// link on the way to it. The text names the part that failed.
    Untrusted(String),
    /// Missing, not a regular file, too large or unreadable.
    Failed(String),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(why) => write!(f, "fails the file trust check: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// What a service's discovery reads from the host.
pub trait Host: Send + Sync {
    /// Whether a file or folder exists.
    fn exists(&self, path: &Path) -> bool;

    /// A text file, read only when it passes the file trust check.
    ///
    /// # Errors
    ///
    /// Why the file was not read.
    fn read_text(&self, path: &Path) -> Result<String, Unread>;

    /// Whether a folder a log is written to passes the log folder check: neither it nor a folder
    /// above it is writable by anyone without the sticky bit. Its owner is not checked.
    ///
    /// # Errors
    ///
    /// Names the folder that failed.
    fn trust_folder(&self, dir: &Path) -> Result<(), String>;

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

    /// The check holds every folder and link on the way to the file to root and the agent's
    /// user, which is what stops a swap between the check and the open.
    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        let kind = std::fs::metadata(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        if !kind.is_file() {
            return Err(Unread::Failed("is not a regular file".to_owned()));
        }
        check_trusted_path(path).map_err(|e| Unread::Untrusted(e.to_string()))?;
        let file = std::fs::File::open(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Unread::Failed(format!("cannot be read: {e}")))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Unread::Failed(format!(
                "is larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn trust_folder(&self, dir: &Path) -> Result<(), String> {
        open_folder(dir).map_or(Ok(()), Err)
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

    /// The logs whose folders pass the log folder check, or the reasons there are none.
    /// `read` is what reading the config passed over.
    pub fn done(mut self, host: &dyn Host, read: Passed) -> Result<Logs, String> {
        let Passed { notes, mut refused } = read;
        for log in &mut self.logs {
            let part = log.part;
            if let SourceSection::File(file) = &mut log.section {
                file.paths
                    .retain(|pattern| match host.trust_folder(&log_folder(host, pattern)) {
                        Ok(()) => true,
                        Err(why) => {
                            refused.push(format!(
                                "{part} log {pattern} not read: its folder fails the log folder check: {why}"
                            ));
                            false
                        }
                    });
            }
        }
        self.logs.retain(
            |log| !matches!(&log.section, SourceSection::File(file) if file.paths.is_empty()),
        );
        if self.logs.is_empty() {
            let mut why = self.passed;
            why.extend(refused);
            why.extend(notes);
            return Err(if why.is_empty() {
                "it names no log".to_owned()
            } else {
                why.join("; ")
            });
        }
        Ok(Logs {
            sources: self.logs,
            refused,
        })
    }
}

/// The first folder on the way to `dir`, as written and with its links resolved, that anyone
/// may write and that has no sticky bit.
#[cfg(unix)]
fn open_folder(dir: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let real = std::fs::canonicalize(dir).ok();
    let paths = std::iter::once(dir).chain(real.as_deref());
    paths.flat_map(Path::ancestors).find_map(|folder| {
        let mode = std::fs::metadata(folder).ok()?.permissions().mode();
        open_to_others(mode).then(|| {
            format!(
                "{} is writable by others without the sticky bit (mode {:o})",
                folder.display(),
                mode & 0o7777
            )
        })
    })
}

/// Systems without Unix modes leave log folders to the file tail.
#[cfg(not(unix))]
const fn open_folder(_dir: &Path) -> Option<String> {
    None
}

/// Whether a folder of `mode` lets anyone create or replace the files in it.
#[cfg(unix)]
const fn open_to_others(mode: u32) -> bool {
    mode & 0o002 != 0 && mode & 0o1000 == 0
}

/// The folder a log pattern's files are written to: the deepest one named without a wildcard,
/// or the nearest folder above it that exists, as only who can write that one can create it.
fn log_folder(host: &dyn Host, pattern: &str) -> PathBuf {
    let segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let mut folder = PathBuf::from("/");
    for segment in &segments[..segments.len().saturating_sub(1)] {
        match literal(segment) {
            Some(name) => folder.push(name),
            None => break,
        }
    }
    while !host.exists(&folder) && folder.pop() {}
    folder
}

/// `segment` of a glob with each `[c]` escape undone, or `None` when it holds a wildcard.
fn literal(segment: &str) -> Option<String> {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        match c {
            '[' => match (chars.next(), chars.next()) {
                (Some(inner @ ('*' | '?' | '[')), Some(']')) => out.push(inner),
                _ => return None,
            },
            '*' | '?' => return None,
            c => out.push(c),
        }
    }
    Some(out)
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
            out.push_str(&escape_glob(&c.to_string()));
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

/// Linux paths built on Windows take `\`, so these run on Unix.
#[cfg(all(test, unix))]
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
        let why = found.done(&FsHost, Passed::default()).unwrap_err();
        assert!(why.contains("no systemd unit"), "{why}");

        let mut found = Found::default();
        found.journal(&["a.service".into()], "it logs to syslog");
        found.journal(&["a.service".into()], "again");
        let logs = found.done(&FsHost, Passed::default()).unwrap();
        assert_eq!(logs.sources.len(), 1);
    }

    /// A host where only the folders listed exist, and a folder fails the trust check when its
    /// name starts with `open`.
    struct Folders(&'static [&'static str]);

    impl Host for Folders {
        fn exists(&self, path: &Path) -> bool {
            path == Path::new("/") || self.0.iter().any(|dir| Path::new(dir) == path)
        }

        fn read_text(&self, _path: &Path) -> Result<String, Unread> {
            Err(Unread::Failed("no files".to_owned()))
        }

        fn trust_folder(&self, dir: &Path) -> Result<(), String> {
            let open = dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("open"));
            if open {
                Err(format!("{} is open", dir.display()))
            } else {
                Ok(())
            }
        }

        fn list_dir(&self, _path: &Path) -> Result<Vec<String>, String> {
            Err("no listing".to_owned())
        }

        fn unit_file(&self, _name: &str) -> Option<PathBuf> {
            None
        }
    }

    #[test]
    fn a_log_folder_is_refused_only_when_anyone_may_write_it_without_the_sticky_bit() {
        // (mode, refused): any owner, group writes allowed, as /var/log is root:syslog 0775.
        let cases = [
            (0o40_755, false),
            (0o40_750, false),
            (0o40_775, false),
            (0o41_777, false),
            (0o40_777, true),
            (0o40_757, true),
            (0o40_702, true),
        ];
        for (mode, refused) in cases {
            assert_eq!(open_to_others(mode), refused, "{mode:o}");
        }
    }

    #[test]
    fn a_log_folder_is_its_deepest_literal_folder_that_exists() {
        let host = Folders(&["/v", "/v/log", "/v/[old]", "/v/a*b"]);
        let cases = [
            ("/v/log/a.log", "/v/log"),
            ("/v/log/*.log", "/v/log"),
            ("/v/*/a.log", "/v"),
            ("/v/[[]old]/a.log", "/v/[old]"),
            ("/v/a[*]b/a.log", "/v/a*b"),
            ("/v/[ab]/a.log", "/v"),
            ("/v/log/new/deeper/a.log", "/v/log"),
            ("/nowhere/a.log", "/"),
            ("/a.log", "/"),
        ];
        for (pattern, want) in cases {
            assert_eq!(log_folder(&host, pattern), Path::new(want), "{pattern}");
        }
    }

    #[test]
    fn a_log_whose_folder_fails_the_check_is_dropped_and_named() {
        let host = Folders(&["/v", "/v/ok", "/v/open"]);
        let mut found = Found::default();
        found.file("access", "/v/ok/a.log".to_owned());
        found.file("access", "/v/open/a.log".to_owned());
        found.file("error", "/v/open/new/e.log".to_owned());
        let read = Passed {
            notes: vec!["a note".to_owned()],
            refused: vec!["config file /v/x.conf not read".to_owned()],
        };
        let logs = found.done(&host, read).unwrap();
        assert_eq!(logs.sources.len(), 1, "the error log had no folder left");
        let SourceSection::File(file) = &logs.sources[0].section else {
            panic!("the access log is a file")
        };
        assert_eq!(file.paths, ["/v/ok/a.log"]);
        assert_eq!(
            logs.refused,
            [
                "config file /v/x.conf not read",
                "access log /v/open/a.log not read: its folder fails the log folder check: /v/open is open",
                "error log /v/open/new/e.log not read: its folder fails the log folder check: /v/open is open",
            ]
        );

        let mut found = Found::default();
        found.file("error", "/v/open/e.log".to_owned());
        found.pass("a log goes to a remote host");
        let why = found.done(&host, Passed::default()).unwrap_err();
        assert_eq!(
            why,
            "a log goes to a remote host; error log /v/open/e.log not read: its folder fails the log folder check: /v/open is open"
        );
    }
}
