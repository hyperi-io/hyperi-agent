// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/samba.rs
// Purpose:   Samba: log file and logging from the [global] section of smb.conf
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Samba: `log file`, `logging` and `syslog only` from `[global]` in `smb.conf`.
//!
//! A `%m` or other `%` substitution in `log file` is read as a pattern, `*` for the
//! substitution. A `logging` target of `syslog` or `systemd`, or `syslog only`, is read from the
//! journal by the unit, and so is a config that names no log file. The server counts as
//! installed only when one of its units is present, because `samba-common` ships `smb.conf` to
//! client hosts. Unverified against a real install: which unit's journal holds `smbd` output
//! when no log file is set, and the default log file a daemon started with `-l` writes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{Item, Reader, name_value};
use super::{Found, Host, Layout, glob_pattern, percent_variable};

const LAYOUT: Layout = Layout {
    units: &[
        "smbd.service",
        "nmbd.service",
        "winbind.service",
        "samba-ad-dc.service",
        "smb.service",
        "nmb.service",
        "samba.service",
    ],
    flags: &["-s", "--configfile"],
    configs: &["/etc/samba/smb.conf"],
    unit_only: true,
};

/// Samba.
pub struct Samba {
    host: Arc<dyn Host>,
}

impl Samba {
    /// Samba as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Samba {
    fn id(&self) -> &'static str {
        "samba"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        LAYOUT.installed(self.host.as_ref())
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        LAYOUT.config(self.host.as_ref())
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        let host = self.host.as_ref();
        let mut reader = Reader::new(host);
        let settings = reader.settings(config, "#;", &mut |_file, line| classify(line));
        let global = |name: &str| {
            settings
                .iter()
                .rfind(|s| s.section == "global" && s.name == name)
                .map(|s| s.value.as_str())
        };
        let to_syslog = global("syslogonly").is_some_and(is_yes)
            || global("logging").is_some_and(|v| {
                v.split_whitespace()
                    .any(|t| t.starts_with("syslog") || t.starts_with("systemd"))
            });
        let log_file = global("logfile").filter(|v| !v.is_empty());
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        match log_file {
            Some(path) if path.starts_with('/') => {
                found.file("log", glob_pattern(path, percent_variable));
            }
            Some(path) => found.pass(format!("the log file `{path}` is not an absolute path")),
            None => {}
        }
        if to_syslog || log_file.is_none() {
            found.journal(&units, "Samba logs to syslog or names no log file");
        }
        found.done(reader.notes)
    }
}

fn is_yes(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "yes" | "true" | "1" | "on"
    )
}

/// A section header, or a parameter with its name lower-cased and its spaces removed.
fn classify(line: &str) -> Item {
    if let Some((group, _)) = line.strip_prefix('[').and_then(|l| l.split_once(']')) {
        return Item::Section(group.trim().to_ascii_lowercase());
    }
    match name_value(line) {
        Some((name, value)) => Item::Setting(name.to_ascii_lowercase().replace(' ', ""), value),
        None => Item::Skip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_name_is_lower_cased_and_a_section_is_a_header() {
        assert_eq!(classify("[Global]"), Item::Section("global".into()));
        assert_eq!(
            classify("Log File = /var/log/samba/log.%m"),
            Item::Setting("logfile".into(), "/var/log/samba/log.%m".into())
        );
        assert_eq!(classify("workgroup"), Item::Skip);
    }
}
