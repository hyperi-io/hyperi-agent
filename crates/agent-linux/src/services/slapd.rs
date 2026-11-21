// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/slapd.rs
// Purpose:   OpenLDAP slapd: olcLogFile or logfile from its config, else the journal
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `OpenLDAP` `slapd`: `olcLogFile` in the `cn=config` database, or `logfile` in `slapd.conf`.
//!
//! The config is the unit's `-F` folder or `-f` file, else the distro's. `slapd` always logs to
//! syslog unless `olcLogFileOnly` (`logfile-only`) is on, so the journal is read by the unit,
//! and a named log file is read as well. Unverified against a real install: that the `slapd`
//! unit's syslog entries carry its unit name on every distro, and a config whose `cn=config`
//! database is held in `slapd.d` files other than `cn=config.ldif`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, Logs, Service, escape_glob};

use super::conf::{Passed, logical_lines, words};
use super::{Found, Host, Layout};

const LAYOUT: Layout = Layout {
    units: &["slapd.service"],
    flags: &["-F", "-f"],
    configs: &[
        "/etc/ldap/slapd.d",
        "/etc/openldap/slapd.d",
        "/etc/ldap/slapd.conf",
        "/etc/openldap/slapd.conf",
    ],
    unit_only: false,
};

/// The file of a `slapd.d` folder that holds the global settings.
const GLOBAL_LDIF: &str = "cn=config.ldif";

/// `OpenLDAP` `slapd`.
pub struct Slapd {
    host: Arc<dyn Host>,
}

impl Slapd {
    /// `slapd` as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Slapd {
    fn id(&self) -> &'static str {
        "slapd"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        LAYOUT.installed(self.host.as_ref())
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        LAYOUT.config(self.host.as_ref())
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        let host = self.host.as_ref();
        let file = if host.list_dir(config).is_ok() {
            config.join(GLOBAL_LDIF)
        } else {
            config.to_path_buf()
        };
        let text = host
            .read_text(&file)
            .map_err(|why| format!("{}: {why}", file.display()))?;
        let (log_file, file_only) = if file.extension().is_some_and(|e| e == "ldif") {
            from_ldif(&text)
        } else {
            from_conf(&text)
        };
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        if let Some(path) = log_file {
            if path.starts_with('/') {
                found.file("log", escape_glob(&path));
            } else {
                found.pass(format!("the log file `{path}` is not an absolute path"));
            }
        }
        if !file_only {
            found.journal(
                &units,
                "slapd logs to syslog unless it is set to log to a file only",
            );
        }
        found.done(host, Passed::default())
    }
}

fn is_on(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "true" | "on" | "yes" | "1"
    )
}

/// The log file and the log-file-only flag from LDIF text.
fn from_ldif(text: &str) -> (Option<String>, bool) {
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        match (lines.last_mut(), line.strip_prefix(' ')) {
            (Some(last), Some(more)) => last.push_str(more),
            _ => lines.push(line.to_owned()),
        }
    }
    let (mut file, mut only) = (None, false);
    for line in &lines {
        match line.split_once(':') {
            Some(("olcLogFile", value)) => file = Some(value.trim().to_owned()),
            Some(("olcLogFileOnly", value)) => only = is_on(value.trim()),
            _ => {}
        }
    }
    (file, only)
}

/// The log file and the log-file-only flag from `slapd.conf` text.
fn from_conf(text: &str) -> (Option<String>, bool) {
    let (mut file, mut only) = (None, false);
    for line in logical_lines(text, "#") {
        let parts = words(&line);
        match (
            parts.first().map(|w| w.to_ascii_lowercase()).as_deref(),
            parts.get(1),
        ) {
            (Some("logfile"), Some(path)) => file = Some(path.clone()),
            (Some("logfile-only"), Some(value)) => only = is_on(value),
            _ => {}
        }
    }
    (file, only)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_file_comes_from_ldif_or_slapd_conf() {
        let ldif = "# AUTO-GENERATED\ndn: cn=config\nolcLogLevel: stats\nolcLogFile: /var/log/\n slapd.log\nolcLogFileOnly: TRUE\n";
        assert_eq!(
            from_ldif(ldif),
            (Some("/var/log/slapd.log".to_owned()), true)
        );
        assert_eq!(
            from_ldif("dn: cn=config\nolcLogLevel: 256\n"),
            (None, false)
        );

        let conf = "# c\nloglevel 256\nlogfile \"/var/log/slapd.log\"\nlogfile-only on\n";
        assert_eq!(
            from_conf(conf),
            (Some("/var/log/slapd.log".to_owned()), true)
        );
        assert_eq!(from_conf("loglevel 256\n"), (None, false));
    }
}
