// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/dovecot.rs
// Purpose:   Dovecot: log_path, info_log_path and debug_log_path from the config
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Dovecot: `log_path`, `info_log_path` and `debug_log_path` from `dovecot.conf`, with
//! `!include` and `!include_try` followed, relative to the file that includes.
//!
//! Only top-level settings are read. `log_path` is `syslog` when unset, `info_log_path` follows
//! `log_path` and `debug_log_path` follows `info_log_path`. `syslog`, `/dev/stderr` and
//! `/dev/stdout` are read from the journal by the unit. Unverified against a real install: that
//! every distro's unit leaves `/dev/stderr` going to the journal.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{Item, Reader, dir_of, escape_glob, name_value, resolve};
use super::{Found, Host, Layout};

const LAYOUT: Layout = Layout {
    units: &["dovecot.service"],
    flags: &[],
    configs: &["/etc/dovecot/dovecot.conf"],
    unit_only: false,
};

/// Dovecot.
pub struct Dovecot {
    host: Arc<dyn Host>,
}

impl Dovecot {
    /// Dovecot as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Dovecot {
    fn id(&self) -> &'static str {
        "dovecot"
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
        let mut depth = 0_usize;
        let settings = reader.settings(config, "#", &mut |file, line| {
            classify(file, line, &mut depth)
        });
        let values: BTreeMap<&str, &str> = settings
            .iter()
            .filter(|s| !s.value.is_empty())
            .map(|s| (s.name.as_str(), s.value.as_str()))
            .collect();
        let log = values.get("log_path").copied().unwrap_or("syslog");
        let info = values.get("info_log_path").copied().unwrap_or(log);
        let debug = values.get("debug_log_path").copied().unwrap_or(info);
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        for target in [log, info, debug] {
            if matches!(target, "syslog" | "/dev/stderr" | "/dev/stdout") {
                found.journal(&units, &format!("a log path is {target}"));
            } else if target.starts_with('/') {
                found.file("log", escape_glob(target));
            } else {
                found.pass(format!(
                    "log path `{target}` is relative, which Dovecot does not allow"
                ));
            }
        }
        found.done(reader.notes)
    }
}

fn classify(file: &Path, line: &str, depth: &mut usize) -> Item {
    let dir = dir_of(file);
    if line.ends_with('{') {
        *depth += 1;
        return Item::Skip;
    }
    if line == "}" {
        *depth = depth.saturating_sub(1);
        return Item::Skip;
    }
    if let Some(rest) = line.strip_prefix("!include_try") {
        return Item::Include {
            patterns: vec![resolve(dir, rest.trim())],
            required: false,
        };
    }
    if let Some(rest) = line.strip_prefix("!include") {
        return Item::Include {
            patterns: vec![resolve(dir, rest.trim())],
            required: true,
        };
    }
    match (*depth, name_value(line)) {
        (0, Some((name, value))) => Item::Setting(name, value),
        _ => Item::Skip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_top_level_setting_is_read_and_a_section_is_skipped() {
        let file = Path::new("/etc/dovecot/dovecot.conf");
        let mut depth = 0;
        let lines = [
            (
                "log_path = /v/d.log",
                Item::Setting("log_path".into(), "/v/d.log".into()),
            ),
            ("service imap-login {", Item::Skip),
            ("log_path = /v/inner", Item::Skip),
            ("}", Item::Skip),
            (
                "info_log_path=syslog",
                Item::Setting("info_log_path".into(), "syslog".into()),
            ),
            (
                "!include_try local.conf",
                Item::Include {
                    patterns: vec![PathBuf::from("/etc/dovecot/local.conf")],
                    required: false,
                },
            ),
        ];
        for (line, want) in lines {
            assert_eq!(classify(file, line, &mut depth), want, "{line}");
        }
    }
}
