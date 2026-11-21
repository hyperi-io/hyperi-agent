// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/postfix.rs
// Purpose:   Postfix: maillog_file from main.cf, else the journal of its units
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Postfix: `maillog_file` from `main.cf`.
//!
//! Postfix 3.4 and later write the mail log to the file `maillog_file` names, and log to syslog
//! when it is empty, which is read from the journal by the `postfix` unit and the `postfix@-`
//! instance Debian runs the daemons under. A `$name` in the value is filled from the other
//! `main.cf` settings. Unverified against a real install: that the daemons' entries carry the
//! unit named here on every distro, and the `maillog_file_prefixes` the other Postfix tools
//! apply before writing the file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, Logs, Service, escape_glob};

use super::conf::{Passed, Unset, name_value, substitute};
use super::{Found, Host, Layout, present};

const LAYOUT: Layout = Layout {
    units: &["postfix.service"],
    flags: &[],
    configs: &["/etc/postfix/main.cf"],
    unit_only: false,
};

/// The template Debian runs each Postfix instance from. The default instance is `postfix@-`.
const INSTANCE_UNIT: &str = "postfix@.service";

/// Postfix.
pub struct Postfix {
    host: Arc<dyn Host>,
}

impl Postfix {
    /// Postfix as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Postfix {
    fn id(&self) -> &'static str {
        "postfix"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        LAYOUT.installed(self.host.as_ref())
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        LAYOUT.config(self.host.as_ref())
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        let host = self.host.as_ref();
        let text = host
            .read_text(config)
            .map_err(|why| format!("{}: {why}", config.display()))?;
        let settings = main_cf(&text);
        let mut found = Found::default();
        if let Some(raw) = settings.get("maillog_file").filter(|v| !v.is_empty()) {
            let value = substitute(raw, &|name| settings.get(name).cloned(), Unset::Fail);
            match value.filter(|v| v.starts_with('/')) {
                Some(path) => found.file("mail", escape_glob(&path)),
                None => found.pass(format!(
                    "maillog_file `{raw}` is not an absolute path made of settings main.cf gives"
                )),
            }
        } else {
            let mut units = LAYOUT.present_units(host);
            if !present(host, &[INSTANCE_UNIT]).is_empty() {
                units.push("postfix@-.service".to_owned());
            }
            found.journal(&units, "maillog_file is empty, so Postfix logs to syslog");
        }
        found.done(host, Passed::default())
    }
}

/// The settings of a `main.cf`: `name = value` lines, a line that starts with white space
/// continuing the one before, and a later setting replacing an earlier. Only a line that starts
/// with `#` is a comment.
fn main_cf(text: &str) -> BTreeMap<String, String> {
    let mut logical: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        match logical.last_mut() {
            Some(last) if line.starts_with([' ', '\t']) => {
                last.push(' ');
                last.push_str(line.trim());
            }
            _ => logical.push(line.trim().to_owned()),
        }
    }
    logical.iter().filter_map(|line| name_value(line)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn main_cf_joins_continuations_and_keeps_the_last_setting() {
        let text =
            "# c\nmyhostname = a\n  .example\nmaillog_file = /v/a\nmaillog_file = $data/m.log\n\n";
        let settings = main_cf(text);
        assert_eq!(settings["myhostname"], "a .example");
        assert_eq!(settings["maillog_file"], "$data/m.log");
    }
}
