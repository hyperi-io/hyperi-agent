// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/squid.rs
// Purpose:   Squid: access_log and cache_log from squid.conf, or the default it documents
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Squid: `access_log` and `cache_log` from `squid.conf`, with `include` followed.
//!
//! A stock `squid.conf` sets neither and documents each default in a `#Default:` comment under
//! its `TAG:` heading, which is where the compiled-in path is read from. A `syslog:` access log
//! is read from the journal by the unit, and `none`, `tcp:` and `udp:` targets are passed over.
//! Unverified against a real install: that every distro's `squid.conf` keeps those comments (a
//! trimmed config has none, so such a host needs `discover.overrides.squid.paths`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{Item, Reader, dir_of, escape_glob, resolve, words};
use super::{Found, Host, Layout};

const LAYOUT: Layout = Layout {
    units: &["squid.service"],
    flags: &["-f"],
    configs: &["/etc/squid/squid.conf", "/usr/local/squid/etc/squid.conf"],
    unit_only: false,
};

/// Lines of a `TAG:` block searched for its `#Default:`.
const TAG_LINES: usize = 400;

/// Squid.
pub struct Squid {
    host: Arc<dyn Host>,
}

impl Squid {
    /// Squid as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Squid {
    fn id(&self) -> &'static str {
        "squid"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        LAYOUT.installed(self.host.as_ref())
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        LAYOUT.config(self.host.as_ref())
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        let host = self.host.as_ref();
        let dir = dir_of(config);
        let mut reader = Reader::new(host);
        let settings = reader.settings(config, "#", &mut |_file, line| {
            let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            match name.to_ascii_lowercase().as_str() {
                "include" => Item::Include {
                    patterns: words(rest)
                        .first()
                        .map(|p| resolve(dir, p))
                        .into_iter()
                        .collect(),
                    required: true,
                },
                lower @ ("access_log" | "cache_log") => {
                    Item::Setting(lower.to_owned(), rest.trim().to_owned())
                }
                _ => Item::Skip,
            }
        });
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        for (part, tag) in [("access", "access_log"), ("cache", "cache_log")] {
            let mut values: Vec<String> = settings
                .iter()
                .filter(|s| s.name == tag)
                .map(|s| s.value.clone())
                .collect();
            if values.is_empty() {
                let text = host.read_text(config).unwrap_or_default();
                match documented_default(&text, tag) {
                    Some(value) => values.push(value),
                    None => found.pass(format!(
                        "{tag} is not set and {} documents no default for it",
                        config.display()
                    )),
                }
            }
            for value in values {
                route(&mut found, part, tag, &words(&value), &units);
            }
        }
        found.done(reader.notes)
    }
}

fn route(found: &mut Found, part: &'static str, tag: &str, args: &[String], units: &[String]) {
    let Some(target) = args.first() else {
        return;
    };
    if target == "none" {
        return;
    }
    let path = target
        .strip_prefix("daemon:")
        .or_else(|| target.strip_prefix("stdio:"))
        .unwrap_or(target);
    if target.starts_with("syslog:") {
        found.journal(units, &format!("{tag} is {target}"));
    } else if path.starts_with('/') {
        found.file(part, escape_glob(path));
    } else {
        found.pass(format!("{tag} `{target}` is not a file the agent can read"));
    }
}

/// The value a `squid.conf` documents as the default of `tag`: the line after `#Default:` in
/// the `TAG:` block, without its leading name.
fn documented_default(text: &str, tag: &str) -> Option<String> {
    let mut lines = text.lines().map(|l| l.trim_start_matches('#').trim());
    lines.find(|line| line.strip_prefix("TAG:").is_some_and(|t| t.trim() == tag))?;
    for _ in 0..TAG_LINES {
        let line = lines.next()?;
        if line.starts_with("TAG:") {
            return None;
        }
        if line == "Default:" {
            let next = lines.next()?;
            return next
                .strip_prefix(tag)
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map(|rest| rest.trim().to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_documented_default_is_the_line_after_its_heading() {
        let text = "#  TAG: cache_store_log\n#\tx\n#Default:\n# none\n\n#  TAG: access_log\n#\tdoc\n#Default:\n# access_log daemon:/var/log/squid/access.log squid\n#Default Doc:\n#  TAG: cache_log\n#Default:\n# cache_log /var/log/squid/cache.log\n";
        assert_eq!(
            documented_default(text, "access_log").as_deref(),
            Some("daemon:/var/log/squid/access.log squid")
        );
        assert_eq!(
            documented_default(text, "cache_log").as_deref(),
            Some("/var/log/squid/cache.log")
        );
        assert_eq!(documented_default(text, "cache_store_log"), None);
        assert_eq!(documented_default(text, "logfile_daemon"), None);
        assert_eq!(
            documented_default("#  TAG: access_log\n#  TAG: x\n", "access_log"),
            None
        );
    }
}
