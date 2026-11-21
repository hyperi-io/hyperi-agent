// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/haproxy.rs
// Purpose:   HAProxy: its syslog targets from haproxy.cfg, read from the journal where local
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `HAProxy`: the `log` targets in `haproxy.cfg`.
//!
//! `HAProxy` writes no log file. A `log` target that is the local syslog socket (`/dev/log`) or
//! `stdout` or `stderr` is read from the journal by the unit. A target on another host is passed
//! over. Unverified against a real install: Debian's package sets `chroot` and has rsyslog own
//! `/var/lib/haproxy/dev/log`, so the entries then reach rsyslog's own file and not the
//! journal. The config does not name that file, so it needs `discover.overrides.haproxy.paths`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{Item, Reader, words};
use super::{Found, Host, Layout};

const LAYOUT: Layout = Layout {
    units: &["haproxy.service"],
    flags: &["-f"],
    configs: &["/etc/haproxy/haproxy.cfg"],
    unit_only: false,
};

/// The syslog sockets journald reads, and the streams a unit's output goes to the journal from.
const LOCAL_TARGETS: &[&str] = &[
    "/dev/log",
    "unix@/dev/log",
    "/run/systemd/journal/dev-log",
    "unix@/run/systemd/journal/dev-log",
    "stdout",
    "stderr",
    "fd@1",
    "fd@2",
];

/// `HAProxy`.
pub struct HaProxy {
    host: Arc<dyn Host>,
}

impl HaProxy {
    /// `HAProxy` as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for HaProxy {
    fn id(&self) -> &'static str {
        "haproxy"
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
        let settings = reader.settings(config, "#", &mut |_file, line| {
            let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            if name == "log" {
                Item::Setting("log".into(), rest.trim().to_owned())
            } else {
                Item::Skip
            }
        });
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        for target in settings
            .iter()
            .filter_map(|s| words(&s.value).into_iter().next())
        {
            if target == "global" {
                continue;
            }
            if LOCAL_TARGETS.contains(&target.as_str()) {
                found.journal(&units, &format!("log {target}"));
            } else {
                found.pass(format!(
                    "log {target} is not the local syslog socket, so the agent cannot read it"
                ));
            }
        }
        found.done(reader.notes)
    }
}
