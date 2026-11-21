// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/nginx.rs
// Purpose:   nginx: error_log and access_log from nginx.conf and what it includes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! nginx: `error_log` and `access_log` from `nginx.conf`, with every `include` followed.
//!
//! The config is the unit's `-c` file, else the distro's. A log under a `$variable` is read as
//! a pattern, `*` for the variable. A `stderr` or local `syslog:` target is read from the
//! journal by the unit. The compiled-in default log paths are not read: a config naming no
//! `error_log` has no error source. Unverified against a real install: the journal path for
//! `syslog:server=unix:/dev/log`, and how an `if=` condition on `access_log` changes what a
//! file holds.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, Logs, Service};

use super::conf::walk_blocks;
use super::{Found, Host, Layout, dollar_variable, glob_pattern};

const LAYOUT: Layout = Layout {
    units: &["nginx.service"],
    flags: &["-c"],
    configs: &[
        "/etc/nginx/nginx.conf",
        "/usr/local/nginx/conf/nginx.conf",
        "/usr/local/etc/nginx/nginx.conf",
    ],
    unit_only: false,
};

/// The syslog sockets journald reads.
const JOURNAL_SOCKETS: &[&str] = &["unix:/dev/log", "unix:/run/systemd/journal/dev-log"];

/// nginx.
pub struct Nginx {
    host: Arc<dyn Host>,
}

impl Nginx {
    /// nginx as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Nginx {
    fn id(&self) -> &'static str {
        "nginx"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        LAYOUT.installed(self.host.as_ref())
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        LAYOUT.config(self.host.as_ref())
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        let host = self.host.as_ref();
        let mut directives: Vec<(&'static str, Vec<String>)> = Vec::new();
        let passed = walk_blocks(
            host,
            config,
            false,
            &mut |node, _| match node.name.as_str() {
                "error_log" => directives.push(("error", node.args.clone())),
                "access_log" => directives.push(("access", node.args.clone())),
                _ => {}
            },
        );
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        for (part, args) in directives {
            route(&mut found, part, &args, &units);
        }
        found.done(host, passed)
    }
}

fn route(found: &mut Found, part: &'static str, args: &[String], units: &[String]) {
    let Some(target) = args.first() else {
        return;
    };
    if target == "off" {
        return;
    }
    if target == "stderr" {
        found.journal(units, &format!("{part}_log is stderr"));
    } else if let Some(params) = target.strip_prefix("syslog:") {
        let server = params.split(',').find_map(|p| p.strip_prefix("server="));
        match server {
            Some(socket) if JOURNAL_SOCKETS.contains(&socket) => {
                found.journal(units, &format!("{part}_log goes to {socket}"));
            }
            _ => found.pass(format!(
                "{part}_log goes to syslog `{params}`, which the agent cannot read"
            )),
        }
    } else if target.starts_with("memory:") {
        found.pass(format!("{part}_log is in memory"));
    } else if target.starts_with('/') {
        found.file(part, glob_pattern(target, dollar_variable));
    } else {
        found.pass(format!(
            "{part}_log `{target}` is relative to nginx's prefix, which the config does not name"
        ));
    }
}
