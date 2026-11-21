// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/bind.rs
// Purpose:   BIND: the logging channels named.conf routes categories to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! BIND: the `logging` channels in `named.conf`, with `include` followed.
//!
//! A channel is read only when a `category` sends to it. A `file` channel is a file source, and a
//! `syslog` or `stderr` channel is the journal of the unit. With no `category default`, BIND
//! logs that category to its built-in `default_syslog`, so the journal is read too. A relative
//! `file` is read against the `directory` option. Unverified against a real install: the
//! `named.run` file the built-in `default_debug` channel writes at a debug level, which is not
//! read, and a chroot'd `named`, whose files sit under the chroot.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agent_core::catalogue::Handler;
use agent_core::catalogue::conf::{Node, walk_blocks};
use agent_core::discover::{Installed, Logs, escape_glob};

use super::{Found, Host, absolute, present};

/// The systemd units of BIND, whose journal holds its syslog and stderr channels.
const UNITS: &[&str] = &["named.service", "bind9.service", "named-chroot.service"];

/// Where a channel writes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Channel {
    File(String),
    Syslog,
    Stderr,
    Null,
}

/// BIND.
pub struct Bind;

impl Handler for Bind {
    fn logs_from(
        &self,
        host: &dyn Host,
        _installed: &Installed,
        config: &Path,
    ) -> Result<Logs, String> {
        let mut channels: BTreeMap<String, Channel> = BTreeMap::new();
        let mut categories: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut directory: Option<PathBuf> = None;
        let passed = walk_blocks(host, config, true, &mut |node, context| {
            if !context.is_empty() {
                return;
            }
            match node.name.as_str() {
                "logging" => read_logging(node, &mut channels, &mut categories),
                "options" => {
                    let named = node.children.iter().find(|child| child.name == "directory");
                    if let Some(dir) = named.and_then(|child| child.args.first()) {
                        directory = Some(PathBuf::from(dir));
                    }
                }
                _ => {}
            }
        });
        let units = present(host, UNITS);
        let mut found = Found::default();
        route(
            &mut found,
            &channels,
            &categories,
            directory.as_deref(),
            &units,
        );
        found.done(host, passed)
    }
}

fn read_logging(
    logging: &Node,
    channels: &mut BTreeMap<String, Channel>,
    categories: &mut BTreeMap<String, Vec<String>>,
) {
    for child in &logging.children {
        let Some(name) = child.args.first() else {
            continue;
        };
        match child.name.as_str() {
            "channel" => {
                if let Some(channel) = child.children.iter().find_map(destination) {
                    channels.insert(name.clone(), channel);
                }
            }
            "category" => {
                let sent = child.children.iter().map(|c| c.name.clone());
                categories.entry(name.clone()).or_default().extend(sent);
            }
            _ => {}
        }
    }
}

fn destination(node: &Node) -> Option<Channel> {
    match node.name.as_str() {
        "file" => node.args.first().map(|path| Channel::File(path.clone())),
        "syslog" => Some(Channel::Syslog),
        "stderr" => Some(Channel::Stderr),
        "null" => Some(Channel::Null),
        _ => None,
    }
}

fn route(
    found: &mut Found,
    channels: &BTreeMap<String, Channel>,
    categories: &BTreeMap<String, Vec<String>>,
    directory: Option<&Path>,
    units: &[String],
) {
    let builtin = |name: &str| match name {
        "default_syslog" => Some(Channel::Syslog),
        "default_stderr" => Some(Channel::Stderr),
        "null" => Some(Channel::Null),
        _ => None,
    };
    if !categories.contains_key("default") {
        found.journal(
            units,
            "no category default, so BIND logs it to default_syslog",
        );
    }
    for name in categories.values().flatten() {
        let Some(channel) = channels.get(name).cloned().or_else(|| builtin(name)) else {
            continue;
        };
        match channel {
            Channel::Syslog | Channel::Stderr => {
                found.journal(units, &format!("channel {name} writes to syslog or stderr"));
            }
            Channel::File(path) => match absolute(&path, directory, "channel file") {
                Ok(path) => found.file("log", escape_glob(&path.display().to_string())),
                Err(why) => found.pass(why),
            },
            Channel::Null => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::FsHost;
    use super::*;
    use agent_core::catalogue::conf::Passed;

    #[test]
    fn a_category_with_no_default_adds_the_journal_and_a_null_channel_adds_nothing() {
        let channels = BTreeMap::from([("a".to_owned(), Channel::Null)]);
        let categories = BTreeMap::from([("queries".to_owned(), vec!["a".to_owned()])]);
        let mut found = Found::default();
        route(
            &mut found,
            &channels,
            &categories,
            None,
            &["named.service".to_owned()],
        );
        let logs = found.done(&FsHost, Passed::default()).unwrap().sources;
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].part, "journal");
    }
}
