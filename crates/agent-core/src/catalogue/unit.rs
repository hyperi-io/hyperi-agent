// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/unit.rs
// Purpose:   What a systemd unit says about the service it runs: its environment and arguments
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a systemd unit says about the service it runs.
//!
//! The unit's `ExecStart` names the config the daemon is started with, and its `Environment`
//! settings fill in the `$VAR` references in it. Drop-ins under `/etc/systemd/system/<unit>.d`
//! are read after the unit. An `EnvironmentFile` is not read.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::conf::{Unset, has_extension, logical_lines, refusal, substitute, unquote, words};
use super::found::dollar_variable;
use super::probe::{Probe, Unread};

/// The folder of administrator drop-ins for a unit.
const DROP_IN_ROOT: &str = "/etc/systemd/system";

/// The folder of links to the units a boot starts.
const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";

/// The file of the unit `name`: its own, or for an instance such as `postfix@-.service` the file
/// of its template, `postfix@.service`.
#[must_use]
pub fn unit_file(host: &dyn Probe, name: &str) -> Option<PathBuf> {
    host.unit_file(name).or_else(|| {
        let (stem, rest) = name.split_once('@')?;
        let (_, kind) = rest.rsplit_once('.')?;
        host.unit_file(&format!("{stem}@.{kind}"))
    })
}

/// The units of `names` a boot starts, or all of them when it starts none. A package can install
/// a unit the host doesn't run, as RKE2's does its agent on a server.
#[must_use]
pub fn enabled(host: &dyn Probe, names: Vec<String>) -> Vec<String> {
    let starts = |name: &String| host.exists(&Path::new(WANTS).join(name));
    if names.iter().any(starts) {
        names.into_iter().filter(starts).collect()
    } else {
        names
    }
}

/// The `NAME=value` lines of an environment file. A value in quotes loses them.
fn env_settings(text: &str) -> impl Iterator<Item = (String, String)> {
    logical_lines(text, "#;").into_iter().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        Some((name.trim().to_owned(), unquote(value.trim())))
    })
}

/// A unit's start command and environment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The words of the last `ExecStart` line, before `$VAR` expansion.
    pub exec_start: Vec<String>,
    /// Every `Environment` setting, later ones replacing earlier.
    pub env: BTreeMap<String, String>,
    /// Each unit file, drop-in or environment file not read, and why.
    pub refused: Vec<String>,
    /// The files `EnvironmentFile` names. Their settings replace those of `Environment`.
    env_files: Vec<PathBuf>,
}

impl Unit {
    /// The unit `name`, or `None` when the host has no such unit file.
    #[must_use]
    pub fn read(host: &dyn Probe, name: &str) -> Option<Self> {
        let main = unit_file(host, name)?;
        let mut unit = Self::default();
        unit.apply_file(host, &main);
        let drop_in = Path::new(DROP_IN_ROOT).join(format!("{name}.d"));
        for file in host.list_dir(&drop_in).unwrap_or_default() {
            if has_extension(&file, "conf") {
                unit.apply_file(host, &drop_in.join(file));
            }
        }
        for file in std::mem::take(&mut unit.env_files) {
            match host.read_text(&file) {
                Ok(text) => unit.env.extend(env_settings(&text)),
                Err(Unread::Untrusted(why)) => unit.refused.push(refusal(&file, &why)),
                // One that is missing is allowed with a `-`, and without it the unit doesn't start.
                Err(Unread::Failed(_)) => {}
            }
        }
        Some(unit)
    }

    fn apply_file(&mut self, host: &dyn Probe, path: &Path) {
        match host.read_text(path) {
            Ok(text) => self.apply(&text),
            Err(Unread::Untrusted(why)) => self.refused.push(refusal(path, &why)),
            Err(why @ Unread::Failed(_)) => {
                self.refused
                    .push(format!("unit file {} not read: {why}", path.display()));
            }
        }
    }

    fn apply(&mut self, text: &str) {
        // systemd skips a comment line inside a continued line too.
        let kept: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with(['#', ';']))
            .flat_map(|line| [line, "\n"])
            .collect();
        for line in logical_lines(&kept, "") {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "ExecStart" => {
                    let command = value.trim_start_matches(['-', '@', '+', '!', ':']);
                    self.exec_start = words(command);
                }
                "Environment" if value.is_empty() => self.env.clear(),
                "Environment" => {
                    for pair in words(value) {
                        if let Some((name, val)) = pair.split_once('=') {
                            self.env.insert(name.to_owned(), val.to_owned());
                        }
                    }
                }
                "EnvironmentFile" if value.is_empty() => self.env_files.clear(),
                "EnvironmentFile" => {
                    self.env_files
                        .push(PathBuf::from(value.trim_start_matches('-')));
                }
                _ => {}
            }
        }
    }

    /// The first argument one of `flags` has in the start command, when it is an absolute path.
    #[must_use]
    pub fn path_after(&self, flags: &[&str]) -> Option<PathBuf> {
        let first = self.args_after(flags).into_iter().next()?;
        first.starts_with('/').then(|| PathBuf::from(first))
    }

    /// Each argument one of `flags` has in the start command, in order, as `-c path`,
    /// `--config path` or `--config=path`. A `$VAR` is filled from the unit's environment, and
    /// one that is a whole word becomes an argument for each word it holds, as systemd does.
    #[must_use]
    pub fn args_after(&self, flags: &[&str]) -> Vec<String> {
        let args: Vec<Option<String>> = self
            .exec_start
            .iter()
            .flat_map(|word| {
                let filled = substitute(word, &|name| self.env.get(name).cloned(), Unset::Fail);
                let name = dollar_variable(word);
                let whole = name > 0 && name == word.len() && !word.starts_with("${");
                match filled {
                    Some(text) if whole => text
                        .split_whitespace()
                        .map(|arg| Some(arg.to_owned()))
                        .collect(),
                    filled => vec![filled],
                }
            })
            .collect();
        let after = |(i, word): (usize, &Option<String>)| {
            let word = word.as_deref()?;
            flags.iter().find_map(|flag| {
                if word == *flag {
                    args.get(i + 1).cloned().flatten()
                } else {
                    word.strip_prefix(&format!("{flag}=")).map(str::to_owned)
                }
            })
        };
        args.iter().enumerate().filter_map(after).collect()
    }

    /// The value of the environment variable `name`.
    #[must_use]
    pub fn var(&self, name: &str) -> Option<&str> {
        self.env.get(name).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(text: &str) -> Unit {
        let mut unit = Unit::default();
        unit.apply(text);
        unit
    }

    #[test]
    fn an_environment_file_sets_names_with_or_without_quotes() {
        let text = "# c\n; c\nA=1 2\nB = \"3 4\"\nC='5'\nno setting\nD=\n";
        let read: Vec<(String, String)> = env_settings(text).collect();
        let want = [("A", "1 2"), ("B", "3 4"), ("C", "5"), ("D", "")];
        assert_eq!(read, want.map(|(k, v)| (k.to_owned(), v.to_owned())));
    }

    #[test]
    fn the_config_flag_is_found_in_each_shape_the_unit_may_use() {
        let cases: [(&str, Option<&str>); 13] = [
            (
                "[Service]\nExecStart=/usr/sbin/nginx -c /etc/nginx/n.conf -g 'daemon on;'\n",
                Some("/etc/nginx/n.conf"),
            ),
            (
                "ExecStart=-/usr/sbin/squid --foreground -f /etc/squid/s.conf\n",
                Some("/etc/squid/s.conf"),
            ),
            (
                "ExecStart=/usr/sbin/x --config=/etc/x.conf\n",
                Some("/etc/x.conf"),
            ),
            (
                "Environment=\"CONFIG=/etc/haproxy/haproxy.cfg\" PIDFILE=/run/h.pid\nExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p $PIDFILE\n",
                Some("/etc/haproxy/haproxy.cfg"),
            ),
            (
                "ExecStart=/usr/sbin/x \\\n# note\n ; another\n  -c /etc/x.conf\n",
                Some("/etc/x.conf"),
            ),
            (
                "Environment=\"OPTS=-q -c /etc/x.conf\"\nExecStart=/usr/sbin/x $OPTS\n",
                Some("/etc/x.conf"),
            ),
            (
                "Environment=\"OPTS=-c /etc/x.conf\"\nExecStart=/usr/sbin/x ${OPTS}\n",
                None,
            ),
            (
                "Environment=C=/etc/x.conf\nEnvironment=\nExecStart=/usr/sbin/x -c $C\n",
                None,
            ),
            ("ExecStart=/usr/sbin/haproxy -f ${CONFIG}\n", None),
            (
                "ExecStart=/usr/sbin/x -c $NOPE -f /etc/x.conf\n",
                Some("/etc/x.conf"),
            ),
            ("ExecStart=/usr/sbin/x -c $NOPE /etc/other.conf\n", None),
            ("ExecStart=/usr/sbin/x -c relative.conf\n", None),
            ("ExecStart=/usr/sbin/x\n", None),
        ];
        for (text, want) in cases {
            assert_eq!(
                unit(text).path_after(&["-c", "-f", "--config"]),
                want.map(PathBuf::from),
                "{text}"
            );
        }
    }

    #[test]
    fn a_later_exec_start_replaces_an_earlier_one() {
        let u = unit(
            "ExecStart=/a -c /one\nExecStart=/a -c /two\nEnvironment=A=1\nEnvironment=A=2 B=3\n",
        );
        assert_eq!(u.path_after(&["-c"]), Some(PathBuf::from("/two")));
        assert_eq!((u.var("A"), u.var("B")), (Some("2"), Some("3")));
        let u = unit("Environment=D=/two\nExecStart=/a -f /one -f $D --file=three -f $NONE\n");
        assert_eq!(u.args_after(&["-f", "--file"]), ["/one", "/two", "three"]);
        let u = unit("ExecStart=/a -f \"\" --file /one\n");
        assert_eq!(u.args_after(&["-f", "--file"]), ["", "/one"]);
    }
}
