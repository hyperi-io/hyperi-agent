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
//! settings fill in the `$VAR` references in it. Its drop-ins are read after the unit, then each
//! `EnvironmentFile`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::conf::{
    Unset, has_extension, has_wildcard, logical_lines, name_value, refusal, substitute, words,
};
use super::found::dollar_variable;
use super::probe::{Probe, Unread};

/// The folders with a unit's drop-ins. A file in the first of them hides one of its name in the
/// rest.
const DROP_IN_ROOTS: [&str; 6] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Most environment files read for one unit.
const MAX_ENV_FILES: usize = 64;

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

/// The names of the folders with drop-ins for the unit `name`, the most particular first: its
/// own, its template's, then `a-b-.service.d` and `a-.service.d` for `a-b-c.service`.
fn drop_in_names(name: &str) -> Vec<String> {
    let mut names = vec![format!("{name}.d")];
    let Some((stem, kind)) = name.rsplit_once('.') else {
        return names;
    };
    let mut stem = stem;
    if let Some((template, _)) = stem.split_once('@') {
        names.push(format!("{template}@.{kind}.d"));
        stem = template;
    }
    let dashes = stem.rmatch_indices('-').map(|(at, _)| &stem[..=at]);
    names.extend(dashes.map(|prefix| format!("{prefix}.{kind}.d")));
    names
}

/// The units of `names` a boot starts, or all of them when it starts none.
///
/// A package can install a unit the host doesn't run, as RKE2's does its agent on a server.
/// `systemctl` leaves the boot link of a unit it masks.
#[must_use]
pub fn enabled(host: &dyn Probe, names: Vec<String>) -> Vec<String> {
    let starts = |name: &String| {
        host.exists(&Path::new(WANTS).join(name)) && unit_file(host, name).is_some()
    };
    if names.iter().any(starts) {
        names.into_iter().filter(starts).collect()
    } else {
        names
    }
}

/// The lines of an environment file that have the whole of their value, and whether that is all
/// of them. A quote that starts a value can close on a later line.
fn whole_lines(text: &str) -> (String, bool) {
    let (mut kept, mut is_whole) = (String::new(), true);
    let mut open: Option<char> = None;
    for line in text.lines() {
        if let Some(quote) = open {
            open = (!closes(line, quote)).then_some(quote);
            continue;
        }
        let set = line.trim();
        if !set.starts_with(['#', ';']) {
            let value = set.split_once('=').map_or("", |(_, value)| value.trim());
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
            open = quote.filter(|quote| !closes(&value[1..], *quote));
            is_whole &= open.is_none() && (quote.is_some() || !set.ends_with('\\'));
        }
        if open.is_none() {
            kept.extend([line, "\n"]);
        }
    }
    (kept, is_whole)
}

/// Whether `text`, which starts inside a value that `quote` opened, has its end.
fn closes(text: &str, quote: char) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == quote {
            return true;
        }
        if c == '\\' && quote == '"' {
            chars.next();
        }
    }
    false
}

/// A unit's start command and environment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The words of the last `ExecStart` line, before `$VAR` expansion.
    pub exec_start: Vec<String>,
    /// Every `Environment` setting, later ones replacing earlier.
    pub env: BTreeMap<String, String>,
    /// Each unit file or drop-in not read, and why.
    pub refused: Vec<String>,
    /// Each environment file that isn't trusted, and why.
    pub env_refused: Vec<String>,
    /// Each environment file the unit needs that can't be read, and why.
    pub env_unread: Vec<String>,
    /// Each `EnvironmentFile` as written. Their settings replace those of `Environment`.
    env_files: Vec<String>,
}

impl Unit {
    /// The unit `name`, or `None` when the host has no such unit file. Its environment files
    /// can hold a password, so they are read only where its command has a variable.
    #[must_use]
    pub fn read(host: &dyn Probe, name: &str) -> Option<Self> {
        let mut unit = Self::without_env_files(host, name)?;
        if unit.exec_start.iter().any(|word| word.contains('$')) {
            unit.read_env_files(host);
        }
        Some(unit)
    }

    /// The unit `name` with what each of its environment files sets.
    #[must_use]
    pub fn read_with_env(host: &dyn Probe, name: &str) -> Option<Self> {
        let mut unit = Self::without_env_files(host, name)?;
        unit.read_env_files(host);
        Some(unit)
    }

    fn without_env_files(host: &dyn Probe, name: &str) -> Option<Self> {
        let mut main = unit_file(host, name)?;
        let mut unit = Self::default();
        let names = host.unit_names(name).unwrap_or_else(|why| {
            unit.refused.push(why);
            vec![name.to_owned()]
        });
        if let Some(own) = names.first().and_then(|own| unit_file(host, own)) {
            main = own;
        }
        unit.apply_file(host, &main);
        let mut files = BTreeMap::new();
        // What is for every service comes after what is for this one.
        let all = name.rsplit_once('.').map(|(_, kind)| format!("{kind}.d"));
        let each = names.iter().map(|name| drop_in_names(name));
        let each: Vec<Vec<String>> = each.chain([Vec::from_iter(all)]).collect();
        let folders = each.iter().flat_map(|own| {
            let roots = DROP_IN_ROOTS.iter();
            roots.flat_map(move |root| own.iter().map(move |name| Path::new(root).join(name)))
        });
        for folder in folders {
            let names = host.list_dir(&folder).unwrap_or_else(|why| {
                if host.exists(&folder) {
                    unit.refused.push(format!("{}: {why}", folder.display()));
                }
                Vec::new()
            });
            for name in names.into_iter().filter(|name| has_extension(name, "conf")) {
                let path = folder.join(&name);
                files.entry(name).or_insert(path);
            }
        }
        for path in files.values() {
            unit.apply_file(host, path);
        }
        Some(unit)
    }

    fn read_env_files(&mut self, host: &dyn Probe) {
        let unit = self;
        let mut env_files = std::mem::take(&mut unit.env_files);
        if env_files.len() > MAX_ENV_FILES {
            let why = format!("it names more than {MAX_ENV_FILES} environment files");
            unit.env_unread.push(why);
            // Some of them could give a setting that one left out changes.
            env_files.clear();
        }
        for file in env_files {
            let path = Path::new(file.trim_start_matches('-'));
            if file.contains('%') {
                let why = format!("{}: a specifier in its name", path.display());
                unit.env_unread.push(why);
                continue;
            }
            // With a `-` the unit starts without the file.
            if file.starts_with('-') && !has_wildcard(&file) && !host.exists(path) {
                continue;
            }
            match host.read_text(path) {
                Ok(text) => {
                    let (text, is_whole) = whole_lines(&text);
                    if !is_whole {
                        let why = format!("{}: a value goes on past its line", path.display());
                        unit.env_unread.push(why);
                    }
                    let set = logical_lines(&text, "#;");
                    unit.env
                        .extend(set.iter().filter_map(|line| name_value(line)));
                }
                Err(Unread::Untrusted(why)) => unit.env_refused.push(refusal(path, &why)),
                Err(Unread::Failed(why)) => {
                    unit.env_unread.push(format!("{}: {why}", path.display()));
                }
            }
        }
    }

    /// Each file of the unit that fails the trust check or can't be read, but an environment
    /// file that is only missing.
    #[must_use]
    pub fn all_refused(&self) -> Vec<String> {
        [self.refused.as_slice(), &self.env_refused].concat()
    }

    /// Each environment file not read whole.
    #[must_use]
    pub fn all_env_unread(&self) -> Vec<String> {
        [self.env_refused.as_slice(), &self.env_unread].concat()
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
                "EnvironmentFile" if value.is_empty() => self.env_files.clear(),
                "EnvironmentFile" => self.env_files.push(value.to_owned()),
                "Environment" if value.is_empty() => self.env.clear(),
                "Environment" => {
                    for pair in words(value) {
                        if let Some((name, val)) = pair.split_once('=') {
                            self.env.insert(name.to_owned(), val.to_owned());
                        }
                    }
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
        let args = self.args();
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

    /// Each word of the start command, filled in as [`Self::args_after`] has it, or None for one
    /// with a variable nothing sets.
    #[must_use]
    pub fn args(&self) -> Vec<Option<String>> {
        self.exec_start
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
            .collect()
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
