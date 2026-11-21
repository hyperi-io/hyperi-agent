// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/mysql.rs
// Purpose:   MySQL and MariaDB: the error, general and slow query logs from the option files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! MySQL and MariaDB: `log_error`, `general_log_file` and `slow_query_log_file` from the option
//! files, with `!include` and `!includedir` followed.
//!
//! Only the server's groups (`mysqld`, `server`, `mariadb`, `mariadbd`) are read, and a later
//! setting replaces an earlier one. The server counts as installed only when its unit is
//! present, because `mysql-common` ships `/etc/mysql/my.cnf` to client hosts. A host with no
//! `log_error` writes to stderr, read from the journal. Unverified against a real install: that
//! a systemd-run `mysqld` or `mariadbd` with no `log_error` reaches the journal on every
//! package, and the default file names (`<host>.log`, `<host>-slow.log`), which are built from
//! the host name and so are reported as not found when the file setting is missing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{Item, Reader, dir_of, escape_glob, name_value, resolve};
use super::{Found, Host, Layout, absolute};

const LAYOUT: Layout = Layout {
    units: &["mysql.service", "mysqld.service", "mariadb.service"],
    flags: &["--defaults-file"],
    configs: &["/etc/mysql/my.cnf", "/etc/my.cnf"],
    unit_only: true,
};

/// The option-file groups the server reads.
const GROUPS: &[&str] = &["mysqld", "server", "mariadb", "mariadbd"];

/// MySQL and MariaDB.
pub struct MySql {
    host: Arc<dyn Host>,
}

impl MySql {
    /// MySQL or MariaDB as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for MySql {
    fn id(&self) -> &'static str {
        "mysql"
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
        let settings = reader.settings(config, "#;", &mut |file, line| classify(file, line));
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        for setting in settings
            .iter()
            .filter(|s| GROUPS.contains(&s.section.as_str()))
        {
            values.insert(setting.name.clone(), setting.value.clone());
        }
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        resolve_logs(&mut found, &values, &units);
        found.done(reader.notes)
    }
}

fn classify(file: &Path, line: &str) -> Item {
    let dir = dir_of(file);
    if let Some(group) = line.strip_prefix('[').and_then(|l| l.split_once(']')) {
        return Item::Section(group.0.trim().to_ascii_lowercase());
    }
    if let Some(path) = line.strip_prefix("!includedir") {
        return Item::Include {
            patterns: vec![resolve(dir, path.trim()).join("*.cnf")],
            required: false,
        };
    }
    if let Some(path) = line.strip_prefix("!include") {
        return Item::Include {
            patterns: vec![resolve(dir, path.trim())],
            required: true,
        };
    }
    let line = [" #", "\t#"]
        .iter()
        .filter_map(|comment| line.find(comment))
        .min()
        .map_or(line, |at| &line[..at]);
    let (name, value) = name_value(line).unwrap_or_else(|| (line.trim().to_owned(), String::new()));
    let name = name.replace('-', "_");
    Item::Setting(
        name.strip_prefix("loose_").unwrap_or(&name).to_owned(),
        value,
    )
}

/// A flag option: set with no value, or with a true value.
fn enabled(value: Option<&String>) -> bool {
    value.is_some_and(|v| {
        v.is_empty() || matches!(v.to_ascii_lowercase().as_str(), "1" | "on" | "true" | "yes")
    })
}

fn resolve_logs(found: &mut Found, values: &BTreeMap<String, String>, units: &[String]) {
    let datadir = values.get("datadir").map(PathBuf::from);
    let file_of = |name: &str| -> Result<String, String> {
        absolute(name, datadir.as_deref(), "a log file")
            .map(|path| escape_glob(&path.display().to_string()))
    };
    match values.get("log_error").map(String::as_str) {
        None | Some("stderr") => found.journal(units, "log_error is not a file"),
        Some("") => found.pass("log_error has no file name, so it is named from the host name"),
        Some(file) => match file_of(file) {
            Ok(pattern) => found.file("error", pattern),
            Err(why) => found.pass(why),
        },
    }
    let output = values.get("log_output").map(|v| v.to_ascii_uppercase());
    let to_file = output
        .as_deref()
        .is_none_or(|o| o.split(',').any(|t| t.trim() == "FILE"));
    for (part, flag, file) in [
        ("general", "general_log", "general_log_file"),
        ("slow", "slow_query_log", "slow_query_log_file"),
    ] {
        if !enabled(values.get(flag)) {
            continue;
        }
        if !to_file {
            found.pass(format!("{flag} is on but log_output has no FILE"));
            continue;
        }
        match values
            .get(file)
            .filter(|f| !f.is_empty())
            .map(|f| file_of(f))
        {
            Some(Ok(pattern)) => found.file(part, pattern),
            Some(Err(why)) => found.pass(why),
            None => found.pass(format!(
                "{flag} is on and {file} is not set, so the file is named from the host name"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_option_line_is_a_group_an_include_a_flag_or_a_setting() {
        let file = Path::new("/etc/mysql/my.cnf");
        assert_eq!(classify(file, "[mysqld]"), Item::Section("mysqld".into()));
        assert_eq!(
            classify(file, "!includedir /etc/mysql/conf.d/"),
            Item::Include {
                patterns: vec![PathBuf::from("/etc/mysql/conf.d/*.cnf")],
                required: false
            }
        );
        assert_eq!(
            classify(file, "!include extra.cnf"),
            Item::Include {
                patterns: vec![PathBuf::from("/etc/mysql/extra.cnf")],
                required: true
            }
        );
        let cases = [
            ("log-error = /v/e.log # c", "log_error", "/v/e.log"),
            ("loose-slow-query-log", "slow_query_log", ""),
            (
                "general_log_file=\"/v/g.log\"",
                "general_log_file",
                "/v/g.log",
            ),
            ("log_error=/v/a#b", "log_error", "/v/a#b"),
        ];
        for (line, name, value) in cases {
            assert_eq!(
                classify(file, line),
                Item::Setting(name.into(), value.into()),
                "{line}"
            );
        }
    }
}
