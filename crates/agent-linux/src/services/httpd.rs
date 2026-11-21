// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/httpd.rs
// Purpose:   Apache httpd: ErrorLog and CustomLog from the config and what it includes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Apache httpd: `ErrorLog`, `CustomLog` and `TransferLog` from the config, with `Include` and
//! `IncludeOptional` followed.
//!
//! A relative path is read against `ServerRoot`. A `${NAME}` is filled from `Define` lines and
//! from the `export` lines of the `envvars` file beside the config, which is how Debian sets
//! `APACHE_LOG_DIR`. Conditional sections (`<IfModule>`, `<IfDefine>`) are all read, whether or
//! not they apply. Unverified against a real install: the `ServerRoot` a build compiles in when
//! the config leaves it unset, so a relative path then tries the config's folder and its
//! parent, and the log level that decides whether `ErrorLog` is written at all.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::conf::{
    Item, Reader, Unset, dir_of, escape_glob, logical_lines, name_value, resolve, substitute, words,
};
use super::{Found, Host, Layout};

const LAYOUT: Layout = Layout {
    units: &["apache2.service", "httpd.service"],
    flags: &["-f"],
    configs: &["/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"],
    unit_only: false,
};

/// Apache httpd.
pub struct Httpd {
    host: Arc<dyn Host>,
}

impl Httpd {
    /// Apache httpd as `host` has it.
    #[must_use]
    pub fn new(host: Arc<dyn Host>) -> Self {
        Self { host }
    }
}

impl Service for Httpd {
    fn id(&self) -> &'static str {
        "httpd"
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
        let mut defines = envvars(host, &dir.join("envvars"));
        let mut server_root: Option<PathBuf> = None;
        let mut reader = Reader::new(host);
        let settings = reader.settings(config, "#", &mut |_file, line| {
            classify(host, line, dir, &mut defines, &mut server_root)
        });
        let bases: Vec<PathBuf> = server_root.map_or_else(
            || vec![dir.to_path_buf(), parent_of(dir)],
            |root| vec![root],
        );
        let units = LAYOUT.present_units(host);
        let mut found = Found::default();
        for setting in &settings {
            let part = match setting.name.as_str() {
                "errorlog" => "error",
                "customlog" | "transferlog" => "access",
                _ => continue,
            };
            route(
                &mut found,
                host,
                part,
                &words(&setting.value),
                &bases,
                &units,
            );
        }
        found.done(reader.notes)
    }
}

fn parent_of(dir: &Path) -> PathBuf {
    dir.parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

fn classify(
    host: &dyn Host,
    line: &str,
    dir: &Path,
    defines: &mut BTreeMap<String, String>,
    server_root: &mut Option<PathBuf>,
) -> Item {
    if line.starts_with('<') {
        return Item::Skip;
    }
    let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = fill(rest.trim(), defines, false);
    let args = words(&rest);
    match name.to_ascii_lowercase().as_str() {
        "serverroot" => {
            if let Some(root) = args.first() {
                *server_root = Some(PathBuf::from(root));
            }
            Item::Skip
        }
        "define" => {
            if let Some(key) = args.first() {
                defines.insert(key.clone(), args.get(1).cloned().unwrap_or_default());
            }
            Item::Skip
        }
        "include" | "includeoptional" => {
            let patterns = args
                .first()
                .map(|pattern| include_candidates(host, pattern, dir, server_root.as_deref()))
                .unwrap_or_default();
            Item::Include {
                patterns,
                required: name.eq_ignore_ascii_case("include"),
            }
        }
        lower @ ("errorlog" | "customlog" | "transferlog") => Item::Setting(lower.to_owned(), rest),
        _ => Item::Skip,
    }
}

/// The absolute patterns an `Include` of `pattern` may mean. A folder includes every file in it.
fn include_candidates(
    host: &dyn Host,
    pattern: &str,
    dir: &Path,
    server_root: Option<&Path>,
) -> Vec<PathBuf> {
    let bases: Vec<PathBuf> = server_root.map_or_else(
        || vec![dir.to_path_buf(), parent_of(dir)],
        |root| vec![root.to_path_buf()],
    );
    bases
        .iter()
        .map(|base| resolve(base, pattern))
        .map(|path| {
            if host.list_dir(&path).is_ok() {
                path.join("*")
            } else {
                path
            }
        })
        .collect()
}

fn route(
    found: &mut Found,
    host: &dyn Host,
    part: &'static str,
    args: &[String],
    bases: &[PathBuf],
    units: &[String],
) {
    let Some(target) = args.first() else {
        return;
    };
    if target.starts_with('|') {
        found.pass(format!(
            "{part} log is piped to a program, which the agent cannot read"
        ));
    } else if target == "syslog" || target.starts_with("syslog:") {
        found.journal(units, &format!("{part} log is {target}"));
    } else if target.contains("${") {
        found.pass(format!(
            "{part} log `{target}` names a variable the config does not set"
        ));
    } else if target.starts_with('/') {
        found.file(part, escape_glob(target));
    } else if let Some(path) = bases
        .iter()
        .map(|base| resolve(base, target))
        .find(|path| path.parent().is_some_and(|parent| host.exists(parent)))
    {
        found.file(part, escape_glob(&path.display().to_string()));
    } else {
        found.pass(format!(
            "{part} log `{target}` is under no ServerRoot that exists"
        ));
    }
}

/// `$NAME` and `${NAME}` replaced from `defines`. A name not defined stays as written, or
/// becomes empty when `shell` is set, as an unset variable does in the script `envvars` is.
fn fill(text: &str, defines: &BTreeMap<String, String>, shell: bool) -> String {
    let unset = if shell { Unset::Empty } else { Unset::Keep };
    substitute(text, &|name| defines.get(name).cloned(), unset).unwrap_or_default()
}

/// The `export NAME=value` lines of Debian's `envvars`, with `$NAME` filled from the ones
/// above. A line that needs the shell to evaluate it is left out.
fn envvars(host: &dyn Host, path: &Path) -> BTreeMap<String, String> {
    let mut defines = BTreeMap::new();
    let Ok(text) = host.read_text(path) else {
        return defines;
    };
    for line in logical_lines(&text, "#") {
        let Some((name, value)) = line.strip_prefix("export ").and_then(name_value) else {
            continue;
        };
        if value.contains("$(")
            || value.contains('`')
            || value.contains(":-")
            || value.contains("##")
        {
            continue;
        }
        let value = fill(&value, &defines, true);
        defines.insert(name, value);
    }
    defines
}
