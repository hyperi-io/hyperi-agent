// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/site.rs
// Purpose:   What a site's own checks read: config files, and what each OS's host gives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read.
//!
//! The config formats are read here, and the rest through a [`SiteHost`] each OS has. A name in a
//! check is compared or looked up, and never run, matched as a pattern or put in a command.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::Shared;
use super::facts::{Fact, Found, Method, Unreadable};
use super::service::OnHost;
use super::spec::{Check, FileProperty, Format, Place, Read, Registry, ServiceProperty, Setting};
use crate::catalogue::conf::{unquote, words};
use crate::file_tail::decode_text;

/// Most files one check reads, its config's includes among them.
const MAX_FILES: usize = 64;

/// Includes of a folder, which each program picks the files of by a rule of its own.
const FOLDER_INCLUDES: [&str; 3] = ["includedir", "include_dir", "include_if_exists"];

/// What one OS's host gives a site's checks. A reader an OS has none of answers
/// [`Unreadable::Error`].
pub trait SiteHost {
    /// Whether files in `folder` may be looked for. On Windows a link to a share is not followed,
    /// as that signs in to the share.
    ///
    /// # Errors
    ///
    /// Why they may not.
    fn may_look_in(&self, _folder: &Path) -> Result<(), Unreadable> {
        Ok(())
    }

    /// The config file at `path`, where an administrator alone can change it and either every
    /// local user can read it or it is on the agent's own list.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable>;

    /// The owner, group or mode of a file.
    ///
    /// # Errors
    ///
    /// Why it could not be told.
    fn file(&self, file: &FileProperty) -> Result<String, Unreadable>;

    /// Whether a service runs, or starts with the host.
    ///
    /// # Errors
    ///
    /// Why it could not be told.
    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable>;

    /// The installed versions of each package in `names`, less those that are not installed.
    ///
    /// # Errors
    ///
    /// Why the package database was not read.
    fn package_versions(&self, names: &[&str])
    -> Result<BTreeMap<String, Vec<String>>, Unreadable>;

    /// The values of a registry value, none where it is not set.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn registry(&self, _registry: &Registry) -> Result<Vec<String>, Unreadable> {
        Err(Unreadable::Error)
    }
}

/// What a config gives for one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Given {
    /// Every value, in the order read.
    values: Vec<String>,
    /// Why a part of the config was not read, so there may be more.
    unread: Option<Unreadable>,
}

impl Given {
    /// No value, as the config was not read.
    const fn unread(why: Unreadable) -> Self {
        Self {
            values: Vec::new(),
            unread: Some(why),
        }
    }
}

/// The facts on each of a site's `checks` but those that name a service's config.
pub fn site_facts(checks: &[Check], host: &dyn SiteHost) -> Vec<Fact> {
    let names: Vec<&str> = (checks.iter())
        .filter_map(|check| match &check.read {
            Some(Read::Package(package)) => Some(package.name.as_str()),
            _ => None,
        })
        .collect();
    let packages = if names.is_empty() {
        Ok(BTreeMap::new())
    } else {
        host.package_versions(&names)
    };
    let mut facts = Vec::new();
    for check in checks {
        let Some(read) = &check.read else {
            continue;
        };
        let (method, default, given) = match read {
            Read::Setting(setting) => {
                let Place::File(path, format) = &setting.place else {
                    continue;
                };
                let given = file_setting(Path::new(path), *format, setting, host);
                (Method::Config, setting.default.as_ref(), given)
            }
            Read::Registry(registry) => {
                let given = told(host.registry(registry));
                (Method::Registry, registry.default.as_ref(), given)
            }
            Read::Package(package) => {
                let versions = packages.as_ref().map_err(|why| *why);
                let versions = versions.map(|all| all.get(&package.name).cloned());
                (
                    Method::Config,
                    None,
                    told(versions.map(Option::unwrap_or_default)),
                )
            }
            Read::File(file) => {
                let property = host.file(file).map(|property| vec![property]);
                (Method::Config, None, told(property))
            }
            Read::Service(service) => {
                let is_so = host.service(service).map(|is_so| vec![is_so.to_string()]);
                (Method::Api, None, told(is_so))
            }
        };
        facts.extend(facts_of(check, method, default, given));
    }
    facts
}

/// The facts on each of a site's `checks` that names the config of a service, read through `host`.
pub(super) fn service_facts(checks: &[Check], shared: &Shared, host: &OnHost<'_>) -> Vec<Fact> {
    let mut facts = Vec::new();
    for check in checks {
        let Some(Read::Setting(setting)) = &check.read else {
            continue;
        };
        let Place::Service(id) = &setting.place else {
            continue;
        };
        let given = shared
            .services
            .get(id)
            .map_or(Given::unread(Unreadable::Error), |service| {
                let section = setting.section.as_deref();
                let (values, unread) = host.setting(service, section, &setting.key);
                Given { values, unread }
            });
        let default = setting.default.as_ref();
        facts.extend(facts_of(check, Method::Config, default, given));
    }
    facts
}

/// What `given` comes to. The default stands in only once the whole config was read.
fn facts_of(check: &Check, method: Method, default: Option<&String>, given: Given) -> Vec<Fact> {
    let Some(target) = check.site_target() else {
        return Vec::new();
    };
    let fact = |method, found| Fact::new(target.clone(), check.id.as_str(), method, found);
    match (given.unread, default) {
        (None, Some(default)) if given.values.is_empty() => {
            vec![fact(Method::Default, Found::Values(vec![default.clone()]))]
        }
        (None, _) => vec![fact(method, Found::Values(given.values))],
        (Some(why), _) => {
            let values = (!given.values.is_empty()).then_some(Found::Values(given.values));
            let found = values.into_iter().chain([Found::Unreadable(why)]);
            found.map(|found| fact(method, found)).collect()
        }
    }
}

fn told(values: Result<Vec<String>, Unreadable>) -> Given {
    values.map_or_else(Given::unread, |values| Given {
        values,
        unread: None,
    })
}

/// Every value `setting`'s key is given in the config at `path` and in what it includes.
fn file_setting(path: &Path, format: Format, setting: &Setting, host: &dyn SiteHost) -> Given {
    let text = match host.config(path) {
        Ok(bytes) => decode_text(&bytes),
        Err(why) => return Given::unread(why),
    };
    let tree = match format {
        Format::Json => serde_json::from_str(text.trim_start_matches('\u{feff}')).ok(),
        Format::Yaml => {
            let profile = scalo::yaml::Profile::Config;
            let read = scalo::yaml::from_str_reporting::<Value>(&text, "a site's check", profile);
            read.ok().map(|read| read.value)
        }
        Format::Ini | Format::KeyValue | Format::Words => {
            let mut lines = Lines {
                format,
                setting,
                host,
                folder: path.parent().unwrap_or(path),
                seen: HashSet::from([path.to_owned()]),
                given: Given::default(),
            };
            lines.add(&text, String::new());
            return lines.given;
        }
    };
    tree.map_or(Given::unread(Unreadable::Error), |tree| {
        tree_setting(&tree, setting)
    })
}

/// The values of a key of a JSON or YAML config: in the object the dots of `section` lead to, or
/// with no section wherever the key is.
fn tree_setting(tree: &Value, setting: &Setting) -> Given {
    fn at<'a>(value: &'a Value, path: &[&str], out: &mut Vec<&'a Value>) {
        match (value, path) {
            (Value::Array(items), _) => items.iter().for_each(|item| at(item, path, out)),
            (Value::Object(fields), [name, rest @ ..]) => {
                fields.get(*name).into_iter().for_each(|value| match rest {
                    [] => out.push(value),
                    _ => at(value, rest, out),
                });
            }
            _ => {}
        }
    }
    fn anywhere<'a>(value: &'a Value, key: &str, out: &mut Vec<&'a Value>) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| anywhere(item, key, out)),
            Value::Object(fields) => {
                out.extend(fields.get(key));
                fields.values().for_each(|value| anywhere(value, key, out));
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Some(section) = &setting.section {
        let path: Vec<&str> = section.split('.').chain([setting.key.as_str()]).collect();
        at(tree, &path, &mut found);
    } else {
        anywhere(tree, &setting.key, &mut found);
    }
    let mut given = Given::default();
    for value in found {
        let items = match value {
            // Set to nothing is not the same as not set.
            Value::Array(items) if items.is_empty() => &[Value::Null],
            Value::Array(items) => items.as_slice(),
            one => std::slice::from_ref(one),
        };
        for item in items {
            match item {
                Value::Null => given.values.push(String::new()),
                Value::String(text) => given.values.push(text.clone()),
                Value::Bool(_) | Value::Number(_) => given.values.push(item.to_string()),
                Value::Array(_) | Value::Object(_) => given.unread = Some(Unreadable::Error),
            }
        }
    }
    given
}

/// Reads the formats that have a setting a line.
struct Lines<'a> {
    format: Format,
    setting: &'a Setting,
    host: &'a dyn SiteHost,
    /// Where a relative include starts.
    folder: &'a Path,
    seen: HashSet<PathBuf>,
    given: Given,
}

impl Lines<'_> {
    /// Adds what `text` gives the key, a line at a time as no line is taken to carry on.
    fn add(&mut self, text: &str, mut section: String) {
        for line in text.lines().map(str::trim) {
            let is_comment =
                line.starts_with('#') || (self.format == Format::Ini && line.starts_with(';'));
            if line.is_empty() || is_comment {
                continue;
            }
            if self.format == Format::Ini
                && let Some(header) = line.strip_prefix('[')
            {
                header
                    .split(']')
                    .next()
                    .unwrap_or(header)
                    .trim()
                    .clone_into(&mut section);
                continue;
            }
            let (word, rest) = first_word(line);
            let word = word
                .trim_start_matches(['!', '.', '@'])
                .to_ascii_lowercase();
            if word == "include" {
                self.include(rest, &section);
            } else if FOLDER_INCLUDES.contains(&word.as_str()) {
                self.given.unread = Some(Unreadable::Error);
            }
            let (name, value) = match (self.format, line.split_once('=')) {
                (Format::Words, _) => {
                    let (name, rest) = first_word(line);
                    let rest = rest.split(" #").next().unwrap_or(rest);
                    (name, unquote(rest.trim_end()))
                }
                (_, Some((name, value))) => (name.trim(), unquote(value.trim())),
                // A name alone turns something on.
                (_, None) => (line, String::new()),
            };
            let in_section = |wanted: &String| wanted.eq_ignore_ascii_case(&section);
            if name.eq_ignore_ascii_case(&self.setting.key)
                && self.setting.section.as_ref().is_none_or(in_section)
            {
                self.given.values.push(value);
            }
        }
    }

    /// Adds each file the config's own `include` names, by its full path or from the folder of
    /// the first config.
    fn include(&mut self, names: &str, section: &str) {
        for name in words(names) {
            let pattern = self.folder.join(&name);
            if let Err(why) = self.host.may_look_in(fixed_folder(&pattern)) {
                self.given.unread = Some(why);
                continue;
            }
            let files = pattern
                .to_str()
                .and_then(|pattern| glob::glob(pattern).ok());
            let files: Vec<PathBuf> = files.into_iter().flatten().filter_map(Result::ok).collect();
            if files.is_empty() && !name.contains(['*', '?', '[']) {
                self.given.unread = Some(Unreadable::NotFound);
            }
            for file in files {
                if !self.seen.insert(file.clone()) {
                    continue;
                }
                if self.seen.len() > MAX_FILES {
                    self.given.unread = Some(Unreadable::TooLarge);
                    return;
                }
                match self.host.config(&file) {
                    Ok(bytes) => self.add(&decode_text(&bytes), section.to_owned()),
                    Err(why) => self.given.unread = Some(why),
                }
            }
        }
    }
}

/// Whether part of a path is a name with a wildcard, which a drive such as `\\?\C:` is not.
fn is_wild(part: Component<'_>) -> bool {
    let Component::Normal(name) = part else {
        return false;
    };
    name.to_string_lossy().contains(['*', '?', '['])
}

/// The folder of `pattern` above its first wildcard.
fn fixed_folder(pattern: &Path) -> &Path {
    let is_fixed = |folder: &&Path| !folder.components().any(is_wild);
    let mut above = pattern.ancestors().skip(1);
    above.find(is_fixed).unwrap_or(pattern)
}

/// The first word of `line` and what follows it, past one `=`.
fn first_word(line: &str) -> (&str, &str) {
    let end = line.find(|c: char| c.is_whitespace() || c == '=');
    let (word, rest) = line.split_at(end.unwrap_or(line.len()));
    let rest = rest.trim_start();
    (word, rest.strip_prefix('=').unwrap_or(rest).trim_start())
}

#[cfg(unix)]
pub use unix::{config_file, file_property};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{FileProperty, Unreadable};
    use crate::catalogue::read_for_check;
    use crate::checks::spec::FileAspect;

    /// Configs a check can read though not every local user can.
    const LISTED: [&str; 2] = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"];

    /// [`super::SiteHost::config`] on a system with Unix modes.
    ///
    /// # Errors
    ///
    /// Why the file was not read.
    pub fn config_file(path: &Path) -> Result<Vec<u8>, Unreadable> {
        let real = path.canonicalize().map_err(|e| reason(&e))?;
        let is_listed = LISTED.iter().any(|listed| real.starts_with(listed));
        if !is_listed && !every_user_reads(&real)? {
            return Err(Unreadable::PermissionDenied);
        }
        read_for_check(path, &[])
    }

    /// Whether others can read the file `real` and pass each folder above it.
    fn every_user_reads(real: &Path) -> Result<bool, Unreadable> {
        for (path, bit) in real
            .ancestors()
            .zip(std::iter::once(0o4).chain(std::iter::repeat(0o1)))
        {
            let mode = path.metadata().map_err(|e| reason(&e))?.mode();
            if mode & bit == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The property of a file as `stat` has it: an account's name, or its number where
    /// `/etc/passwd` or `/etc/group` has none, or a mode of four digits.
    ///
    /// # Errors
    ///
    /// Why the file could not be looked at.
    pub fn file_property(file: &FileProperty) -> Result<String, Unreadable> {
        let found = std::fs::metadata(&file.path).map_err(|e| reason(&e))?;
        Ok(match file.property {
            FileAspect::Owner => name_of("/etc/passwd", found.uid()),
            FileAspect::Group => name_of("/etc/group", found.gid()),
            FileAspect::Mode => format!("{:04o}", found.mode() & 0o7777),
        })
    }

    fn name_of(accounts: &str, id: u32) -> String {
        let id = id.to_string();
        let accounts = std::fs::read_to_string(accounts).unwrap_or_default();
        let name = accounts.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == id).then(|| name.to_owned())
        });
        name.unwrap_or(id)
    }

    fn reason(e: &std::io::Error) -> Unreadable {
        match e.kind() {
            std::io::ErrorKind::NotFound => Unreadable::NotFound,
            std::io::ErrorKind::PermissionDenied => Unreadable::PermissionDenied,
            _ => Unreadable::Error,
        }
    }
}

#[cfg(test)]
#[path = "site_tests.rs"]
mod tests;
