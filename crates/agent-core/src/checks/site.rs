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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::Shared;
use super::conf_tree::{Counted, Files, HostFiles, Snapshot, expand};
use super::facts::{Fact, Found, Method, Unreadable};
use super::service::{OnHost, READING};
use super::spec::{
    Check, FileProperty, Format, Place, Read, Registry, ServiceProperty, Setting, Want,
};
use super::verdict::MAX_VALUES;
use crate::catalogue::conf::{unquote, words};
use crate::secret::file_text;

/// Most files one check reads, its config's includes among them.
const MAX_FILES: usize = 64;

/// The words that include files by name or pattern, and whether a file can be missing.
const INCLUDES: [(&str, bool); 5] = [
    ("include", false),
    ("includeoptional", true),
    ("include_try", true),
    ("include_if_exists", true),
    ("includeconfig", false),
];
/// Other words that bring files in, each by a rule of its own program.
const OTHER_INCLUDES: [&str; 3] = ["confdir", "conf-dir", "conf-file"];
/// A key that starts as an include does and brings nothing in.
const NO_INCLUDE: &str = "include_path";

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

    /// The installed copies of each package in `names`, less those that are not installed.
    ///
    /// # Errors
    ///
    /// Why the package database was not read.
    fn package_versions(&self, names: &[&str]) -> Result<BTreeMap<String, Installed>, Unreadable>;

    /// The values of a registry value, none where it is not set.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn registry(&self, _registry: &Registry) -> Result<Vec<String>, Unreadable> {
        Err(Unreadable::Error)
    }
}

/// The copies of one package on a host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed {
    /// The version of each, or `unknown` where it has none.
    pub versions: Vec<String>,
    /// Why there may be another copy or another version.
    pub unread: Option<Unreadable>,
}

/// What a config gives for one key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Given {
    /// Every value, in the order read.
    values: Vec<String>,
    /// Why a part of the config was not read, so there may be more.
    unread: Option<Unreadable>,
    bytes: usize,
}

/// Most bytes one config and its includes have.
const MAX_TOTAL_BYTES: usize = 16 << 20;

/// Most bytes the values of one check have, as a site can have 200 checks.
const MAX_BYTES: usize = 256 << 10;

impl Given {
    /// Adds a value. One past the most a check judges is enough to say there are too many.
    fn push(&mut self, value: String) {
        self.bytes = self.bytes.saturating_add(value.len());
        if self.bytes > MAX_BYTES {
            self.unread = Some(Unreadable::TooLarge);
        } else if self.values.len() <= MAX_VALUES {
            self.values.push(value);
        }
    }

    /// No value, as the config was not read.
    const fn unread(why: Unreadable) -> Self {
        Self {
            values: Vec::new(),
            unread: Some(why),
            bytes: 0,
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
                // One package that can't be told leaves the others their answers. A file over
                // its limit is so for each of them.
                let name = package.name.as_str();
                let is_damaged = packages
                    .as_ref()
                    .is_err_and(|why| *why == Unreadable::Error);
                let alone = is_damaged.then(|| host.package_versions(&[name]));
                let given = alone.as_ref().unwrap_or(&packages).as_ref().map_or_else(
                    |why| Given::unread(*why),
                    |all| {
                        let held = all.get(&package.name).cloned().unwrap_or_default();
                        // One copy is enough to say that it is there.
                        let is_told =
                            matches!(check.want, Want::Present(_)) && !held.versions.is_empty();
                        Given {
                            values: held.versions,
                            unread: held.unread.filter(|_| !is_told),
                            ..Given::default()
                        }
                    },
                );
                (Method::Config, None, given)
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
    let files = Snapshot::new(host.files, Instant::now() + READING);
    let host = OnHost {
        files: &files,
        ..*host
    };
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
                let mut given = Given {
                    unread,
                    ..Given::default()
                };
                for value in values {
                    given.push(value);
                }
                given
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
            // The first of two unknowns counts, and why it wasn't read says the most.
            let found = std::iter::once(Found::Unreadable(why)).chain(values);
            found.map(|found| fact(method, found)).collect()
        }
    }
}

fn told(values: Result<Vec<String>, Unreadable>) -> Given {
    values.map_or_else(Given::unread, |values| {
        let mut given = Given::default();
        for value in values {
            given.push(value);
        }
        given
    })
}

/// Every value `setting`'s key is given in the config at `path` and in what it includes.
fn file_setting(path: &Path, format: Format, setting: &Setting, host: &dyn SiteHost) -> Given {
    let text = match host.config(path) {
        Ok(bytes) => file_text(bytes),
        Err(why) => return Given::unread(why),
    };
    let Some(text) = text else {
        return Given::unread(Unreadable::Error);
    };
    let tree = match format {
        Format::Json => serde_json::from_str::<Unique>(&text)
            .ok()
            .map(|Unique(tree)| tree),
        Format::Yaml => {
            let profile = scalo::yaml::Profile::Config;
            let read = scalo::yaml::from_str_reporting::<Value>(&text, "a site's check", profile);
            read.ok().map(|read| read.value)
        }
        Format::Ini | Format::KeyValue | Format::Words => {
            let folder = path.parent().unwrap_or(path);
            let folders = Folders(host);
            let mut lines = Lines {
                format,
                setting,
                host,
                folder,
                folders: &Counted::new(&folders),
                seen: HashMap::from([((path.to_owned(), String::new()), Seen::default())]),
                is_moved: false,
                bytes: text.len(),
                given: Given::default(),
            };
            lines.add(&text, String::new(), folder);
            return lines.given;
        }
    };
    tree.map_or(Given::unread(Unreadable::Error), |tree| {
        tree_setting(&tree, setting)
    })
}

/// A JSON value with no key twice in an object, as programs differ on which of the two counts.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Tree;
        impl<'de> Visitor<'de> for Tree {
            type Value = Unique;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }

            fn visit_unit<E>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }

            fn visit_bool<E>(self, on: bool) -> Result<Unique, E> {
                Ok(Unique(on.into()))
            }

            fn visit_i64<E>(self, n: i64) -> Result<Unique, E> {
                Ok(Unique(n.into()))
            }

            fn visit_u64<E>(self, n: u64) -> Result<Unique, E> {
                Ok(Unique(n.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, n: f64) -> Result<Unique, E> {
                // Past this a whole number has lost digits, which some programs keep.
                if n.fract() == 0.0 && n.abs() >= 9_007_199_254_740_992.0 {
                    return Err(E::custom("a number is too large"));
                }
                Ok(Unique(n.into()))
            }

            fn visit_str<E>(self, text: &str) -> Result<Unique, E> {
                Ok(Unique(text.into()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(item)) = items.next_element()? {
                    out.push(item);
                }
                Ok(Unique(out.into()))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Unique, A::Error> {
                let mut out = Map::new();
                while let Some((key, Unique(value))) = fields.next_entry::<String, _>()? {
                    if out.insert(key, value).is_some() {
                        return Err(A::Error::custom("a key is there twice"));
                    }
                }
                Ok(Unique(out.into()))
            }
        }
        deserializer.deserialize_any(Tree)
    }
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
                Value::Null => given.push(String::new()),
                Value::String(text) => given.push(text.clone()),
                Value::Bool(_) | Value::Number(_) => given.push(item.to_string()),
                Value::Array(_) | Value::Object(_) => given.unread = Some(Unreadable::Error),
            }
        }
    }
    given
}

/// The parts of `line`, as a shell reads its quotes and backslashes, with `ends` ending each.
fn parts(line: &str, ends: impl Fn(char) -> bool) -> impl Iterator<Item = &str> {
    let mut quote = None;
    let mut is_escaped = false;
    line.split(move |c| {
        if std::mem::take(&mut is_escaped) {
            return false;
        }
        match quote {
            Some(open) if c == open => quote = None,
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None | Some('"') if c == '\\' => is_escaped = true,
            None => return ends(c),
            Some(_) => {}
        }
        false
    })
}

/// What a shell makes of `line`, which a `;` outside quotes ends a part of.
fn statements(line: &str) -> impl Iterator<Item = &str> {
    parts(line, |c| c == ';')
}

/// The folders a check may look in, with nothing else read through them.
struct Folders<'a>(&'a dyn SiteHost);

impl Files for Folders<'_> {
    fn text(&self, _: &Path, _: &[String]) -> Result<String, Unreadable> {
        Err(Unreadable::Error)
    }

    fn certificate(&self, _: &Path) -> Result<Vec<u8>, Unreadable> {
        Err(Unreadable::Error)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        self.0.may_look_in(dir)?;
        HostFiles.list(dir)
    }
}

/// Reads the formats that have a setting a line.
struct Lines<'a> {
    format: Format,
    setting: &'a Setting,
    host: &'a dyn SiteHost,
    /// The first config's folder, where a relative include starts.
    folder: &'a Path,
    folders: &'a Counted<'a>,
    /// Each file read, with the section it was included in, and what came of it.
    seen: HashMap<(PathBuf, String), Seen>,
    /// Whether a file read since the last line ended in another section than it was included in.
    is_moved: bool,
    bytes: usize,
    given: Given,
}

#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    is_missing: bool,
    is_moved: bool,
    /// Whether its lines are still being read.
    is_open: bool,
}

impl Lines<'_> {
    /// Adds what `text`, a file in the folder `here`, gives the key, a line at a time. Programs
    /// differ on whether a line that ends in a backslash carries on, so its value is unsure.
    fn add(&mut self, text: &str, mut section: String, here: &Path) {
        let start = section.clone();
        // An included file left another section open, which some programs go on with.
        let mut is_adrift = false;
        // How far in the last line with a setting starts.
        let mut above: Option<usize> = None;
        let setting = self.setting;
        let format = self.format;
        let is_comment =
            |line: &str| line.starts_with('#') || (format == Format::Ini && line.starts_with(';'));
        let mut carried = false;
        // How far in the key's own line starts, until another line does.
        let mut ours: Option<usize> = None;
        for whole in text.lines() {
            let mut line = whole.trim();
            if line.is_empty() {
                carried = false;
                continue;
            }
            if is_comment(line) {
                // Apache joins lines first, so a comment goes on, and others pass over it.
                carried |= line.ends_with('\\');
                continue;
            }
            let was_carried = std::mem::replace(&mut carried, line.ends_with('\\'));
            let is_part = was_carried || carried;
            let is_end = |c: char| match self.format {
                Format::Words => c.is_whitespace(),
                _ => c == '=',
            };
            if carried && !was_carried && !line.trim_end_matches('\\').trim_end().contains(is_end) {
                // The next line has the rest of its name.
                self.unsure();
            }
            let indent = whole.len() - whole.trim_start().len();
            if self.format != Format::Words && ours.is_some_and(|ours| indent > ours) {
                // Postfix and Python's configparser add such a line to the value above it, and git
                // reads it as any other.
                self.unsure();
                if !line.contains('=') && !line.starts_with('[') {
                    continue;
                }
            } else {
                ours = None;
            }
            if self.format == Format::Ini
                && let Some(header) = line.strip_prefix('[')
            {
                let (name, after) = header.split_once(']').unwrap_or_else(|| {
                    self.unsure();
                    (header, "")
                });
                (is_adrift, above) = (false, None);
                let name = name.trim();
                if name.to_ascii_lowercase().starts_with("include") {
                    self.unsure();
                }
                name.clone_into(&mut section);
                // git takes a setting beside the header.
                line = after.trim();
                if line.is_empty() || is_comment(line) {
                    continue;
                }
            }
            let (first, rest) = first_word(line);
            if self.format == Format::Words {
                // Some programs join the parts of a word with a quote or a backslash in it.
                let joined = joined_word(line);
                let is_told = |word: &str| {
                    word.trim_end_matches(':')
                        .eq_ignore_ascii_case(&setting.key)
                        || is_include(&include_word(word))
                };
                if joined != first && (is_told(&joined) || is_told(first)) {
                    self.unsure();
                }
            }
            if self.include(first, rest, &section, here) && is_part {
                self.unsure();
            }
            is_adrift |= std::mem::take(&mut self.is_moved);
            let is_key = |name: &str| name.eq_ignore_ascii_case(&setting.key);
            let (name, value) = match (self.format, line.split_once('=')) {
                (Format::Words, _) => (first, rest),
                (_, Some((name, value))) => (name.trim(), value.trim()),
                // A name alone turns something on.
                (_, None) => (line, ""),
            };
            // Set in further than the setting above, it can be more of that one's value.
            let is_under = self.format != Format::Words && above.is_some_and(|at| indent > at);
            if !is_under && line.contains('=') {
                above = Some(indent);
            }
            let may_set = !is_key(name)
                && (is_key(first.trim_end_matches(':')) || self.may_set(line, name, is_key));
            if (is_key(name) || may_set) && (is_under || is_adrift) {
                self.unsure();
            }
            let in_section = |wanted: &String| wanted.eq_ignore_ascii_case(&section);
            if !setting.section.as_ref().is_none_or(in_section) {
                continue;
            }
            if is_key(name) {
                ours = Some(indent);
                let (value, has_comment) = without_comment(value, self.format);
                // Only some programs end a value at a comment, some of them with no space before
                // it, and a shell ends one at a `;` or an operator.
                let is_cut = match self.format {
                    _ if !is_closed(value) => true,
                    Format::Words => false,
                    Format::KeyValue => {
                        // sysctl's `core_pattern` starts with a `|` of its own.
                        let piped = value.strip_prefix('|');
                        let piped = piped.filter(|rest| !rest.starts_with('|'));
                        let ends = |c: char| "&|".contains(c);
                        has_comment
                            || statements(value).nth(1).is_some()
                            || parts(piped.unwrap_or(value), ends).nth(1).is_some()
                            || self.is_set_later(line, is_key)
                    }
                    // A backslash keeps neither mark in the value for PHP and MySQL.
                    Format::Ini | Format::Json | Format::Yaml => {
                        has_comment || value[quoted_len(value)..].contains([';', '#'])
                    }
                };
                if is_part || is_cut {
                    self.unsure();
                }
                self.given.push(unquote(value));
            } else if may_set {
                self.unsure();
            }
        }
        self.is_moved |= is_adrift || section != start;
    }

    /// Whether a shell takes a later part of `line` to set the key.
    fn is_set_later(&self, line: &str, is_key: impl Fn(&str) -> bool) -> bool {
        let sets = |part: &str| (part.split_once('=')).is_some_and(|(name, _)| is_key(name.trim()));
        let is_word_end = |c: char| c.is_whitespace() || ";&|()".contains(c);
        // Some programs take a line that starts with a `;` as a comment.
        self.format == Format::KeyValue
            && !line.starts_with(';')
            && (statements(line).skip(1).any(sets) || parts(line, is_word_end).skip(1).any(sets))
    }

    /// Whether some programs take `line` to set the key, as `key:value`, `export key=value`,
    /// `"key" = value`, `other=1 key=value` or `other=1; key=value`.
    fn may_set(&self, line: &str, name: &str, is_key: impl Fn(&str) -> bool) -> bool {
        let before = line.split_once(':').map_or("", |(before, _)| before.trim());
        let last = name.split_whitespace().next_back().unwrap_or_default();
        self.format != Format::Words
            && (is_key(before)
                || is_key(name.trim_matches(['"', '\'']))
                || (line.contains('=') && is_key(last))
                || self.is_set_later(line, is_key))
    }

    const fn unsure(&mut self) {
        self.fault(Unreadable::Error);
    }

    /// Notes why there may be more, the first reason alone.
    const fn fault(&mut self, why: Unreadable) {
        if self.given.unread.is_none() {
            self.given.unread = Some(why);
        }
    }

    /// Adds the files a line includes, `first` being its first word and `rest` what follows.
    /// False for a line that includes none.
    fn include(&mut self, first: &str, rest: &str, section: &str, here: &Path) -> bool {
        let word = include_word(first);
        let Some((_, is_optional)) = INCLUDES.iter().find(|(include, _)| *include == word) else {
            if is_include(&word) {
                self.unsure();
            }
            return false;
        };
        let Some(names) = before_comment(rest, self.format) else {
            self.unsure();
            return true;
        };
        // A backslash in a Windows path is no escape.
        let names = if cfg!(windows) {
            words(&names.replace('\\', r"\\"))
        } else {
            words(names)
        };
        if names.is_empty() {
            self.unsure();
        }
        for name in names {
            if Path::new(&name).is_relative() && here != self.folder {
                // A program can start from either folder.
                self.unsure();
            }
            let is_wild = name.contains(['*', '?', '[']);
            // Joined as text, so no wildcard in the folder's own name counts.
            let pattern = if is_wild && Path::new(&name).is_relative() {
                let folder = glob::Pattern::escape(&self.folder.to_string_lossy());
                Path::new(&folder).join(&name)
            } else {
                self.folder.join(&name)
            };
            if let Err(why) = self.host.may_look_in(fixed_folder(&pattern)) {
                self.fault(why);
                continue;
            }
            if !is_wild {
                if !self.file(pattern, section, *is_optional) {
                    return true;
                }
                continue;
            }
            // `**` would be every folder below.
            if name.contains("**") {
                self.unsure();
                continue;
            }
            match expand(self.folders, &pattern) {
                Ok(files) => {
                    for file in files {
                        if !self.file(file, section, false) {
                            return true;
                        }
                    }
                }
                Err(why) => self.fault(why),
            }
        }
        true
    }

    /// Adds what the file at `path` gives the key, once for each section it is included in.
    /// False once there are too many files.
    fn file(&mut self, path: PathBuf, section: &str, is_optional: bool) -> bool {
        let key = (path, section.to_owned());
        if let Some(seen) = self.seen.get(&key) {
            let (is_missing, is_open) = (seen.is_missing, seen.is_open);
            self.is_moved |= seen.is_moved;
            if is_missing && !is_optional {
                self.fault(Unreadable::NotFound);
            }
            if is_open && self.format == Format::Ini {
                // The section it ends in isn't known yet.
                self.unsure();
            }
            return true;
        }
        // Once over a limit no more is read, on any line.
        if self.seen.len() >= MAX_FILES || self.bytes > MAX_TOTAL_BYTES {
            self.fault(Unreadable::TooLarge);
            return false;
        }
        let read = self.host.config(&key.0);
        self.bytes += read.as_ref().map_or(0, Vec::len);
        if self.bytes > MAX_TOTAL_BYTES {
            self.fault(Unreadable::TooLarge);
            return false;
        }
        let seen = Seen {
            is_missing: matches!(read, Err(Unreadable::NotFound)),
            is_moved: false,
            is_open: true,
        };
        self.seen.insert(key.clone(), seen);
        match read.map(file_text) {
            Ok(Some(text)) => {
                let (path, section) = &key;
                let was_moved = std::mem::take(&mut self.is_moved);
                self.add(&text, section.clone(), path.parent().unwrap_or(path));
                let seen = self.seen.entry(key).or_default();
                (seen.is_moved, seen.is_open) = (self.is_moved, false);
                self.is_moved |= was_moved;
            }
            Ok(None) => self.unsure(),
            Err(Unreadable::NotFound) if is_optional => {}
            Err(why) => self.fault(why),
        }
        true
    }
}

/// The file names in `text` up to a comment that ends them, or None where a quote never closes.
fn before_comment(text: &str, format: Format) -> Option<&str> {
    let mut quote = None;
    let mut before = ' ';
    for (at, c) in text.char_indices() {
        match quote {
            Some(open) => quote = quote.filter(|_| c != open),
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if before.is_whitespace() && (c == '#' || (c == ';' && format == Format::Ini)) => {
                return Some(text[..at].trim_end());
            }
            None => {}
        }
        before = c;
    }
    quote.is_none().then_some(text)
}

/// Whether a quote that starts `value` closes at the next one of its kind.
fn is_closed(value: &str) -> bool {
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
    quote.is_none_or(|quote| {
        let inside = value[1..].split_once(quote);
        inside.is_some_and(|(inside, _)| !inside.ends_with('\\'))
    })
}

/// How much of `value` its first quote and the one that closes it take up.
fn quoted_len(value: &str) -> usize {
    (value.chars().next())
        .filter(|c| matches!(c, '"' | '\''))
        .and_then(|quote| value[1..].find(quote))
        .map_or(0, |end| end + 2)
}

/// `value` up to a comment that ends it, and whether one does.
fn without_comment(value: &str, format: Format) -> (&str, bool) {
    let is_mark = |c: char| c == '#' || (c == ';' && format == Format::Ini);
    let quoted = quoted_len(value);
    let mut before = ' ';
    for (at, c) in value.char_indices() {
        if at >= quoted && is_mark(c) && before.is_whitespace() {
            return (value[..at].trim_end(), true);
        }
        before = c;
    }
    (value, false)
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

/// The first word of `line`, less any quotes round it, and what follows it, past one `=`.
fn first_word(line: &str) -> (&str, &str) {
    let quoted = (line.strip_prefix('"').and_then(|rest| rest.split_once('"')))
        .or_else(|| line.strip_prefix('\'')?.split_once('\''));
    let (word, rest) = quoted.unwrap_or_else(|| {
        let end = line.find(|c: char| c.is_whitespace() || c == '=');
        line.split_at(end.unwrap_or(line.len()))
    });
    let rest = rest.trim_start();
    (word, rest.strip_prefix('=').unwrap_or(rest).trim_start())
}

/// The word a line that starts with `first` would include by, in lower case.
fn include_word(first: &str) -> String {
    first
        .trim_start_matches(['!', '.', '@', '$', '%'])
        .trim_end_matches(':')
        .to_ascii_lowercase()
}

/// Whether `word` brings files in for some program.
fn is_include(word: &str) -> bool {
    (word.starts_with("include") && word != NO_INCLUDE) || OTHER_INCLUDES.contains(&word)
}

/// The first word of `line` as a shell joins its parts, less its quotes and backslashes.
fn joined_word(line: &str) -> String {
    let word = parts(line, |c| c.is_whitespace() || c == '=').next();
    word.unwrap_or_default().replace(['"', '\'', '\\'], "")
}

#[cfg(unix)]
pub use unix::{config_file, file_property, is_listed};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{FileProperty, Unreadable};
    use crate::catalogue::read_for_check;
    use crate::checks::spec::FileAspect;

    /// Configs a check can read though not every local user can.
    #[cfg(not(target_os = "macos"))]
    const LISTED: [&str; 2] = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"];
    #[cfg(target_os = "macos")]
    const LISTED: [&str; 2] = [
        "/private/etc/ssh/sshd_config",
        "/private/etc/ssh/sshd_config.d",
    ];

    /// Whether the file `real` is one a check may read though other users can't.
    #[must_use]
    pub fn is_listed(real: &Path) -> bool {
        LISTED.iter().any(|listed| real.starts_with(listed))
    }

    /// [`super::SiteHost::config`] on a system with Unix modes.
    ///
    /// # Errors
    ///
    /// Why the file was not read.
    pub fn config_file(path: &Path) -> Result<Vec<u8>, Unreadable> {
        let real = path.canonicalize()?;
        if !is_listed(&real) && !every_user_reads(&real)? {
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
            let mode = path.metadata()?.mode();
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
        let found = std::fs::metadata(&file.path)?;
        Ok(match file.property {
            FileAspect::Owner => name_of("/etc/passwd", found.uid())?,
            FileAspect::Group => name_of("/etc/group", found.gid())?,
            FileAspect::Mode => format!("{:04o}", found.mode() & 0o7777),
        })
    }

    fn name_of(accounts: &str, id: u32) -> Result<String, Unreadable> {
        let id = id.to_string();
        let accounts = read_for_check(Path::new(accounts), &[])?;
        // A comment there can hold any byte.
        let accounts = String::from_utf8_lossy(&accounts);
        let mut lines = accounts.lines().filter(|line| !line.starts_with('#'));
        let name = lines.find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)? == id).then(|| name.to_owned())
        });
        Ok(name.unwrap_or(id))
    }
}

#[cfg(test)]
#[path = "site_tests.rs"]
mod tests;
