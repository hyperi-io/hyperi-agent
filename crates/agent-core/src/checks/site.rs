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
}

impl Given {
    /// Adds a value. One past the most a check judges is enough to say there are too many.
    fn push(&mut self, value: String) {
        if self.values.len() <= MAX_VALUES {
            self.values.push(value);
        }
    }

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
                let given = packages.as_ref().map_or_else(
                    |why| Given::unread(*why),
                    |all| {
                        let held = all.get(&package.name).cloned().unwrap_or_default();
                        // One copy is enough to say that it is there.
                        let is_told =
                            matches!(check.want, Want::Present(_)) && !held.versions.is_empty();
                        Given {
                            values: held.versions,
                            unread: held.unread.filter(|_| !is_told),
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
            // The first of two unknowns counts, and why it wasn't read says the most.
            let found = std::iter::once(Found::Unreadable(why)).chain(values);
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
                seen: HashMap::from([((path.to_owned(), String::new()), true)]),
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

/// What a shell makes of `line`, which a `;` outside quotes ends a part of.
fn statements(line: &str) -> impl Iterator<Item = &str> {
    let mut quote = None;
    line.split(move |c| {
        match quote {
            Some(open) if c == open => quote = None,
            None if matches!(c, '\'' | '"') => quote = Some(c),
            _ => {}
        }
        c == ';' && quote.is_none()
    })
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
    /// Each file read, with the section it was included in, and whether it was there.
    seen: HashMap<(PathBuf, String), bool>,
    given: Given,
}

impl Lines<'_> {
    /// Adds what `text`, a file in the folder `here`, gives the key, a line at a time. Programs
    /// differ on whether a line that ends in a backslash carries on, so its value is unsure.
    fn add(&mut self, text: &str, mut section: String, here: &Path) {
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
            let is_part = std::mem::replace(&mut carried, line.ends_with('\\')) || carried;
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
                let (name, after) = header.split_once(']').unwrap_or((header, ""));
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
            if self.include(first, rest, &section, here) && is_part {
                self.unsure();
            }
            let in_section = |wanted: &String| wanted.eq_ignore_ascii_case(&section);
            if !setting.section.as_ref().is_none_or(in_section) {
                continue;
            }
            let is_key = |name: &str| name.eq_ignore_ascii_case(&setting.key);
            let (name, value) = match (self.format, line.split_once('=')) {
                (Format::Words, _) => (first, rest),
                (_, Some((name, value))) => (name.trim(), value.trim()),
                // A name alone turns something on.
                (_, None) => (line, ""),
            };
            if is_key(name) {
                ours = Some(indent);
                let (value, has_comment) = without_comment(value, self.format);
                // Only some programs end a value at a comment, and a shell ends one at a `;`.
                let is_cut = match self.format {
                    Format::Words => false,
                    Format::KeyValue => has_comment || statements(value).nth(1).is_some(),
                    _ => has_comment,
                };
                if is_part || is_cut {
                    self.unsure();
                }
                self.given.push(unquote(value));
            } else if is_key(first.trim_end_matches(':')) || self.may_set(line, name, is_key) {
                self.unsure();
            }
        }
    }

    /// Whether some programs take `line` to set the key, as `key:value`, `export key=value` or
    /// `other=1; key=value`.
    fn may_set(&self, line: &str, name: &str, is_key: impl Fn(&str) -> bool) -> bool {
        let before = line.split_once(':').map_or("", |(before, _)| before.trim());
        let last = name.split_whitespace().next_back().unwrap_or_default();
        let sets = |part: &str| (part.split_once('=')).is_some_and(|(name, _)| is_key(name.trim()));
        // Some programs take a line that starts with a `;` as a comment.
        let has_more = self.format == Format::KeyValue && !line.starts_with(';');
        let is_later = || has_more && statements(line).skip(1).any(sets);
        self.format != Format::Words
            && (is_key(before) || (line.contains('=') && is_key(last)) || is_later())
    }

    const fn unsure(&mut self) {
        self.given.unread = Some(Unreadable::Error);
    }

    /// Adds the files a line includes, `first` being its first word and `rest` what follows.
    /// False for a line that includes none.
    fn include(&mut self, first: &str, rest: &str, section: &str, here: &Path) -> bool {
        let word = first
            .trim_start_matches(['!', '.', '@', '$', '%'])
            .trim_end_matches(':')
            .to_ascii_lowercase();
        let Some((_, is_optional)) = INCLUDES.iter().find(|(include, _)| *include == word) else {
            let is_other = word.starts_with("include") && word != NO_INCLUDE;
            if is_other || OTHER_INCLUDES.contains(&word.as_str()) {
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
                self.given.unread = Some(why);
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
                Err(why) => self.given.unread = Some(why),
            }
        }
        true
    }

    /// Adds what the file at `path` gives the key, once for each section it is included in.
    /// False once there are too many files.
    fn file(&mut self, path: PathBuf, section: &str, is_optional: bool) -> bool {
        let key = (path, section.to_owned());
        if let Some(is_there) = self.seen.get(&key) {
            if !is_there && !is_optional {
                self.given.unread = Some(Unreadable::NotFound);
            }
            return true;
        }
        if self.seen.len() >= MAX_FILES {
            self.given.unread = Some(Unreadable::TooLarge);
            return false;
        }
        let read = self.host.config(&key.0);
        let is_there = !matches!(read, Err(Unreadable::NotFound));
        self.seen.insert(key.clone(), is_there);
        let (path, section) = key;
        match read.map(file_text) {
            Ok(Some(text)) => self.add(&text, section, path.parent().unwrap_or(&path)),
            Ok(None) => self.unsure(),
            Err(Unreadable::NotFound) if is_optional => {}
            Err(why) => self.given.unread = Some(why),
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

/// `value` up to a comment that ends it, and whether one does.
fn without_comment(value: &str, format: Format) -> (&str, bool) {
    let is_mark = |c: char| c == '#' || (c == ';' && format == Format::Ini);
    // A quoted value holds any mark inside its quotes.
    let quoted = (value.chars().next())
        .filter(|c| matches!(c, '"' | '\''))
        .and_then(|quote| value[1..].find(quote))
        .map_or(0, |end| end + 2);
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

/// The first word of `line` and what follows it, past one `=`.
fn first_word(line: &str) -> (&str, &str) {
    let end = line.find(|c: char| c.is_whitespace() || c == '=');
    let (word, rest) = line.split_at(end.unwrap_or(line.len()));
    let rest = rest.trim_start();
    (word, rest.strip_prefix('=').unwrap_or(rest).trim_start())
}

#[cfg(unix)]
pub use unix::{config_file, file_property, is_listed};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{FileProperty, Unreadable};
    use crate::catalogue::{read_for_check, reason};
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
        let real = path.canonicalize().map_err(|e| reason(&e))?;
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
            FileAspect::Owner => name_of("/etc/passwd", found.uid())?,
            FileAspect::Group => name_of("/etc/group", found.gid())?,
            FileAspect::Mode => format!("{:04o}", found.mode() & 0o7777),
        })
    }

    fn name_of(accounts: &str, id: u32) -> Result<String, Unreadable> {
        let id = id.to_string();
        let accounts = std::fs::read(accounts).map_err(|e| reason(&e))?;
        // A comment there can hold any byte.
        let name = String::from_utf8_lossy(&accounts).lines().find_map(|line| {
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
