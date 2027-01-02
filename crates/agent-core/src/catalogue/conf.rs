// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/conf.rs
// Purpose:   The config readers every service definition shares: words, lines, brace blocks, includes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The config readers every service definition shares.
//!
//! A config is read as settings (a name, a value and the section it sits in), with each
//! `include` followed in place so a later file can override an earlier one. Brace formats
//! (nginx, BIND) are read as a tree by [`parse_blocks`].

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;

use super::probe::{Probe, Unread};

/// Most files one config may pull in through includes.
pub(crate) const MAX_FILES: usize = 2000;
/// Most text one config and its includes may total.
pub(crate) const MAX_TOTAL_BYTES: usize = 16 << 20;
/// Deepest include nesting followed.
pub(crate) const MAX_DEPTH: usize = 16;
/// Most files one include pattern may name.
pub(crate) const MAX_MATCHES: usize = 2000;
/// Most folders one config's include patterns may list, a repeated one counted each time.
const MAX_LISTINGS: usize = 2000;
/// Deepest block nesting parsed.
pub(crate) const MAX_BLOCK_DEPTH: usize = 64;
/// Most characters of a variable a config sets, as each can hold several of the one before.
pub(super) const MAX_DEFINE: usize = 4096;
/// Lines of a `TAG:` block searched for its `Default:`.
const TAG_LINES: usize = 400;

/// One setting of a config: its name, the rest of its line, and the section it sits in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The section header it follows, or empty.
    pub section: String,
    /// As written.
    pub name: String,
    /// The value, trimmed.
    pub value: String,
}

/// What one logical line of a config is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Nothing the readers use.
    Skip,
    /// A section header: the settings after it are in this section.
    Section(String),
    /// A setting.
    Setting(String, String),
    /// Files to read in place. `required` makes a pattern that matches nothing a note.
    Include {
        /// Absolute path patterns, each tried in turn.
        patterns: Vec<PathBuf>,
        /// Whether a miss is worth a note.
        required: bool,
    },
}

/// What reading a config and its includes passed over.
#[derive(Debug, Default)]
pub struct Passed {
    /// An unreadable file, a loop, a cap reached.
    pub notes: Vec<String>,
    /// A file not read because it fails the file trust check, and why.
    pub refused: Vec<String>,
}

/// How often a file that several others include is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Includes {
    /// The first time alone, as what it holds is wanted once.
    Once,
    /// Each time, as what it holds belongs to the block that includes it.
    EachTime,
}

/// Reads a config and the files it includes.
pub struct Reader<'a> {
    host: &'a dyn Probe,
    /// Each file opened or tried, with its text where it is read each time and can be.
    seen: HashMap<PathBuf, Option<String>>,
    includes: Includes,
    /// The text given so far, a repeated file's counted each time.
    bytes: usize,
    /// Whether a cap is reached, so no more are opened.
    full: bool,
    /// Folder listings left to the config's includes.
    listings: usize,
    /// What was passed over.
    pub passed: Passed,
}

impl<'a> Reader<'a> {
    /// A reader over `host`.
    #[must_use]
    pub fn new(host: &'a dyn Probe) -> Self {
        Self {
            host,
            seen: HashMap::new(),
            includes: Includes::Once,
            bytes: 0,
            full: false,
            listings: MAX_LISTINGS,
            passed: Passed::default(),
        }
    }

    /// Reads a file each time it is included.
    #[must_use]
    pub const fn each_time(mut self) -> Self {
        self.includes = Includes::EachTime;
        self
    }

    /// The settings of `root` and its includes. `classify` reads each logical line, given the
    /// file it is in.
    pub fn settings(
        &mut self,
        root: &Path,
        comments: &str,
        classify: &mut dyn FnMut(&Path, &str) -> Item,
    ) -> Vec<Setting> {
        let mut out = Vec::new();
        self.file(root, comments, classify, (0, ""), &mut out);
        out
    }

    fn file(
        &mut self,
        path: &Path,
        comments: &str,
        classify: &mut dyn FnMut(&Path, &str) -> Item,
        (depth, section): (usize, &str),
        out: &mut Vec<Setting>,
    ) {
        if depth > MAX_DEPTH {
            self.passed.notes.push(format!(
                "{}: includes nest deeper than {MAX_DEPTH}",
                path.display()
            ));
            return;
        }
        let Some(text) = self.read_once(path) else {
            return;
        };
        // An included file starts in the section its include sits in.
        let mut section = section.to_owned();
        for line in logical_lines(&text, comments) {
            match classify(path, &line) {
                Item::Skip => {}
                Item::Include { .. } if self.full => {}
                Item::Section(name) => section = name,
                Item::Setting(name, value) => out.push(Setting {
                    section: section.clone(),
                    name,
                    value,
                }),
                Item::Include { patterns, required } => {
                    let files = self.expand_all(&patterns);
                    // A glob over a folder with no file yet is how packages ship one.
                    let is_named = patterns.iter().any(|p| !has_wildcard(&p.to_string_lossy()));
                    if files.is_empty() && required && is_named && self.listings > 0 {
                        self.passed.notes.push(format!(
                            "{}: an include matches no file: {}",
                            path.display(),
                            patterns.first().map_or_default(|p| p.display().to_string())
                        ));
                    }
                    for file in files {
                        self.file(&file, comments, classify, (depth + 1, &section), out);
                    }
                }
            }
        }
    }

    /// The first of `patterns` that names files.
    pub fn expand_all(&mut self, patterns: &[PathBuf]) -> Vec<PathBuf> {
        for pattern in patterns {
            // The note was made as the last listing went, one for them all.
            if self.listings == 0 {
                return Vec::new();
            }
            let (files, notes) = expand_noted(self.host, pattern, &mut self.listings);
            self.passed.notes.extend(notes);
            if self.listings == 0 {
                self.passed.notes.push(format!(
                    "includes list more than {MAX_LISTINGS} folders: those after {} are not read",
                    pattern.display()
                ));
            }
            if !files.is_empty() {
                return files;
            }
        }
        Vec::new()
    }

    /// The text of `path`: a file already read where each is read once, over the cap,
    /// unreadable or failing the file trust check is `None`.
    pub fn read_once(&mut self, path: &Path) -> Option<String> {
        if self.full {
            return None;
        }
        let had = self.seen.get(path);
        if had.is_none() && self.seen.len() >= MAX_FILES {
            self.full = true;
            // One note for them all: each is logged.
            self.passed.notes.push(format!(
                "more than {MAX_FILES} files included: {} and those after it not read",
                path.display()
            ));
            return None;
        }
        let read = match had {
            Some(None) => return None,
            Some(Some(text)) => Ok(text.clone()),
            None => {
                let read = self.host.read_text(path);
                let kept = read.as_ref().ok().cloned();
                let kept = kept.filter(|_| self.includes == Includes::EachTime);
                self.seen.insert(path.to_path_buf(), kept);
                read
            }
        };
        match read {
            Ok(text) if self.bytes + text.len() > MAX_TOTAL_BYTES => {
                self.full = true;
                self.passed.notes.push(format!(
                    "more than {MAX_TOTAL_BYTES} bytes of config: {} and those after it not read",
                    path.display()
                ));
                None
            }
            Ok(text) => {
                self.bytes += text.len();
                Some(text)
            }
            Err(Unread::Untrusted(why)) => {
                self.passed.refused.push(refusal(path, &why));
                None
            }
            Err(why @ Unread::Failed(_)) => {
                self.passed.notes.push(format!("{}: {why}", path.display()));
                None
            }
        }
    }
}

/// How a report names a config file that failed the file trust check.
#[must_use]
pub fn refusal(path: &Path, why: &str) -> String {
    format!(
        "config file {} not read: it fails the file trust check: {why}",
        path.display()
    )
}

/// The lines of `text`, comment lines dropped and a trailing backslash joining the next line.
/// `comments` holds the characters that start a comment line.
#[must_use]
pub fn logical_lines(text: &str, comments: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if pending.is_empty() && line.chars().next().is_some_and(|c| comments.contains(c)) {
            continue;
        }
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        if !pending.trim().is_empty() {
            lines.push(pending.trim().to_owned());
        }
        pending.clear();
    }
    if !pending.trim().is_empty() {
        lines.push(pending.trim().to_owned());
    }
    lines
}

/// What a file of shell settings, such as `/etc/sysconfig/apache2`, last sets `name` to, or None
/// where nothing does. A `$` in it is left as written.
///
/// # Errors
///
/// [`Unsure`] where the file has more than settings in it, adds to `name` or never closes a quote.
pub fn shell_setting(text: &str, name: &str) -> Result<Option<String>, Unsure> {
    let mut set = None;
    for line in shell_lines(text).ok_or(Unsure)? {
        let words = words(&line);
        let exported = words.strip_prefix(["export".to_owned()].as_slice());
        let is_name = |text: &str| {
            !text.is_empty()
                && !text.starts_with(|c: char| c.is_ascii_digit())
                && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        for word in exported.unwrap_or(&words) {
            let Some((named, value)) = word.split_once('=') else {
                // `export A` leaves `A` as it was. `A=1 program` sets it for that program alone.
                if exported.is_some() && is_name(word) {
                    continue;
                }
                return Err(Unsure);
            };
            let is_added = |own: &str| own != name && is_name(own);
            if !is_name(named) && !named.strip_suffix('+').is_some_and(is_added) {
                return Err(Unsure);
            }
            if named == name {
                set = Some(value.to_owned());
            }
        }
    }
    Ok(set)
}

/// A shell file that takes a shell to say what it sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsure;

/// The commands of a file of shell settings, with no comment or escaped line end. None where a
/// quote is never closed, an operator such as `&&` makes more of a command than its words, or a
/// backslash inside quotes stands for itself, as [`words`] reads none that way.
fn shell_lines(text: &str) -> Option<Vec<String>> {
    let (mut lines, mut line) = (Vec::new(), String::new());
    let mut quote: Option<char> = None;
    let text = text.replace("\r\n", "\n");
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('\''), '\\') | (None, '&' | '|' | '(' | ')' | '<' | '>' | '`') => return None,
            (None | Some('"'), '\\') => match chars.next() {
                None | Some('\n') => {}
                Some(next) if quote.is_some() && !"$`\"\\".contains(next) => return None,
                Some(next) => line.extend(['\\', next]),
            },
            (Some(open), _) => {
                line.push(c);
                quote = quote.filter(|_| c != open);
            }
            (None, '#') if line.is_empty() || line.ends_with(char::is_whitespace) => {
                while chars.next_if(|c| *c != '\n').is_some() {}
            }
            (None, '\n' | ';') => lines.push(std::mem::take(&mut line)),
            (None, _) => {
                quote = matches!(c, '"' | '\'').then_some(c);
                line.push(c);
            }
        }
    }
    lines.push(line);
    quote.is_none().then_some(lines)
}

/// The words of a line, split on white space. A word may be quoted with `"` or `'`, and a
/// backslash makes the next character literal.
#[must_use]
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (_, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                    started = true;
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(word);
    }
    out
}

/// A name and value split at the first `=`, each trimmed, and the value unquoted when it is
/// wrapped in one pair of quotes.
#[must_use]
pub fn name_value(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once('=')?;
    Some((name.trim().to_owned(), unquote(value.trim())))
}

/// `text` without one surrounding pair of matching quotes.
#[must_use]
pub fn unquote(text: &str) -> String {
    for quote in ['"', '\''] {
        if let Some(inner) = text.strip_prefix(quote).and_then(|t| t.strip_suffix(quote)) {
            return inner.to_owned();
        }
    }
    text.to_owned()
}

/// How a name is matched against a glob: a leading `.` needs a leading `.` in the glob.
pub(crate) const SEGMENT: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: true,
};

/// Whether a path segment holds a wildcard.
pub(crate) fn has_wildcard(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

/// The files and folders `pattern` names, sorted. Only an absolute pattern matches, and a
/// wildcard may sit in any segment.
#[must_use]
pub fn expand(host: &dyn Probe, pattern: &Path) -> Vec<PathBuf> {
    expand_noted(host, pattern, &mut { usize::MAX }).0
}

/// Why `pattern` can match files that [`expand`] doesn't give.
pub(super) fn unlisted(host: &dyn Probe, pattern: &Path) -> Option<String> {
    let (_, notes) = expand_noted(host, pattern, &mut { usize::MAX });
    notes.into_iter().next()
}

/// What [`expand`] gives, and a note for the cap being reached or the pattern's own folder not
/// being listed. Each folder it lists comes off `listings`, and none is listed once that is 0.
fn expand_noted(
    host: &dyn Probe,
    pattern: &Path,
    listings: &mut usize,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut notes = Vec::new();
    if !pattern.is_absolute() {
        return (Vec::new(), notes);
    }
    let mut cut = false;
    let mut literal = true;
    let mut current = vec![PathBuf::from("/")];
    for part in pattern.components() {
        let Component::Normal(segment) = part else {
            continue;
        };
        let segment = segment.to_string_lossy();
        let matcher = has_wildcard(&segment).then(|| glob::Pattern::new(&segment));
        let mut next = Vec::new();
        for dir in &current {
            match &matcher {
                None => next.push(dir.join(segment.as_ref())),
                Some(Ok(_)) if *listings == 0 => break,
                Some(Ok(wanted)) => {
                    *listings -= 1;
                    let names = host.list_dir(dir).unwrap_or_else(|why| {
                        // Under a wildcard, `dir` may as well be a file.
                        if literal {
                            let is_there = host.exists(dir);
                            let there = || format!("{}: {why}", dir.display());
                            notes.extend(host.unseen(dir).or_else(|| is_there.then(there)));
                        }
                        Vec::new()
                    });
                    for name in names {
                        if wanted.matches_with(&name, SEGMENT) {
                            next.push(dir.join(name));
                        }
                    }
                }
                Some(Err(_)) => {}
            }
        }
        literal &= matcher.is_none();
        cut |= next.len() > MAX_MATCHES;
        next.truncate(MAX_MATCHES);
        current = next;
    }
    let mut unseen = None;
    current.retain(|path| {
        let is_there = host.exists(path);
        if !is_there && unseen.is_none() {
            unseen = host.unseen(path);
        }
        is_there
    });
    notes.extend(unseen);
    current.sort();
    if cut {
        notes.push(format!(
            "{} names more than {MAX_MATCHES} files: the rest are not read",
            pattern.display()
        ));
    }
    (current, notes)
}

/// What [`substitute`] does with a variable the lookup does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unset {
    /// Leave it as written.
    Keep,
    /// Replace it with nothing, as a shell does.
    Empty,
    /// Give up: the whole text is `None`.
    Fail,
}

/// `text` with each `$name` and `${name}` replaced by `lookup`. A `${` that never closes, and a
/// `$` with no name, stay as written.
#[must_use]
pub fn substitute(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    unset: Unset,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let (name, tail) = if let Some(braced) = after.strip_prefix('{') {
            let Some(parts) = braced.split_once('}') else {
                out.push_str(&rest[at..]);
                return Some(out);
            };
            parts
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        match (lookup(name), unset) {
            (Some(value), _) => out.push_str(&value),
            (None, _) if name.is_empty() => out.push_str(&rest[at..rest.len() - tail.len()]),
            (None, Unset::Empty) => {}
            (None, Unset::Keep) => out.push_str(&rest[at..rest.len() - tail.len()]),
            (None, Unset::Fail) => return None,
        }
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// `path` made absolute against `base`, with no `..` or `.` left in it.
#[must_use]
pub fn resolve(base: &Path, path: &str) -> PathBuf {
    let joined = if path.starts_with('/') {
        PathBuf::from(path)
    } else {
        base.join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// The folder `path` is in, or the root for a path with none.
#[must_use]
pub fn dir_of(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("/"))
}

/// `name` without case, `-`, `_` and spaces, as setting names are compared.
#[must_use]
pub fn fold(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// The settings of an XML config, one per element.
///
/// An element is named by its `name` attribute or else its tag, and valued by its `value`
/// attribute, its own text or its `Value` child's text. One with no value is left out.
///
/// # Errors
///
/// The text is not XML.
pub fn xml_settings(text: &str) -> Result<Vec<Setting>, String> {
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("is not valid XML: {e}"))?;
    let own_text = |node: roxmltree::Node<'_, '_>| {
        node.text()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    };
    Ok(doc
        .descendants()
        .filter(roxmltree::Node::is_element)
        .filter_map(|node| {
            let name = node
                .attribute("name")
                .or_else(|| node.attribute("Name"))
                .unwrap_or_else(|| node.tag_name().name());
            let value = node
                .attribute("value")
                .or_else(|| node.attribute("Value"))
                .map(|v| v.trim().to_owned())
                .or_else(|| own_text(node))
                .or_else(|| {
                    node.children()
                        .find(|c| c.has_tag_name("Value"))
                        .and_then(own_text)
                })
                .filter(|v| !v.is_empty())?;
            Some(Setting {
                section: String::new(),
                name: name.to_owned(),
                value,
            })
        })
        .collect())
}

/// The settings of a JSON object: each string, number or boolean in it, at any depth, named
/// by the nearest key above it.
///
/// # Errors
///
/// The text is not a JSON object.
pub fn json_settings(text: &str) -> Result<Vec<Setting>, String> {
    let value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("is not valid JSON: {e}"))?;
    tree_settings(&value).ok_or_else(|| "is not a JSON object".to_owned())
}

/// The settings of an LDIF file. A value in base64 that isn't text is left out.
#[must_use]
pub fn ldif_settings(text: &str) -> Vec<Setting> {
    let mut lines: Vec<String> = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        match (line.strip_prefix(' '), lines.last_mut()) {
            (Some(rest), Some(last)) => last.push_str(rest),
            _ => lines.push(line.to_owned()),
        }
    }
    lines
        .iter()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(':'))
        .filter_map(|(name, value)| {
            let value = match value.strip_prefix(':') {
                Some(encoded) => {
                    String::from_utf8(BASE64_STANDARD.decode(encoded.trim()).ok()?).ok()?
                }
                None => value.trim().to_owned(),
            };
            Some(Setting {
                section: String::new(),
                name: name.to_owned(),
                value,
            })
        })
        .collect()
}

/// The settings of a YAML mapping, read as [`json_settings`] reads a JSON object.
///
/// # Errors
///
/// The text is not a YAML mapping.
pub fn yaml_settings(text: &str, origin: &str) -> Result<Vec<Setting>, String> {
    let value = scalo::yaml::from_str_reporting::<serde_json::Value>(
        text,
        origin,
        scalo::yaml::Profile::Config,
    )
    .map_err(|e| format!("is not valid YAML: {e}"))?
    .value;
    // An empty file, or one of comments alone, sets nothing.
    if value.is_null() {
        return Ok(Vec::new());
    }
    tree_settings(&value).ok_or_else(|| "is not a YAML mapping".to_owned())
}

/// Each scalar under `value`, named by the nearest key above it, or `None` when `value` isn't
/// an object.
fn tree_settings(value: &serde_json::Value) -> Option<Vec<Setting>> {
    use serde_json::Value;
    fn walk(name: &str, value: &Value, out: &mut Vec<Setting>) {
        let text = match value {
            Value::String(text) => text.trim().to_owned(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            // An empty list is still a value, which takes the place of an earlier file's.
            Value::Array(items) if items.is_empty() => String::new(),
            Value::Array(items) => {
                for item in items {
                    walk(name, item, out);
                }
                return;
            }
            Value::Object(members) => {
                for (key, item) in members {
                    walk(key, item, out);
                }
                return;
            }
            Value::Null => return,
        };
        out.push(Setting {
            section: String::new(),
            name: name.to_owned(),
            value: text,
        });
    }
    let mut out = Vec::new();
    value.is_object().then(|| {
        walk("", value, &mut out);
        out
    })
}

/// `name` split into the text before its trailing number and the number, so `SQLArg2` sorts
/// before `SQLArg10`.
#[must_use]
pub fn natural_key(name: &str) -> (String, Option<u64>) {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
    (stem.to_lowercase(), name[stem.len()..].parse().ok())
}

/// The value a config documents as the default of `tag`: the line after `Default:` in the
/// `TAG: <tag>` block, without its leading name.
#[must_use]
pub fn documented_default(text: &str, tag: &str) -> Option<String> {
    let mut lines = text.lines().map(|l| l.trim_start_matches('#').trim());
    lines.find(|line| line.strip_prefix("TAG:").is_some_and(|t| t.trim() == tag))?;
    for _ in 0..TAG_LINES {
        let line = lines.next()?;
        if line.starts_with("TAG:") {
            return None;
        }
        if line == "Default:" {
            let next = lines.next()?;
            return next
                .strip_prefix(tag)
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map(|rest| rest.trim().to_owned());
        }
    }
    None
}

/// Whether the file name `name` ends in `.ext`, in any case.
#[must_use]
pub fn has_extension(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
}

/// A statement of a brace format: `name args... ;` or `name args... { children }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The first word.
    pub name: String,
    /// The words after it.
    pub args: Vec<String>,
    /// The statements inside its braces, empty for a statement ending in `;`.
    pub children: Vec<Self>,
    /// Whether it opened a block.
    pub block: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Semi,
    Open,
    Close,
}

/// The statements of a brace format, as BIND reads it with `c_comments` and as nginx does without.
///
/// BIND has `//` and `/* */` comments. In nginx a quote opens only at a word's start, and a `}`
/// inside a word is part of it, and the body of a `*_by_lua_block` is Lua and is passed over. `#`
/// starts a comment in both.
///
/// # Errors
///
/// A quote or comment that never ends, an unbalanced brace, or nesting past 64 levels.
pub fn parse_blocks(text: &str, c_comments: bool) -> Result<Vec<Node>, BadBlocks> {
    blocks(text, c_comments, false)
}

/// [`parse_blocks`] of nginx's format, with each statement ended as nginx wants it.
///
/// # Errors
///
/// What is wrong with the text.
pub fn parse_whole_blocks(text: &str) -> Result<Vec<Node>, BadBlocks> {
    blocks(text, false, true)
}

/// Why text isn't statements and blocks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadBlocks {
    /// It has blocks inside blocks past the limit.
    #[error("blocks nest deeper than {MAX_BLOCK_DEPTH}")]
    TooDeep,
    /// A brace, a quote or a statement is wrong.
    #[error("{0}")]
    Syntax(String),
}

impl From<String> for BadBlocks {
    fn from(why: String) -> Self {
        Self::Syntax(why)
    }
}

impl From<&str> for BadBlocks {
    fn from(why: &str) -> Self {
        Self::Syntax(why.to_owned())
    }
}

fn blocks(text: &str, c_comments: bool, is_strict: bool) -> Result<Vec<Node>, BadBlocks> {
    let tokens = tokenize(text, c_comments, is_strict)?;
    let mut at = 0;
    let nodes = block(&tokens, &mut at, 0, is_strict)?;
    if at < tokens.len() {
        return Err("a `}` has no matching `{`".into());
    }
    Ok(nodes)
}

fn tokenize(text: &str, c_comments: bool, is_strict: bool) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '#' => i = skip_line(&chars, i),
            '/' if c_comments && next == Some('/') => i = skip_line(&chars, i),
            '/' if c_comments && next == Some('*') => {
                let end = (i + 2..chars.len().saturating_sub(1))
                    .find(|&j| chars[j] == '*' && chars[j + 1] == '/')
                    .ok_or("a /* comment never ends")?;
                i = end + 2;
            }
            ';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            '{' => {
                let lua = !c_comments && statement_name(&tokens).ends_with("_by_lua_block");
                tokens.push(Token::Open);
                i += 1;
                if lua {
                    i = lua_end(&chars, i)?;
                }
            }
            '}' => {
                tokens.push(Token::Close);
                i += 1;
            }
            _ => {
                // nginx ends a word at its closing quote, and starts another at a `)` there.
                let is_quoted = is_strict && matches!(c, '"' | '\'');
                let stop = is_quoted.then(|| quote_end(&chars, i));
                let after = stop.and_then(|stop| chars.get(stop));
                if after.is_some_and(|c| !c.is_whitespace() && !";{)".contains(*c)) {
                    return Err("a quote has text right after it".into());
                }
                let stop = stop.unwrap_or(chars.len()).min(chars.len());
                let (word, end) = word_at(&chars[..stop], i, c_comments)?;
                tokens.push(Token::Word(word));
                i = end;
            }
        }
    }
    Ok(tokens)
}

/// The first word of the statement `tokens` ends in, empty between statements.
fn statement_name(tokens: &[Token]) -> &str {
    let words = tokens.iter().rev();
    match words.take_while(|t| matches!(t, Token::Word(_))).last() {
        Some(Token::Word(name)) => name,
        _ => "",
    }
}

/// Where the `}` is that closes the Lua block whose body starts at `from`. A brace in a string or
/// a comment doesn't count.
fn lua_end(chars: &[char], from: usize) -> Result<usize, String> {
    let mut depth = 0_usize;
    let mut i = from;
    while let Some(c) = chars.get(i) {
        match c {
            '"' | '\'' => {
                i += 1;
                while chars.get(i).is_some_and(|q| q != c && *q != '\n') {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
            }
            '-' if chars.get(i + 1) == Some(&'-') => {
                i = lua_long(chars, i + 2)?.unwrap_or_else(|| skip_line(chars, i));
            }
            '[' => i = lua_long(chars, i)?.unwrap_or(i),
            '{' => depth += 1,
            '}' if depth == 0 => return Ok(i),
            '}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    Err("a Lua block never ends".into())
}

/// The last character of the long bracket that opens at `from`, as `[[text]]` or `[=[text]=]`,
/// and `None` where none opens.
fn lua_long(chars: &[char], from: usize) -> Result<Option<usize>, String> {
    let bracket = |at: usize| chars.get(at) == Some(&'[');
    if !bracket(from) {
        return Ok(None);
    }
    let level = chars[from + 1..].iter().take_while(|c| **c == '=').count();
    let text = from + level + 2;
    if !bracket(text - 1) {
        return Ok(None);
    }
    let close: Vec<char> = std::iter::once(']')
        .chain(std::iter::repeat_n('=', level))
        .chain([']'])
        .collect();
    chars[text..]
        .windows(close.len())
        .position(|w| w == close)
        .map(|at| Some(text + at + close.len() - 1))
        .ok_or_else(|| "a Lua long bracket never ends".into())
}

fn skip_line(chars: &[char], from: usize) -> usize {
    chars[from..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(chars.len(), |n| from + n)
}

/// Just past the quote that closes the one at `from`, or past the end where none does.
fn quote_end(chars: &[char], from: usize) -> usize {
    let mut at = from + 1;
    while chars.get(at).is_some_and(|c| *c != chars[from]) {
        at += if chars[at] == '\\' { 2 } else { 1 };
    }
    at + 1
}

/// Adds what a backslash before `next` stands for. nginx keeps one that escapes nothing.
fn push_escaped(word: &mut String, next: char, bind: bool) {
    match next {
        't' if !bind => word.push('\t'),
        'r' if !bind => word.push('\r'),
        'n' if !bind => word.push('\n'),
        '"' | '\'' | '\\' => word.push(next),
        _ if bind => word.push(next),
        _ => word.extend(['\\', next]),
    }
}

/// The word starting at `from` and where it ends. A `${name}` stays inside the word.
fn word_at(chars: &[char], from: usize, bind: bool) -> Result<(String, usize), String> {
    let mut word = String::new();
    let mut i = from;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' | '\'' if bind || i == from => {
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err(format!("a {c} quote never ends")),
                        Some('\\') if i + 1 < chars.len() => {
                            push_escaped(&mut word, chars[i + 1], bind);
                            i += 2;
                        }
                        Some(q) if *q == c => break,
                        Some(other) => {
                            word.push(*other);
                            i += 1;
                        }
                    }
                }
                i += 1;
            }
            '$' if !bind && chars.get(i + 1) == Some(&'{') => {
                word.push_str("${");
                i += 2;
            }
            '\\' if i + 1 < chars.len() => {
                push_escaped(&mut word, chars[i + 1], bind);
                i += 2;
            }
            c if c.is_whitespace() || matches!(c, ';' | '{') || (bind && c == '}') => break,
            c => {
                word.push(c);
                i += 1;
            }
        }
    }
    Ok((word, i))
}

fn block(
    tokens: &[Token],
    at: &mut usize,
    depth: usize,
    is_strict: bool,
) -> Result<Vec<Node>, BadBlocks> {
    if depth > MAX_BLOCK_DEPTH {
        return Err(BadBlocks::TooDeep);
    }
    let mut nodes = Vec::new();
    let mut words: Vec<String> = Vec::new();
    while let Some(token) = tokens.get(*at) {
        match token {
            Token::Semi | Token::Open if is_strict && words.is_empty() => {
                return Err("a statement has no name".into());
            }
            Token::Word(w) => {
                words.push(w.clone());
                *at += 1;
            }
            Token::Semi => {
                push_node(&mut nodes, &mut words, Vec::new(), false);
                *at += 1;
            }
            Token::Open => {
                *at += 1;
                let children = block(tokens, at, depth + 1, is_strict)?;
                if tokens.get(*at) != Some(&Token::Close) {
                    return Err("a `{` has no matching `}`".into());
                }
                *at += 1;
                push_node(&mut nodes, &mut words, children, true);
            }
            Token::Close => break,
        }
    }
    if is_strict && !words.is_empty() {
        return Err("a statement has no `;`".into());
    }
    push_node(&mut nodes, &mut words, Vec::new(), false);
    Ok(nodes)
}

fn push_node(nodes: &mut Vec<Node>, words: &mut Vec<String>, children: Vec<Node>, block: bool) {
    if words.is_empty() {
        return;
    }
    let mut taken = std::mem::take(words).into_iter();
    if let Some(name) = taken.next() {
        nodes.push(Node {
            name,
            args: taken.collect(),
            children,
            block,
        });
    }
}

/// Walks the statements of a brace format and everything it includes, and returns what was
/// passed over.
///
/// Each `include` is followed in place, a relative one read against `root`'s folder. `visit`
/// gets a statement and the names of the blocks around it.
pub fn walk_blocks(
    host: &dyn Probe,
    root: &Path,
    c_comments: bool,
    includes: Includes,
    visit: &mut dyn FnMut(&Node, &[String]),
) -> Passed {
    let mut reader = Reader::new(host);
    reader.includes = includes;
    let base = root
        .parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
    walk_file(
        &mut reader,
        root,
        &base,
        c_comments,
        &mut Vec::new(),
        0,
        visit,
    );
    reader.passed
}

fn walk_file(
    reader: &mut Reader<'_>,
    path: &Path,
    base: &Path,
    c_comments: bool,
    context: &mut Vec<String>,
    depth: usize,
    visit: &mut dyn FnMut(&Node, &[String]),
) {
    if depth > MAX_DEPTH {
        reader.passed.notes.push(format!(
            "{}: includes nest deeper than {MAX_DEPTH}",
            path.display()
        ));
        return;
    }
    let Some(text) = reader.read_once(path) else {
        return;
    };
    match parse_blocks(&text, c_comments) {
        Ok(nodes) => walk_nodes(reader, &nodes, base, c_comments, context, depth, visit),
        Err(why) => reader
            .passed
            .notes
            .push(format!("{}: {why}", path.display())),
    }
}

fn walk_nodes(
    reader: &mut Reader<'_>,
    nodes: &[Node],
    base: &Path,
    c_comments: bool,
    context: &mut Vec<String>,
    depth: usize,
    visit: &mut dyn FnMut(&Node, &[String]),
) {
    for node in nodes {
        if node.name == "include" && !node.block {
            for pattern in &node.args {
                let pattern = resolve(base, pattern);
                let is_named = !pattern.to_string_lossy().contains(['*', '?', '[']);
                let files = reader.expand_all(std::slice::from_ref(&pattern));
                if files.is_empty() && is_named && reader.listings > 0 {
                    (reader.passed.notes)
                        .push(format!("an include matches no file: {}", pattern.display()));
                }
                for file in files {
                    walk_file(reader, &file, base, c_comments, context, depth + 1, visit);
                }
            }
            continue;
        }
        visit(node, context);
        if node.block {
            context.push(node.name.clone());
            walk_nodes(
                reader,
                &node.children,
                base,
                c_comments,
                context,
                depth,
                visit,
            );
            context.pop();
        }
    }
}

/// What reading an Apache config has learned so far: its `Define`s and its `ServerRoot`.
///
/// A line is a directive and the rest of the line. `Include` and `IncludeOptional` take a path,
/// a glob or a folder, read against `ServerRoot`. A `${NAME}` is filled from `Define` lines and
/// from the `export` lines of the `envvars` file beside the config, which is how Debian sets
/// `APACHE_LOG_DIR`. Conditional sections (`<IfModule>`, `<IfDefine>`) are all read, whether or
/// not they apply.
pub struct Apache<'a> {
    host: &'a dyn Probe,
    dir: &'a Path,
    defines: BTreeMap<String, String>,
    server_root: Option<PathBuf>,
    /// The `envvars` file, when it fails the file trust check, and why.
    pub refused: Option<String>,
}

impl<'a> Apache<'a> {
    /// A reader of `config`, with the `envvars` file beside it read.
    #[must_use]
    pub fn new(host: &'a dyn Probe, config: &'a Path) -> Self {
        let dir = dir_of(config);
        let (defines, refused) = envvars(host, &dir.join("envvars"));
        Self {
            host,
            dir,
            defines,
            server_root: None,
            refused,
        }
    }

    /// `text` with each `${NAME}` the config or `envvars` has set by now filled in.
    #[must_use]
    pub fn filled(&self, text: &str) -> String {
        fill(text, &self.defines, Unset::Keep)
    }

    /// What one logical line of the config is.
    pub fn classify(&mut self, line: &str) -> Item {
        if line.starts_with('<') {
            return Item::Skip;
        }
        let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = self.filled(rest.trim());
        let args = words(&rest);
        match name.to_ascii_lowercase().as_str() {
            "define" => {
                if let Some(key) = args.first() {
                    let value = args.get(1).cloned().unwrap_or_default();
                    if value.len() <= MAX_DEFINE {
                        self.defines.insert(key.clone(), value);
                    }
                }
                Item::Skip
            }
            "include" | "includeoptional" => Item::Include {
                patterns: args
                    .first()
                    .map_or_default(|pattern| self.include_candidates(pattern)),
                required: name.eq_ignore_ascii_case("include"),
            },
            lower => {
                if lower == "serverroot"
                    && let Some(root) = args.first()
                {
                    self.server_root = Some(PathBuf::from(root));
                }
                Item::Setting(name.to_owned(), rest)
            }
        }
    }

    /// The absolute patterns an `Include` of `pattern` may mean. A folder includes every file in
    /// it. With no `ServerRoot` yet, the config's folder and the one above it are tried.
    fn include_candidates(&self, pattern: &str) -> Vec<PathBuf> {
        let bases: Vec<PathBuf> = self.server_root.as_ref().map_or_else(
            || vec![self.dir.to_path_buf(), self.dir.join("..")],
            |root| vec![root.clone()],
        );
        bases
            .iter()
            .map(|base| resolve(base, pattern))
            .map(|path| {
                if self.host.list_dir(&path).is_ok() {
                    path.join("*")
                } else {
                    path
                }
            })
            .collect()
    }
}

/// Reads the lines of a lighttpd config, and keeps what each name is set to for those after it.
pub struct Lighttpd<'a> {
    dir: &'a Path,
    set: BTreeMap<String, String>,
}

impl<'a> Lighttpd<'a> {
    /// A reader of `config`, whose folder each relative `include` is read against.
    #[must_use]
    pub fn new(config: &'a Path) -> Self {
        Self {
            dir: dir_of(config),
            set: BTreeMap::new(),
        }
    }

    /// What one logical line of the config is.
    pub fn classify(&mut self, line: &str) -> Item {
        let (name, rest) = split_name(past_condition(line));
        let rest = rest.trim_start();
        if name == "include" {
            let pattern = self.value(rest).unwrap_or_else(|| rest.to_owned());
            return Item::Include {
                patterns: vec![resolve(self.dir, &pattern)],
                required: true,
            };
        }
        let adds = rest.starts_with("+=");
        let value = ["+=", ":=", "="]
            .iter()
            .find_map(|op| rest.strip_prefix(op));
        let value = value.filter(|v| !name.is_empty() && !v.starts_with(['=', '~', '>']));
        let Some(value) = value else {
            return Item::Skip;
        };
        let Some(mut text) = self.value(value) else {
            self.set.remove(&variable(name));
            return Item::Setting(name.to_owned(), value.trim().to_owned());
        };
        if adds && let Some(before) = self.set.get(&variable(name)) {
            text.insert_str(0, before);
        }
        if text.len() <= MAX_DEFINE {
            self.set.insert(variable(name), text.clone());
        } else {
            self.set.remove(&variable(name));
        }
        Item::Setting(name.to_owned(), text)
    }

    /// The strings and names joined with `+` at the start of `text`, or `None` where it is
    /// anything else or names something not set.
    fn value(&self, text: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = text.trim_start();
        loop {
            if let Some(quoted) = rest.strip_prefix('"') {
                let end = closing(quoted, '"')?;
                out.push_str(&quoted[..end].replace("\\\"", "\""));
                rest = &quoted[end + 1..];
            } else {
                let (name, after) = split_name(rest);
                out.push_str(self.set.get(&variable(name))?);
                rest = after;
            }
            if out.len() > MAX_DEFINE {
                return None;
            }
            rest = rest.trim_start();
            match rest.strip_prefix('+') {
                Some(more) => rest = more.trim_start(),
                None => break,
            }
        }
        let ends = rest.is_empty() || rest.starts_with(['#', '}']);
        ends.then_some(out)
    }
}

/// The name `text` starts with, as lighttpd writes one, and what follows it.
fn split_name(text: &str) -> (&str, &str) {
    let ends = |c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c));
    text.split_at(text.find(ends).unwrap_or(text.len()))
}

/// `name` in full, as lighttpd puts `var.` before one without a dot.
fn variable(name: &str) -> String {
    if name.contains('.') {
        name.to_owned()
    } else {
        format!("var.{name}")
    }
}

/// What follows the `{` of the lighttpd condition that `line` opens, or `line` where it opens none.
fn past_condition(line: &str) -> &str {
    let mut line = line;
    loop {
        line = line.trim_start_matches(|c: char| c == '}' || c.is_whitespace());
        if !line.starts_with('$') && split_name(line).0 != "else" {
            return line;
        }
        let (mut quoted, mut escaped) = (false, false);
        let opens = line.char_indices().find(|(_, c)| {
            quoted ^= *c == '"' && !escaped;
            escaped = *c == '\\' && !escaped;
            *c == '{' && !quoted
        });
        let Some((at, _)) = opens else {
            return "";
        };
        line = &line[at + 1..];
    }
}

/// Where `quote` closes in `text`. One after a backslash is part of the value.
pub(super) fn closing(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    text.char_indices().find_map(|(at, c)| {
        let ends = c == quote && !escaped;
        escaped = c == '\\' && !escaped;
        ends.then_some(at)
    })
}

/// `$NAME` and `${NAME}` replaced from `defines`. A name not defined is handled as `unset` says:
/// the script `envvars` is empties it, and a config leaves it as written.
fn fill(text: &str, defines: &BTreeMap<String, String>, unset: Unset) -> String {
    substitute(text, &|name| defines.get(name).cloned(), unset).unwrap_or_default()
}

/// The shell commands of a line. A `;` or `&` outside quotes ends one, and a `#` that starts a
/// word ends the line.
fn commands(line: &str) -> Vec<&str> {
    let (mut found, mut from) = (Vec::new(), 0);
    let (mut quote, mut escaped, mut last) = (None, false, ' ');
    for (at, c) in line.char_indices() {
        if escaped {
            escaped = false;
            // An escaped space or `;` ends no word.
            last = '\\';
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            match c {
                '"' | '\'' => quote = Some(c),
                '#' if last.is_whitespace() || matches!(last, ';' | '&') => {
                    found.push(&line[from..at]);
                    return found;
                }
                ';' | '&' => {
                    found.push(&line[from..at]);
                    from = at + 1;
                }
                _ => {}
            }
        }
        last = c;
    }
    found.push(&line[from..]);
    found
}

/// The `export NAME=value` lines of Debian's `envvars`, with `$NAME` filled from the ones
/// above, and why the file was refused when it fails the file trust check. A line that needs
/// the shell to evaluate it is left out.
fn envvars(host: &dyn Probe, path: &Path) -> (BTreeMap<String, String>, Option<String>) {
    let mut defines = BTreeMap::new();
    let text = match host.read_text(path) {
        Ok(text) => text,
        Err(Unread::Untrusted(why)) => return (defines, Some(refusal(path, &why))),
        Err(Unread::Failed(_)) => return (defines, None),
    };
    let lines = logical_lines(&text, "#");
    for command in lines.iter().flat_map(|line| commands(line)) {
        let Some(rest) = command.trim_start().strip_prefix("export ") else {
            continue;
        };
        let shell = ["$(", "`", ":-", "##"];
        for word in words(rest) {
            if shell.iter().any(|needle| word.contains(needle)) {
                break;
            }
            if let Some((name, value)) = word.split_once('=') {
                let value = fill(value, &defines, Unset::Empty);
                defines.insert(name.to_owned(), value);
            }
        }
    }
    (defines, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host of files held in memory, every one of them trusted.
    #[cfg(unix)]
    #[derive(Default)]
    struct Files(BTreeMap<String, String>);

    #[cfg(unix)]
    impl Files {
        fn with(mut self, path: &str, text: &str) -> Self {
            self.0.insert(path.to_owned(), text.to_owned());
            self
        }
    }

    #[cfg(unix)]
    impl Probe for Files {
        fn exists(&self, path: &Path) -> bool {
            let path = path.to_string_lossy();
            let folder = format!("{}/", path.trim_end_matches('/'));
            self.0.contains_key(path.as_ref()) || self.0.keys().any(|k| k.starts_with(&folder))
        }

        fn read_text(&self, path: &Path) -> Result<String, Unread> {
            self.0
                .get(path.to_string_lossy().as_ref())
                .cloned()
                .ok_or_else(|| Unread::Failed("cannot be read".to_owned()))
        }

        fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
            let folder = format!("{}/", path.to_string_lossy().trim_end_matches('/'));
            if self.0.contains_key(path.to_string_lossy().as_ref()) {
                return Err("cannot be listed".to_owned());
            }
            let mut names: Vec<String> = self
                .0
                .keys()
                .filter_map(|k| k.strip_prefix(&folder)?.split('/').next())
                .map(str::to_owned)
                .collect();
            names.dedup();
            Ok(names)
        }

        fn trust_folder(&self, _dir: &Path) -> Result<(), String> {
            Ok(())
        }

        fn var(&self, _name: &str) -> Option<String> {
            None
        }
    }

    /// Reads `root` as lines of `name value`, where `include <path>` reads that file in place.
    #[cfg(unix)]
    fn read(host: &Files, root: &str) -> (Vec<String>, Passed) {
        let mut reader = Reader::new(host);
        let settings = reader.settings(Path::new(root), "#", &mut |_file, line| match line
            .split_once(' ')
        {
            Some(("include", path)) => Item::Include {
                patterns: vec![PathBuf::from(path)],
                required: true,
            },
            Some((name, value)) => Item::Setting(name.to_owned(), value.to_owned()),
            None => Item::Skip,
        });
        let values = settings.into_iter().map(|s| s.value).collect();
        (values, reader.passed)
    }

    // Unix paths: the parser reads only Linux service configs.
    #[cfg(unix)]
    #[test]
    fn a_glob_names_the_entries_of_each_segment_like_a_shell_and_stops_at_the_cap() {
        let host = Files::default()
            .with("/c/a.conf", "")
            .with("/c/a.conf.bak", "")
            .with("/c/.hidden.conf", "")
            .with("/c/bz", "")
            .with("/c/cx", "")
            .with("/c/d1/x.conf", "")
            .with("/c/d2/x.conf", "")
            .with("/c/d2/y.txt", "");
        let cases = [
            ("/c/*.conf", vec!["/c/a.conf"]),
            ("/c/.*.conf", vec!["/c/.hidden.conf"]),
            ("/c/[ab]*", vec!["/c/a.conf", "/c/a.conf.bak", "/c/bz"]),
            ("/c/[!ab]x", vec!["/c/cx"]),
            ("/c/b?", vec!["/c/bz"]),
            ("/c/d?/x.conf", vec!["/c/d1/x.conf", "/c/d2/x.conf"]),
            ("/c/d*/*.txt", vec!["/c/d2/y.txt"]),
            ("/c/[", vec![]),
            ("c/*.conf", vec![]),
        ];
        for (pattern, want) in cases {
            let got = expand(&host, Path::new(pattern));
            let got: Vec<&str> = got.iter().filter_map(|p| p.to_str()).collect();
            assert_eq!(got, want, "{pattern}");
        }

        let mut many = Files::default();
        for i in 0..MAX_MATCHES + 100 {
            many = many.with(&format!("/m/f{i:04}"), "");
        }
        assert_eq!(expand(&many, Path::new("/m/*")).len(), MAX_MATCHES);
        let mut reader = Reader::new(&many);
        assert_eq!(reader.expand_all(&["/m/*".into()]).len(), MAX_MATCHES);
        assert_eq!(
            reader.passed.notes,
            [format!(
                "/m/* names more than {MAX_MATCHES} files: the rest are not read"
            )]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_lighttpd_line_is_a_setting_an_include_or_passed_over() {
        let set = |name: &str, value: &str| Item::Setting(name.to_owned(), value.to_owned());
        let include = |path: &str| Item::Include {
            patterns: vec![PathBuf::from(path)],
            required: true,
        };
        let mut config = Lighttpd::new(Path::new("/c/l.conf"));
        for (line, want) in [
            ("var.root = \"/v\"", set("var.root", "/v")),
            ("a.b=root+\"/a \\\"b\\\"\"# note", set("a.b", "/v/a \"b\"")),
            ("a.b += \"/c\"", set("a.b", "/v/a \"b\"/c")),
            ("a.b := var.root", set("a.b", "/v")),
            ("a.b = root + gone", set("a.b", "root + gone")),
            ("c.d = a.b", set("c.d", "a.b")),
            ("m = ( \"x\" => \"y\" )", set("m", "( \"x\" => \"y\" )")),
            (
                "} else $HTTP[\"url\"] =~ \"^/{2}\" { k = \"v\" }",
                set("k", "v"),
            ),
            ("$HTTP[\"url\"] =~ \"\\\"\" { k = \"w\" }", set("k", "w")),
            ("root += \"/w\"", set("root", "/v/w")),
            ("var.root = \"/v\"", set("var.root", "/v")),
            ("$HTTP[\"host\"] == \"a\" {", Item::Skip),
            ("else {", Item::Skip),
            ("}", Item::Skip),
            ("\"key\" => \"value\",", Item::Skip),
            ("include root + \"/x/*.conf\"", include("/v/x/*.conf")),
            ("include \"y.conf\"", include("/c/y.conf")),
            ("include_shell \"cat /etc/shadow\"", Item::Skip),
        ] {
            assert_eq!(config.classify(line), want, "{line}");
        }
        for _ in 0..64 {
            config.classify("var.root = root + root");
        }
        assert!(config.set.values().all(|value| value.len() <= MAX_DEFINE));
    }

    #[cfg(unix)]
    #[test]
    fn an_include_folder_that_cannot_be_listed_is_noted() {
        let host = Files::default().with("/c/a", "").with("/c/d/x.conf", "");
        for (pattern, want) in [
            ("/c/a/*", vec!["/c/a: cannot be listed"]),
            ("/c/none/*", vec![]),
            ("/c/*/*.conf", vec![]),
        ] {
            let mut reader = Reader::new(&host);
            reader.expand_all(&[pattern.into()]);
            assert_eq!(reader.passed.notes, want, "{pattern}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn includes_stop_at_each_cap_and_a_loop_reads_each_file_once() {
        let chain = |links: usize| {
            let mut host = Files::default();
            for i in 0..links {
                host = host.with(
                    &format!("/c/f{i}"),
                    &format!("v{i} x\ninclude /c/f{}", i + 1),
                );
            }
            host
        };
        let (values, passed) = read(&chain(MAX_DEPTH + 3), "/c/f0");
        assert_eq!(values.len(), MAX_DEPTH + 1, "root and {MAX_DEPTH} includes");
        assert_eq!(passed.notes.len(), 1, "{:?}", passed.notes);
        assert!(
            passed.notes[0].contains("nest deeper"),
            "{:?}",
            passed.notes
        );

        let looped = Files::default()
            .with("/c/a", "a 1\ninclude /c/b")
            .with("/c/b", "b 2\ninclude /c/a");
        let (values, passed) = read(&looped, "/c/a");
        assert_eq!(values, ["1", "2"]);
        assert!(passed.notes.is_empty(), "{:?}", passed.notes);

        let wide = (0..MAX_FILES + 5).fold(Files::default(), |host, i| {
            host.with(&format!("/w/f{i:04}"), &format!("n {i}"))
        });
        let root = (0..MAX_FILES + 5).fold(String::new(), |text, i| {
            format!("{text}include /w/f{i:04}\n")
        });
        let (values, passed) = read(&wide.with("/w/root", &root), "/w/root");
        assert_eq!(values.len(), MAX_FILES - 1, "the root takes one of the cap");
        assert_eq!(
            passed.notes,
            [format!(
                "more than {MAX_FILES} files included: /w/f{:04} and those after it not read",
                MAX_FILES - 1
            )]
        );

        // One folder named over and over, whose files are read the first time.
        let again = "include /r/*.conf\n".repeat(MAX_LISTINGS + 5);
        let repeats = Files::default()
            .with("/r/one.conf", "n 1")
            .with("/s/after", "n 2")
            .with("/s/root", &format!("{again}include /s/after"));
        let (values, passed) = read(&repeats, "/s/root");
        assert_eq!(values, ["1"]);
        assert_eq!(
            passed.notes,
            [format!(
                "includes list more than {MAX_LISTINGS} folders: those after /r/*.conf are not read"
            )]
        );

        let big = "a".repeat(MAX_TOTAL_BYTES / 2 + 1);
        let heavy = Files::default()
            .with(
                "/b/root",
                "include /b/one\ninclude /b/two\ninclude /b/three",
            )
            .with("/b/one", &format!("x {big}"))
            .with("/b/two", &format!("y {big}"))
            .with("/b/three", "z 3");
        let (values, passed) = read(&heavy, "/b/root");
        assert_eq!(values.len(), 1, "the second file passes the total");
        assert!(
            passed.notes.iter().any(|n| n.contains("bytes of config")),
            "{:?}",
            passed.notes
        );
    }

    #[test]
    fn words_split_on_space_with_quotes_and_escapes() {
        let cases: [(&str, Vec<&str>); 6] = [
            ("a b  c", vec!["a", "b", "c"]),
            (
                r#"CustomLog "/var/log/a b.log" combined"#,
                vec!["CustomLog", "/var/log/a b.log", "combined"],
            ),
            ("x 'y z'", vec!["x", "y z"]),
            (r"a\ b c", vec!["a b", "c"]),
            (r#"e "" f"#, vec!["e", "", "f"]),
            ("", vec![]),
        ];
        for (line, want) in cases {
            assert_eq!(words(line), want, "{line}");
        }
    }

    #[test]
    fn logical_lines_drop_comments_and_join_continuations() {
        let text = "# c\n a \\\n b\n\n; also\nc\n";
        assert_eq!(logical_lines(text, "#;"), ["a  b", "c"]);
        assert_eq!(logical_lines("a\n; x\n", "#"), ["a", "; x"]);
    }

    #[test]
    fn blocks_parse_nested_statements_comments_and_quotes() {
        let text = "user x;\n# c\nhttp {\n  access_log \"/v/a b.log\" main; # t\n  server { error_log ${root}/e.log; }\n}\n";
        let nodes = parse_blocks(text, false).unwrap();
        assert_eq!(nodes.len(), 2);
        let http = &nodes[1];
        assert!(http.block);
        assert_eq!(http.children[0].args, ["/v/a b.log", "main"]);
        assert_eq!(http.children[1].children[0].args, ["${root}/e.log"]);

        let bind = "// c\nlogging { /* x */ channel a { file \"/l\" versions 3; }; category default { a; }; };";
        let nodes = parse_blocks(bind, true).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].children[0].children[0].name, "file");
    }

    #[test]
    fn an_nginx_word_keeps_a_quote_or_brace_that_does_not_start_it() {
        for (text, want) in [
            ("a /what's-new.html;", "/what's-new.html"),
            ("a x'y;z'w;", "x'y"),
            ("a /v}/x;", "/v}/x"),
            ("a 'b;c';", "b;c"),
            ("a x${b}/c;", "x${b}/c"),
            ("a ${b; access_log /v/x;", "${b"),
            (r"a \[x\]\;y;", r"\[x\]\;y"),
            (r#"a "b\"c\t\d";"#, "b\"c\t\\d"),
        ] {
            for nodes in [parse_blocks(text, false), parse_whole_blocks(text)] {
                assert_eq!(nodes.unwrap()[0].args, [want], "{text}");
            }
        }
        // A `)` right after a closing quote starts a word.
        for (text, want) in [
            ("a \"b\");", &["b", ")"][..]),
            ("a 'b')c 'd';", &["b", ")c", "d"]),
        ] {
            assert_eq!(parse_whole_blocks(text).unwrap()[0].args, want, "{text}");
        }
        for text in ["a \"b\"c;", "a 'b'\"c\";", r#"a "b\""c;"#] {
            parse_whole_blocks(text).unwrap_err();
            parse_blocks(text, false).unwrap();
        }
        let bind = parse_blocks("a { b x};", true).unwrap();
        assert_eq!(bind[0].children[0].args, ["x"]);
        assert!(parse_blocks("a { b x};", false).is_err());
    }

    #[test]
    fn the_lua_in_an_nginx_block_is_passed_over() {
        for lua in [
            "local o = {timeout=5}",
            "ngx.say({a={}}) -- don't }",
            r#"local s = "}" .. '\'}'"#,
            "--[[ } ]] local s = [=[ ]] } ]=]",
            "local n = t[1]",
            "",
        ] {
            let text = format!("content_by_lua_block {{ {lua}\n}} access_log /v/x;");
            let nodes = parse_blocks(&text, false).unwrap();
            assert_eq!(nodes.len(), 2, "{lua}");
            assert_eq!(nodes[1].args, ["/v/x"], "{lua}");
        }
        let set = parse_blocks("set_by_lua_block $x { return {} } a b;", false).unwrap();
        assert_eq!((set[0].args.len(), set[1].name.as_str()), (1, "a"));
        for open in ["{ (", "{ \"}", "{ [[ }", "{ {}"] {
            let why = parse_blocks(&format!("log_by_lua_block {open}"), false).unwrap_err();
            let why = why.to_string();
            assert!(why.contains("never ends"), "{open}: {why}");
        }
    }

    #[test]
    fn blocks_refuse_bad_input_by_naming_it() {
        for (text, why) in [
            ("a {", "no matching `}`"),
            ("}", "no matching `{`"),
            ("a \"x", "quote never ends"),
            ("/* x", "never ends"),
        ] {
            let got = parse_blocks(text, true).unwrap_err().to_string();
            assert!(got.contains(why), "{text}: {got}");
        }
        let deep = "a{".repeat(100);
        let got = parse_blocks(&deep, false).unwrap_err();
        assert_eq!(got, BadBlocks::TooDeep);
    }

    #[test]
    fn variables_are_substituted_and_an_unknown_one_is_kept_emptied_or_fatal() {
        let lookup = |name: &str| (name == "DIR").then(|| "/v".to_owned());
        let cases = [
            ("${DIR}/a $DIR/b", Unset::Fail, Some("/v/a /v/b")),
            ("${NOPE}/a", Unset::Keep, Some("${NOPE}/a")),
            ("$NOPE/a", Unset::Keep, Some("$NOPE/a")),
            ("${NOPE}/a", Unset::Empty, Some("/a")),
            ("${NOPE}/a", Unset::Fail, None),
            ("${open", Unset::Fail, Some("${open")),
            ("cost $ 5", Unset::Fail, Some("cost $ 5")),
            ("a ${} b", Unset::Fail, Some("a ${} b")),
            ("a ${}", Unset::Empty, Some("a ${}")),
        ];
        for (text, unset, want) in cases {
            assert_eq!(substitute(text, &lookup, unset).as_deref(), want, "{text}");
        }
    }

    #[test]
    fn names_fold_and_a_documented_default_is_the_line_after_its_heading() {
        for (name, want) in [
            ("Log File", "logfile"),
            ("log-error", "logerror"),
            ("A_b", "ab"),
        ] {
            assert_eq!(fold(name), want);
        }
        let text = "#  TAG: cache_store_log\n#\tx\n#Default:\n# none\n\n#  TAG: access_log\n#\tdoc\n#Default:\n# access_log daemon:/var/log/squid/access.log squid\n#Default Doc:\n#  TAG: cache_log\n#Default:\n# cache_log /var/log/squid/cache.log\n";
        let cases = [
            ("access_log", Some("daemon:/var/log/squid/access.log squid")),
            ("cache_log", Some("/var/log/squid/cache.log")),
            ("cache_store_log", None),
            ("logfile_daemon", None),
        ];
        for (tag, want) in cases {
            assert_eq!(documented_default(text, tag).as_deref(), want, "{tag}");
        }
        assert_eq!(
            documented_default("#  TAG: access_log\n#  TAG: x\n", "access_log"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_path_is_resolved_against_a_base_without_dots() {
        let base = Path::new("/etc/nginx");
        assert_eq!(
            resolve(base, "conf.d/x.conf"),
            Path::new("/etc/nginx/conf.d/x.conf")
        );
        assert_eq!(resolve(base, "../a/./b"), Path::new("/etc/a/b"));
        assert_eq!(resolve(base, "/abs"), Path::new("/abs"));
    }

    #[test]
    fn the_last_plain_assignment_is_what_a_shell_file_sets() {
        for (text, expected) in [
            ("A=1\nA='2 3'\n", Ok(Some("2 3"))),
            ("export B=0 A=1 # A=2\n#A=3\n", Ok(Some("1"))),
            ("A=\"x \\\n  y\"\n", Ok(Some("x   y"))),
            ("A=\"x\ny\"\r\n", Ok(Some("x\ny"))),
            ("A=1; B=2\nB+=3\n", Ok(Some("1"))),
            ("AB=1\n", Ok(None)),
            ("A=$B\n", Ok(Some("$B"))),
            ("A=1\nA+=2\n", Err(Unsure)),
            ("A=1\ntest -n x && A=2\n", Err(Unsure)),
            ("A=1\n[ -f /x ]&&A=2\n", Err(Unsure)),
            ("A=1\nB=1&&A=2\n", Err(Unsure)),
            ("A=1\nB=$(echo A=2)\n", Err(Unsure)),
            ("A='1 & 2'\nexport A\n", Ok(Some("1 & 2"))),
            ("A=1\nexport -n A\n", Err(Unsure)),
            ("A=1\nA\n", Err(Unsure)),
            ("A=0\nif test -f /x; then\n  A=1\nfi\n", Err(Unsure)),
            ("A=1\nunset A\n", Err(Unsure)),
            ("A=1 program\n", Err(Unsure)),
            ("A=1\n. /etc/other\n", Err(Unsure)),
            ("A=\"1\nB=2\n", Err(Unsure)),
            ("A=1\nB='x\\' A=2\n", Err(Unsure)),
            ("A=\"a\\b\"\n", Err(Unsure)),
            ("A=\"a\\\"b\"\n", Ok(Some("a\"b"))),
            ("A=1\n1B=2\n", Err(Unsure)),
            ("A=1\n1B+=2\n", Err(Unsure)),
            ("A=1 =2\n", Err(Unsure)),
            ("A=1 +=2\n", Err(Unsure)),
        ] {
            let set = shell_setting(text, "A");
            assert_eq!(
                set.as_ref().map(Option::as_deref),
                expected.as_ref().map(|set| *set),
                "{text}"
            );
        }
    }
}
