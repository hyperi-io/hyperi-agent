// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/profile.rs
// Purpose:   A reporting profile: what passes on each axis, and until when
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A reporting profile: what passes on each axis, and until when, as in
//! `compliance/schema/profile.schema.json`.
//!
//! It says what is reported and never what the agent's own connections accept.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use time::Date;
use time::format_description::well_known::Iso8601;

use super::Shared;
use super::names::{
    Axis, Index, MAX_NAME, MAX_TEXT, NameRows, Names, Object, Spellings, clean, fits, given,
    is_name, joined, norm, printable, rsa_bits,
};

/// Most names in one list, or in one axis of a profile's own names.
const MAX_NAMES: usize = 128;
/// Most names an axis can require, and most other spellings of one name.
const MAX_FEW: usize = 16;
/// What a cipher list can say that is no one suite, which a profile can't give a meaning.
const KEYWORDS: [&str; 3] = ["default", "high", "medium"];
/// Every key of a profile but its axes, in the schema's order.
const KEYS: [&str; 7] = [
    "schema", "name", "version", "title", "source", "extends", "names",
];

/// What one axis takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Limits {
    /// Names that pass.
    pub allow: Vec<String>,
    /// Names that pass with a warning, up to and including a date.
    pub until: Vec<(String, Date)>,
    /// Names that must be there, each from a date or always.
    pub require: Vec<(String, Option<Date>)>,
}

/// What a profile says of one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ruling {
    Allowed,
    Until(Date),
    Expired,
    Refused,
}

impl Limits {
    /// Each accepted name, with its last day where it has one.
    pub(super) fn wanted(&self) -> String {
        let dated = self.until.iter().map(|(n, day)| format!("{n} until {day}"));
        let all: Vec<String> = self.allow.iter().cloned().chain(dated).collect();
        joined(&all, MAX_TEXT)
    }

    /// What the axis says of `name` on the day `today`.
    pub(super) fn rule(&self, name: &str, today: Date) -> Ruling {
        let Some(entry) = self.entry(name) else {
            return Ruling::Refused;
        };
        match self.until.iter().find(|(n, _)| n == entry) {
            None => Ruling::Allowed,
            Some((_, day)) if today <= *day => Ruling::Until(*day),
            Some(_) => Ruling::Expired,
        }
    }

    /// The entry that says what `name` gets, for an RSA key the one nearest its size.
    fn entry(&self, name: &str) -> Option<&str> {
        let dated = self.until.iter().map(|(dated, _)| dated);
        matching(name, self.allow.iter().chain(dated))
    }

    /// This axis with each name it requires accepted too.
    fn whole(mut self) -> Self {
        for (name, _) in &self.require {
            // The date of a smaller RSA key is no date for the size it requires.
            let is_held = self.entry(name).is_some_and(|entry| {
                entry == name || self.allow.iter().any(|allowed| allowed == entry)
            });
            if !is_held {
                self.allow.push(name.clone());
            }
        }
        self
    }

    /// This axis with `more` added, whose word on a name wins.
    fn with(mut self, more: Self) -> Self {
        let is_dated = |name: &String| more.until.iter().any(|(dated, _)| dated == name);
        self.allow.retain(|name| !is_dated(name));
        for name in more.allow {
            if !self.allow.contains(&name) {
                self.allow.push(name);
            }
        }
        replace_each(&mut self.until, more.until);
        self.until.retain(|(name, _)| !self.allow.contains(name));
        replace_each(&mut self.require, more.require);
        self
    }
}

/// Adds each pair of `more` to `pairs`, a name that is there keeping its place.
fn replace_each<T>(pairs: &mut Vec<(String, T)>, more: Vec<(String, T)>) {
    for (name, value) in more {
        match pairs.iter_mut().find(|(n, _)| *n == name) {
            Some((_, old)) => *old = value,
            None => pairs.push((name, value)),
        }
    }
}

/// The entry that takes `name`, an RSA entry taking its size and larger.
fn matching<'a>(name: &str, entries: impl Iterator<Item = &'a String> + Clone) -> Option<&'a str> {
    if let Some(same) = entries.clone().find(|entry| *entry == name) {
        return Some(same);
    }
    let size = rsa_bits(name)?;
    entries
        .filter_map(|entry| Some((rsa_bits(entry)?, entry.as_str())))
        .filter(|(least, _)| *least <= size)
        .max_by_key(|(least, _)| *least)
        .map(|(_, entry)| entry)
}

/// Whether the entry `entry` takes `name`.
pub(super) fn takes(entry: &str, name: &str) -> bool {
    let entry = entry.to_owned();
    matching(name, std::iter::once(&entry)).is_some()
}

/// A profile with its base merged in.
#[derive(Debug, Clone, Default)]
pub(super) struct Profile {
    pub name: String,
    pub version: String,
    axes: [Option<Limits>; Axis::ALL.len()],
    names: NameRows,
    own: Index,
}

impl Profile {
    /// The profile `doc` describes, or its first mistake.
    pub(super) fn load(doc: &Value, shared: &Shared) -> Result<Self, String> {
        let is_taken = |name: &str| {
            shared
                .profiles
                .get(name)
                .is_some_and(|built_in| built_in != doc)
        };
        let read = Doc::read(doc, is_taken)?;
        let own = Index::of(&read.names);
        let names = Names {
            shared: &shared.names,
            own: &own,
        };
        let mut axes: [Option<Limits>; Axis::ALL.len()] = Default::default();
        if let Some(base) = &read.extends {
            let base = shared
                .profiles
                .get(base)
                .ok_or_else(|| format!("extends: {base} is not a built-in profile"))?;
            for (axis, limits) in Doc::read(base, |_| false)?.axes {
                axes[axis as usize] = Some(limits.look_up(axis, names)?);
            }
        }
        for (axis, limits) in read.axes {
            let replaces = limits.replace;
            let more = limits.look_up(axis, names)?;
            let slot = &mut axes[axis as usize];
            *slot = Some(match slot.take() {
                Some(base) if !replaces => base.with(more),
                _ => more,
            });
        }
        Ok(Self {
            name: read.name,
            version: read.version,
            axes: axes.map(|axis| axis.map(Limits::whole)),
            names: read.names,
            own,
        })
    }

    /// What `axis` takes, or None when the profile sets nothing for it.
    pub(super) const fn limits(&self, axis: Axis) -> Option<&Limits> {
        self.axes[axis as usize].as_ref()
    }

    /// The names it can use: this release's, then its own.
    pub(super) const fn names<'a>(&'a self, shared: &'a Index) -> Names<'a> {
        Names {
            shared,
            own: &self.own,
        }
    }

    /// The SHA-256 of the lists and names, the same in every reporter.
    pub(super) fn digest(&self) -> String {
        let mut text = format!("{} {}", self.name, self.version);
        for (axis, rows) in &self.names {
            for (name, Object(row)) in rows {
                let also: Vec<String> = row.also.iter().map(|other| norm(other)).collect();
                let _ = write!(
                    text,
                    "\n{} name {} {} {}",
                    axis.as_str(),
                    norm(name),
                    row.code.as_deref().unwrap_or("-"),
                    also.join(",")
                );
            }
        }
        for axis in Axis::ALL {
            let Some(limits) = self.limits(axis) else {
                continue;
            };
            let axis = axis.as_str();
            for name in &limits.allow {
                let _ = write!(text, "\n{axis} allow {name}");
            }
            if limits.allow.is_empty() && limits.until.is_empty() && limits.require.is_empty() {
                let _ = write!(text, "\n{axis} takes nothing");
            }
            for (name, day) in &limits.until {
                let _ = write!(text, "\n{axis} until {name} {day}");
            }
            for (name, day) in &limits.require {
                let day = day.map_or_else(|| "-".to_owned(), |day| day.to_string());
                let _ = write!(text, "\n{axis} require {name} {day}");
            }
        }
        crate::hashes::text_hash(&text)
    }
}

/// A profile as written, every key within the schema and no name looked up yet.
struct Doc {
    name: String,
    version: String,
    extends: Option<String>,
    names: NameRows,
    axes: Vec<(Axis, Written)>,
}

/// An axis as written.
struct Written {
    allow: Vec<String>,
    until: Vec<(String, Date)>,
    require: Vec<(String, Option<Date>)>,
    replace: bool,
}

impl Doc {
    /// Reads `doc`, naming the first mistake: a key that isn't one, one that is missing, then a
    /// wrong value in the schema's order. `is_taken` says whether another profile has a name.
    fn read(doc: &Value, is_taken: impl Fn(&str) -> bool) -> Result<Self, String> {
        let invalid = || "the profile is not valid".to_owned();
        let doc = doc.as_object().ok_or_else(invalid)?;
        let known = |key: &str| KEYS.contains(&key) || Axis::ALL.iter().any(|a| a.as_str() == key);
        if let Some(odd) = doc.keys().filter(|key| !known(key)).min() {
            return Err(format!(
                "{} is not a key of a profile",
                clean(odd, MAX_NAME)
            ));
        }
        if ["schema", "name", "version"]
            .iter()
            .any(|key| !doc.contains_key(*key))
        {
            return Err(invalid());
        }
        part(doc, "schema", |n: Value| {
            (n.as_f64() == Some(1.0)).then_some(())
        })?;
        let name = part(doc, "name", |name: String| {
            let id = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            fits(&name, 63, id, |b| id(b) || b == b'-').then_some(name)
        })?;
        if let Some(name) = name.as_ref().filter(|name| is_taken(name)) {
            return Err(format!("name: {name} is a built-in profile's"));
        }
        let version = part(doc, "version", |version: String| {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
            fits(&version, 32, allowed, allowed).then_some(version)
        })?;
        part(doc, "title", |title: String| {
            printable(&title, 200).then_some(())
        })?;
        part(doc, "source", |source: String| {
            let shown = |b: u8| b.is_ascii_graphic();
            let page = source.strip_prefix("https://")?;
            fits(page, 192, shown, shown).then_some(())
        })?;
        let extends = part(doc, "extends", |base: String| {
            matches!(base.as_str(), "cnsa2" | "cnsa2-strict").then_some(base)
        })?;
        let names = part(doc, "names", |Object(names): Object<NameRows>| {
            let mut axes = names.iter();
            axes.all(|(axis, rows)| own_names_hold(*axis, rows))
                .then_some(names)
        })?;
        let mut axes = Vec::new();
        for axis in Axis::ALL {
            if let Some(limits) = part(doc, axis.as_str(), AxisDoc::read)? {
                axes.push((axis, limits));
            }
        }
        Ok(Self {
            name: name.unwrap_or_default(),
            version: version.unwrap_or_default(),
            extends,
            names: names.unwrap_or_default(),
            axes,
        })
    }
}

/// The value of `key` as `read` takes it, None when it isn't there.
fn part<T: DeserializeOwned, U>(
    doc: &Map<String, Value>,
    key: &str,
    read: impl FnOnce(T) -> Option<U>,
) -> Result<Option<U>, String> {
    doc.get(key)
        .map(|value| {
            let value = T::deserialize(value).ok().and_then(read);
            value.ok_or_else(|| format!("{key} is not valid"))
        })
        .transpose()
}

/// Whether a profile's own names for one axis keep to the schema, and each spelling is of one
/// name. A word such as `AES128` or `ECDHE+AESGCM` is a class of cipher suites in OpenSSL, and each
/// suite's name has a dash or an underscore. `TLSv1.2` is one too, however it's spelled.
fn own_names_hold(axis: Axis, rows: &BTreeMap<String, Object<Spellings>>) -> bool {
    let is_suite = |name: &String| {
        name.contains(['-', '_']) && !name.contains('+') && !norm(name).starts_with("tlsv")
    };
    // An RSA key's size is no other algorithm's name, as any larger one passes for it.
    let is_one =
        |name: &String| rsa_bits(name).is_none() && (axis != Axis::Ciphers || is_suite(name));
    let hex = |b: u8| b.is_ascii_digit() || matches!(b, b'A'..=b'F');
    let mut taken = HashSet::new();
    let mut is_free = |name: &String, row: &Spellings| {
        let spellings = std::iter::once(name).chain(&row.also).chain(&row.code);
        let spellings: HashSet<String> = spellings.map(|text| norm(text)).collect();
        (spellings.into_iter()).all(|text| !KEYWORDS.contains(&text.as_str()) && taken.insert(text))
    };
    rows.len() <= MAX_NAMES
        && rows.iter().all(|(name, Object(row))| {
            is_name(name)
                && is_free(name, row)
                && std::iter::once(name).chain(&row.also).all(is_one)
                && row.tls12.is_none()
                && row.tls13.is_none()
                && row.also.len() <= MAX_FEW
                && row.also.iter().all(|other| is_name(other))
                && row.code.as_deref().is_none_or(|code| {
                    code.strip_prefix("0x")
                        .is_some_and(|digits| digits.len() == 4 && digits.bytes().all(hex))
                })
        })
}

/// One axis: a list, or what passes, until when and what is required.
#[derive(Deserialize)]
#[serde(untagged)]
enum AxisDoc {
    List(List),
    Limits(Object<LimitsDoc>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum List {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsDoc {
    #[serde(default, deserialize_with = "given")]
    allow: Option<List>,
    #[serde(default)]
    until: Vec<Object<Dated>>,
    #[serde(default, deserialize_with = "given")]
    require: Option<Needs>,
    #[serde(default)]
    replace: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dated {
    name: String,
    date: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Needs {
    One(String),
    Many(Vec<Need>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Need {
    Always(String),
    Since(Object<Since>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Since {
    name: String,
    from: String,
}

impl List {
    /// The names, or None when one isn't a name or there are too many.
    fn names(self) -> Option<Vec<String>> {
        let names = match self {
            Self::One(name) => vec![name],
            Self::Many(names) => names,
        };
        (names.len() <= MAX_NAMES && names.iter().all(|name| is_name(name))).then_some(names)
    }
}

impl AxisDoc {
    fn read(self) -> Option<Written> {
        let doc = match self {
            Self::List(list) => {
                return Some(Written {
                    allow: list.names()?,
                    until: Vec::new(),
                    require: Vec::new(),
                    replace: false,
                });
            }
            Self::Limits(Object(doc)) => doc,
        };
        let named = |name: String| is_name(&name).then_some(name);
        let until = doc
            .until
            .into_iter()
            .map(|Object(entry)| Some((named(entry.name)?, day(&entry.date)?)))
            .collect::<Option<Vec<_>>>()?;
        let require = match doc.require {
            None => Vec::new(),
            Some(Needs::One(name)) => vec![(named(name)?, None)],
            Some(Needs::Many(needs)) => needs
                .into_iter()
                .map(|need| match need {
                    Need::Always(name) => Some((named(name)?, None)),
                    Need::Since(Object(since)) => {
                        Some((named(since.name)?, Some(day(&since.from)?)))
                    }
                })
                .collect::<Option<Vec<_>>>()?,
        };
        (until.len() <= MAX_NAMES && require.len() <= MAX_FEW).then_some(Written {
            allow: doc.allow.map_or_else(|| Some(Vec::new()), List::names)?,
            until,
            require,
            replace: doc.replace,
        })
    }
}

/// The date `text` is, in this century and written as `2031-12-31`.
fn day(text: &str) -> Option<Date> {
    let day = Date::parse(text, &Iso8601::DATE).ok()?;
    (text.starts_with("20") && day.to_string() == text).then_some(day)
}

impl Written {
    /// The axis with every name looked up, or the first that nothing knows.
    fn look_up(self, axis: Axis, names: Names<'_>) -> Result<Limits, String> {
        let known = |name: String| {
            names
                .find(axis, &name)
                .ok_or_else(|| format!("{}: {name} is not a known name", axis.as_str()))
        };
        let until = self.until.into_iter().map(|(n, day)| Ok((known(n)?, day)));
        let require = self
            .require
            .into_iter()
            .map(|(n, day)| Ok((known(n)?, day)));
        // The order the names are looked up in is the order a mistake is named in.
        let until: Vec<(String, Date)> = until.collect::<Result<_, String>>()?;
        let require: Vec<(String, _)> = require.collect::<Result<_, String>>()?;
        let allow = self.allow.into_iter().map(known);
        let allow: Vec<String> = allow.collect::<Result<_, _>>()?;
        once(axis, until.iter().map(|(name, _)| name).chain(&allow))?;
        once(axis, require.iter().map(|(name, _)| name))?;
        Ok(Limits {
            allow,
            until,
            require,
        })
    }
}

/// Whether each of `names`, one list of `axis`, is there once, or the first that is there twice.
fn once<'a>(axis: Axis, mut names: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let mut seen = HashSet::new();
    let twice = names.find(|name| !seen.insert(*name));
    twice.map_or(Ok(()), |name| {
        Err(format!("{}: {name} is there twice", axis.as_str()))
    })
}
