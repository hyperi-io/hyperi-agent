// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/spec.rs
// Purpose:   A check as data: what to read and what it has to be
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A check as data: what to read and what it has to be, as in
//! `compliance/schema/checks.schema.json`.
//!
//! Nothing in a check is run, used as a pattern or fetched.

use std::collections::HashSet;

use serde::de::{Error as _, IntoDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::facts::{Kind, Target, TargetId};
use super::names::{Axis, MAX_VALUE, fits, given, is_printable, object, printable, word};
use super::version::Version;

/// Most checks a site can have.
const MAX_CHECKS: usize = 200;
/// Most values a check can list.
const MAX_LISTED: usize = 64;
/// The name in a set that its summary has.
const SUMMARY: &str = "summary";
/// The set a site's own checks are in, as the start of their ids.
const SITE: &str = "site.";

/// One check.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    /// The set, a dot, then a name in the set.
    pub id: String,
    /// What it checks, for people.
    pub title: String,
    /// How bad a failure is.
    #[serde(default, deserialize_with = "word")]
    pub severity: Severity,
    /// What it is about, for people.
    #[serde(default, deserialize_with = "given")]
    pub target: Option<String>,
    /// Where the value is. None for the TLS checks, whose reader finds its own files.
    #[serde(default, deserialize_with = "given")]
    pub read: Option<Read>,
    /// What the value has to be.
    pub want: Want,
}

/// How bad a failure is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// OCSF severity 2.
    Low,
    /// OCSF severity 3.
    Medium,
    /// OCSF severity 4.
    #[default]
    High,
    /// OCSF severity 5.
    Critical,
}

/// Where a value is, one reader each.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    /// Every value one key of a config file is given.
    Setting(#[serde(deserialize_with = "object")] Setting),
    /// A value under `HKLM`.
    Registry(#[serde(deserialize_with = "object")] Registry),
    /// The installed version of a package.
    Package(#[serde(deserialize_with = "object")] Package),
    /// Who owns a file, or its mode.
    File(#[serde(deserialize_with = "object")] FileProperty),
    /// Whether a service runs, or starts with the host.
    Service(#[serde(deserialize_with = "object")] ServiceProperty),
}

/// One key of a config file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "SettingDoc")]
pub struct Setting {
    /// The files the key is in.
    pub place: Place,
    /// The section the key is in.
    pub section: Option<String>,
    /// The key.
    pub key: String,
    /// Its value when it is set nowhere.
    pub default: Option<String>,
}

/// Where a setting's files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// One file, by its full path.
    File(String, Format),
    /// The files of a service, by its id in `compliance/services`.
    Service(String),
}

/// A setting as written, with `service` or with `file` and `format`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingDoc {
    #[serde(default, deserialize_with = "given")]
    service: Option<String>,
    #[serde(default, deserialize_with = "given")]
    file: Option<String>,
    #[serde(default, deserialize_with = "given")]
    format: Option<String>,
    #[serde(default, deserialize_with = "given")]
    section: Option<String>,
    key: String,
    #[serde(default, deserialize_with = "default_value")]
    default: Option<String>,
}

impl TryFrom<SettingDoc> for Setting {
    type Error = serde::de::value::Error;

    fn try_from(doc: SettingDoc) -> Result<Self, Self::Error> {
        let place = match (doc.service, doc.file, doc.format) {
            (Some(service), None, None) => Place::Service(service),
            (None, Some(file), Some(format)) => {
                Place::File(file, Format::deserialize(format.into_deserializer())?)
            }
            _ => {
                return Err(Self::Error::custom(
                    "neither a service nor a file and its format",
                ));
            }
        };
        Ok(Self {
            place,
            section: doc.section,
            key: doc.key,
            default: doc.default,
        })
    }
}

/// How a config file is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// `[section]` and `key = value`.
    Ini,
    /// `key = value`.
    KeyValue,
    /// `key value`.
    Words,
    /// JSON.
    Json,
    /// YAML.
    Yaml,
}

/// One registry value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    /// The key, from `HKLM`.
    pub key: String,
    /// The value's name.
    pub value: String,
    /// What it is when it is not set.
    #[serde(default, deserialize_with = "default_value")]
    pub default: Option<String>,
}

/// One package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Its name in the host's package database.
    pub name: String,
}

/// One property of a file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileProperty {
    /// The file's full path.
    pub path: String,
    /// Which property.
    #[serde(deserialize_with = "word")]
    pub property: FileAspect,
}

/// What of a file is read. Its content never is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAspect {
    /// The owning account.
    Owner,
    /// The owning group.
    Group,
    /// The mode, in octal.
    Mode,
}

/// One property of a service.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceProperty {
    /// The service's name.
    pub name: String,
    /// Which property.
    #[serde(deserialize_with = "word")]
    pub property: ServiceAspect,
}

/// What of a service is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAspect {
    /// Whether it runs now.
    Running,
    /// Whether it starts with the host.
    Enabled,
}

/// What a value has to be.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Want {
    /// What the reporting profile takes on this axis.
    Profile(#[serde(deserialize_with = "word")] Axis),
    /// Every value is one of these, case ignored.
    OneOf(Listed),
    /// No value is one of these, case ignored.
    NoneOf(Listed),
    /// A dotted version, compared number by number.
    AtLeast(String),
    /// Whether there is a value at all.
    Present(bool),
}

/// The values a check lists, one or more.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "Value")]
pub struct Listed(pub Vec<String>);

impl TryFrom<Value> for Listed {
    type Error = &'static str;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        let listed = match &value {
            Value::Array(items) if (1..=MAX_LISTED).contains(&items.len()) => {
                items.iter().map(scalar).collect()
            }
            Value::Array(_) => None,
            one => scalar(one).map(|one| vec![one]),
        };
        listed.map(Self).ok_or("not a value or a list of them")
    }
}

/// A string, whole number or boolean as a config file has it.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            (text.len() <= MAX_VALUE && text.bytes().all(is_printable)).then(|| text.clone())
        }
        Value::Bool(on) => Some(on.to_string()),
        Value::Number(n) => {
            // A whole number with a decimal point is not written as one.
            (n.is_i64() || n.is_u64()).then(|| n.to_string())
        }
        _ => None,
    }
}

fn default_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    scalar(&Value::deserialize(deserializer)?)
        .map(Some)
        .ok_or_else(|| D::Error::custom("not a value"))
}

impl Check {
    /// The check `value` holds, or None when it breaks the schema.
    pub(super) fn parse(value: &Value) -> Option<Self> {
        object::<_, Self>(value).ok().filter(Self::holds)
    }

    /// The patterns of the schema, which the types leave open.
    fn holds(&self) -> bool {
        is_check_id(&self.id)
            && is_title(&self.title)
            && self.target.as_deref().is_none_or(is_title)
            && self.read.as_ref().is_none_or(Read::holds)
            && match &self.want {
                Want::AtLeast(version) => Version::new(version).is_some(),
                Want::Profile(_) | Want::OneOf(_) | Want::NoneOf(_) | Want::Present(_) => true,
            }
    }

    /// The service whose config it reads.
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        match &self.read {
            Some(Read::Setting(Setting {
                place: Place::Service(id),
                ..
            })) => Some(id),
            _ => None,
        }
    }

    /// The target of a site's own check, or None for one that is not a site's.
    #[must_use]
    pub fn site_target(&self) -> Option<Target> {
        let id = TargetId::new(self.id.strip_prefix(SITE)?)?;
        let name = self.target.as_ref().unwrap_or(&self.title).clone();
        let path = match &self.read {
            Some(Read::Setting(Setting {
                place: Place::File(path, _),
                ..
            })) => path.clone(),
            Some(Read::File(file)) => file.path.clone(),
            _ => String::new(),
        };
        Some(Target {
            path,
            ..Target::new(id, name, Kind::Site)
        })
    }
}

impl Read {
    fn holds(&self) -> bool {
        match self {
            Self::Setting(s) => {
                let is_placed = match &s.place {
                    Place::File(path, Format::KeyValue | Format::Words) => {
                        is_path(path) && s.section.is_none()
                    }
                    Place::File(path, _) => is_path(path),
                    Place::Service(id) => fits(id, 63, is_lower_or_digit, is_id_byte),
                };
                is_placed
                    && s.section.as_deref().is_none_or(|s| printable(s, 128))
                    && printable(&s.key, 128)
            }
            Self::Registry(r) => {
                [r"HKLM\SOFTWARE\", r"HKLM\SYSTEM\"]
                    .iter()
                    .filter_map(|hive| r.key.strip_prefix(hive))
                    .any(|under| printable(under, 240))
                    && printable(&r.value, 128)
            }
            Self::Package(p) => fits(
                &p.name,
                128,
                |b| b.is_ascii_alphanumeric(),
                |b| b.is_ascii_alphanumeric() || b" ._+(),&'[]-".contains(&b),
            ),
            Self::File(f) => is_path(&f.path),
            Self::Service(s) => fits(
                &s.name,
                128,
                |b| b.is_ascii_alphanumeric(),
                |b| b.is_ascii_alphanumeric() || b"@._-".contains(&b),
            ),
        }
    }
}

/// A site's own checks, or which is wrong and why.
pub(super) fn site_checks(rows: &Value) -> Result<Vec<Check>, String> {
    let rows = rows
        .as_array()
        .filter(|rows| rows.len() <= MAX_CHECKS)
        .ok_or("the file is not valid")?;
    let checks = rows
        .iter()
        .zip(1..)
        .map(|(row, n)| Check::parse(row).ok_or_else(|| format!("check {n} is not valid")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ids = HashSet::new();
    for check in &checks {
        let id = &check.id;
        if !id.starts_with(SITE) || check.read.is_none() {
            return Err(format!("{id} is not a site's own check"));
        }
        if matches!(check.want, Want::Profile(_)) {
            return Err(format!("{id} asks for a profile"));
        }
        if !ids.insert(id) {
            return Err(format!("{id} is there twice"));
        }
    }
    Ok(checks)
}

const fn is_lower_or_digit(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

const fn is_id_byte(byte: u8) -> bool {
    is_lower_or_digit(byte) || byte == b'-'
}

/// Whether `text` is a check's id: a set, a dot and a name in the set, never `summary`.
pub(super) fn is_check_id(text: &str) -> bool {
    text.split_once('.').is_some_and(|(set, name)| {
        fits(set, 32, |b| b.is_ascii_lowercase(), is_id_byte)
            && fits(name, 64, is_lower_or_digit, is_id_byte)
            && name != SUMMARY
    })
}

fn is_title(text: &str) -> bool {
    fits(text, 80, |b| b.is_ascii_alphanumeric(), is_printable)
}

/// Whether `text` is a full path on this host, with no share, stream, device name or step up.
fn is_path(text: &str) -> bool {
    if let Some(unix) = text.strip_prefix('/') {
        return printable(unix, 254) && steps_down(unix, '/');
    }
    let Some((drive, rest)) = text.split_once(r":\") else {
        return false;
    };
    let allowed = |b: u8| is_printable(b) && !matches!(b, b'/' | b':');
    fits(drive, 1, |b| b.is_ascii_alphabetic(), |_| false)
        && fits(rest, 250, allowed, allowed)
        && steps_down(rest, '\\')
        && !rest.split('\\').any(is_device)
}

/// Whether every part of `path` is a name, where the last can be empty.
fn steps_down(path: &str, separator: char) -> bool {
    let body = path.strip_suffix(separator).unwrap_or(path);
    body.split(separator)
        .all(|part| !matches!(part, "" | "." | ".."))
}

/// Whether Windows opens a device for `part`, whatever the folder and the extension.
fn is_device(part: &str) -> bool {
    let stem = part.split([' ', '.']).next().unwrap_or_default();
    let stem = stem.to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"]
            .iter()
            .filter_map(|port| stem.strip_prefix(port))
            .any(|n| fits(n, 1, |b| b.is_ascii_digit(), |_| false))
}
