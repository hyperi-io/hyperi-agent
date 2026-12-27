// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/names.rs
// Purpose:   The algorithm names a profile can use, and text made safe for a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The algorithm names a profile can use, and text made safe for a record.

use std::collections::{BTreeMap, HashSet};

use serde::de::{DeserializeOwned, Error as _, IntoDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use super::version::Version;

/// Longest algorithm or profile name in a record.
pub(super) const MAX_NAME: usize = 64;
/// Longest single value in a record.
pub(super) const MAX_VALUE: usize = 256;
/// Longest text in a record.
pub(super) const MAX_TEXT: usize = 800;

/// One part of a TLS setup that a profile rules on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Axis {
    /// Protocol versions.
    Versions,
    /// Cipher suites.
    Ciphers,
    /// Key exchange groups.
    Groups,
    /// Signature algorithms.
    Signatures,
    /// Certificate keys.
    Certificates,
}

impl Axis {
    /// Every axis, in the order the profile schema has them.
    pub const ALL: [Self; 5] = [
        Self::Versions,
        Self::Ciphers,
        Self::Groups,
        Self::Signatures,
        Self::Certificates,
    ];

    /// The axis as a profile spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Versions => "versions",
            Self::Ciphers => "ciphers",
            Self::Groups => "groups",
            Self::Signatures => "signatures",
            Self::Certificates => "certificates",
        }
    }
}

/// What else one algorithm is called.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spellings {
    /// Its code point, such as `0x0304`.
    #[serde(default, deserialize_with = "given")]
    pub code: Option<String>,
    /// Its other names.
    #[serde(default)]
    pub also: Vec<String>,
    /// The first OpenSSL that uses a group or a signature before TLS 1.3, or [`NEVER`].
    #[serde(default, deserialize_with = "given")]
    pub tls12: Option<String>,
    /// The first OpenSSL that leaves a group out of TLS 1.3, or [`NEVER`] for one TLS 1.3 never
    /// had.
    #[serde(default, deserialize_with = "given")]
    pub tls13: Option<String>,
}

/// Which TLS versions a service or a library uses, as far as that is known.
#[derive(Debug, Clone, Copy)]
pub(super) struct Uses {
    /// Any version before TLS 1.3.
    pub(super) tls12: bool,
    pub(super) tls13: bool,
}

/// The `tls12` of a name for TLS 1.3 alone, and the `tls13` of one it never had.
const NEVER: &str = "never";

/// Algorithms by axis and name.
pub(super) type NameRows = BTreeMap<Axis, BTreeMap<String, Object<Spellings>>>;

/// Every spelling of every name, by axis.
#[derive(Debug, Clone, Default)]
pub(super) struct Index {
    names: [BTreeMap<String, String>; Axis::ALL.len()],
    /// What `tls12` says of each group and signature that has it.
    tls12: BTreeMap<String, String>,
    /// What `tls13` says of each group and signature that has it.
    tls13: BTreeMap<String, String>,
    /// OpenSSL's own names for the cipher suites, letter for letter.
    openssl: HashSet<String>,
}

impl Index {
    pub(super) fn of(rows: &NameRows) -> Self {
        let mut index = Self::default();
        for (axis, names) in rows {
            for (name, Object(row)) in names {
                if *axis == Axis::Ciphers {
                    index.openssl.extend(row.also.iter().cloned());
                }
                if let Some(since) = &row.tls12 {
                    index.tls12.insert(name.clone(), since.clone());
                }
                if let Some(until) = &row.tls13 {
                    index.tls13.insert(name.clone(), until.clone());
                }
                for spelling in std::iter::once(name).chain(&row.also).chain(&row.code) {
                    index.names[*axis as usize]
                        .entry(norm(spelling))
                        .or_insert_with(|| name.clone());
                }
            }
        }
        index
    }

    /// Each algorithm that has a two-byte code point, with that and its name.
    pub(super) fn codes(&self, axis: Axis) -> Vec<(u16, &str)> {
        let codes = self.names[axis as usize].iter().filter_map(|(key, name)| {
            let code = u16::from_str_radix(key.strip_prefix("0x")?, 16).ok()?;
            Some((code, name.as_str()))
        });
        codes.collect()
    }

    /// Whether an OpenSSL of `version` can use the group or signature `name` in a TLS version of
    /// `uses`. One whose version isn't known may be the latest.
    pub(super) fn is_used(
        &self,
        axis: Axis,
        name: &str,
        version: Option<&Version>,
        uses: Uses,
    ) -> bool {
        let Some(name) = self.get(axis, &norm(name)) else {
            return true;
        };
        let is_in_tls12 = || {
            self.tls12.get(name).is_none_or(|since| {
                let is_there = |v: &Version| Version::new(since).is_none_or(|from| *v >= from);
                since != NEVER && version.is_none_or(is_there)
            })
        };
        let is_left_out = self.tls13.get(name).is_some_and(|until| {
            let is_past = |v: &Version| Version::new(until).is_some_and(|until| *v >= until);
            until == NEVER || version.is_some_and(is_past)
        });
        uses.tls13 && !is_left_out || (uses.tls12 || !uses.tls13) && is_in_tls12()
    }

    /// Whether `name` is a cipher suite's OpenSSL name, letter for letter.
    pub(super) fn is_openssl(&self, name: &str) -> bool {
        self.openssl.contains(name)
    }

    /// The IANA name for any spelling of it.
    pub(super) fn find(&self, axis: Axis, name: &str) -> Option<String> {
        if !name.is_ascii() {
            return None;
        }
        if axis == Axis::Certificates
            && let Some(bits) = rsa_bits(name)
        {
            return Some(format!("RSA-{bits}"));
        }
        self.get(axis, &norm(name)).cloned()
    }

    fn get(&self, axis: Axis, key: &str) -> Option<&String> {
        self.names[axis as usize].get(key)
    }
}

/// The names this release knows, then a profile's own.
#[derive(Debug, Clone, Copy)]
pub(super) struct Names<'a> {
    pub shared: &'a Index,
    pub own: &'a Index,
}

impl Names<'_> {
    /// The IANA name for any spelling of it.
    pub(super) fn find(self, axis: Axis, name: &str) -> Option<String> {
        (self.shared.find(axis, name)).or_else(|| self.own.find(axis, name))
    }

    /// `values` by IANA name, or as written where nothing knows one, each once in the order found.
    pub(super) fn canonical(self, axis: Axis, values: &[String]) -> Vec<String> {
        let name = |v: &String| self.find(axis, v).unwrap_or_else(|| v.clone());
        distinct(values.iter().map(name))
    }
}

/// Names as a record shows them, each once. Nothing known has a `?`, so one that is cut never
/// becomes one that is known.
pub(super) fn named<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let shown = |name: &String| {
        let shown = clean(name, MAX_NAME);
        if shown.chars().count() < name.chars().count() {
            clean(name, MAX_NAME - 1) + "?"
        } else {
            shown
        }
    };
    distinct(names.into_iter().map(shown))
}

/// Each text once, in the order found.
pub(super) fn distinct(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items.filter(|item| seen.insert(item.clone())).collect()
}

/// The form in which two spellings of a name are equal.
pub(super) fn norm(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '-' | '.' | ' ' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// The size in an RSA key's name, such as `RSA-3072`, or None for any other name.
pub(super) fn rsa_bits(name: &str) -> Option<u32> {
    let key = norm(name);
    let bits = key.strip_prefix("rsa_")?;
    let is_size = matches!(bits.len(), 3..=5)
        && !bits.starts_with('0')
        && bits.bytes().all(|b| b.is_ascii_digit());
    is_size.then(|| bits.parse().ok()).flatten()
}

/// Whether `text` is 1 to `max` characters, the first passing `first` and the others `rest`.
pub(super) fn fits(
    text: &str,
    max: usize,
    first: impl Fn(u8) -> bool,
    rest: impl Fn(u8) -> bool,
) -> bool {
    text.len() <= max
        && text
            .as_bytes()
            .split_first()
            .is_some_and(|(head, tail)| first(*head) && tail.iter().copied().all(rest))
}

/// Whether `text` is 1 to `max` printable ASCII characters.
pub(super) fn printable(text: &str, max: usize) -> bool {
    fits(text, max, is_printable, is_printable)
}

pub(super) const fn is_printable(byte: u8) -> bool {
    matches!(byte, b' '..=b'~')
}

/// Whether `text` has the form of an algorithm's name.
pub(super) fn is_name(text: &str) -> bool {
    fits(
        text,
        MAX_NAME,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || b" ._+/-".contains(&b),
    )
}

/// A character's length in JSON, where a quote or a backslash takes two.
const fn width(c: char) -> usize {
    if matches!(c, '"' | '\\') { 2 } else { 1 }
}

/// `value` as printable ASCII, cut to `limit` characters of JSON.
pub(super) fn clean(value: &str, limit: usize) -> String {
    let mut room = limit;
    value
        .chars()
        .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
        .map_while(|c| {
            room = room.checked_sub(width(c))?;
            Some(c)
        })
        .collect()
}

/// `items` as one list, saying how many did not fit in `limit`.
pub(super) fn joined(items: &[String], limit: usize) -> String {
    let mut text = items.join(", ");
    for kept in (0..items.len()).rev() {
        if text.chars().map(width).sum::<usize>() <= limit {
            break;
        }
        text = format!(
            "{} and {} more",
            items[..kept].join(", "),
            items.len() - kept
        );
    }
    text
}

/// A struct read from an object alone, as serde also takes one from an array of its fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
pub(super) struct Object<T>(#[serde(deserialize_with = "object")] pub T);

/// Reads a struct from an object, and from nothing else.
pub(super) fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let fields = Map::deserialize(deserializer)?;
    serde_json::from_value(Value::Object(fields)).map_err(D::Error::custom)
}

/// Reads an optional field that is there, so an explicit null is a mistake.
pub(super) fn given<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Reads an enum of plain words from a string, and from nothing else.
pub(super) fn word<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let text = String::deserialize(deserializer)?;
    T::deserialize(text.into_deserializer())
}
