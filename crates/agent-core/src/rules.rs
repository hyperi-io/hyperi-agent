// Project:   hyperi-agent
// File:      crates/agent-core/src/rules.rs
// Purpose:   The shared event rules in rules/: their form, and the noise drops in force
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The shared event rules in `rules/`: their form, and the noise drops in force.
//!
//! The files are built in. `scripts/rules.py` holds them to `rules/schema.json` and to what a drop
//! must have, so this reads only what a query or a lookup needs.

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// The `format` of a rules file this build reads.
const FORMAT: u32 = 1;

const NOISE: [&str; 2] = [
    include_str!("../../../rules/noise/windows.json"),
    include_str!("../../../rules/noise/macos.json"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File<T> {
    format: u32,
    rules: Vec<Object<T>>,
}

/// A `T` written as a JSON object. serde reads a struct from a list of its values too.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Read<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Read<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Object<T>, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        from.deserialize_map(Read(PhantomData))
    }
}

/// The rules of a file's `text`.
///
/// # Errors
///
/// Text that isn't JSON, another format, or a rule `T` can't hold.
pub fn parse<T: DeserializeOwned>(text: &str) -> Result<Vec<T>, String> {
    let Object(file): Object<File<T>> = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if file.format != FORMAT {
        return Err(format!(
            "format {} is not {FORMAT}, the one this build reads",
            file.format
        ));
    }
    Ok(file.rules.into_iter().map(|Object(rule)| rule).collect())
}

/// How a line compares its field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// The whole value.
    Equals,
    /// The start of it.
    Prefix,
    /// The end of it.
    Suffix,
    /// Any part of it.
    Contains,
}

/// One line of a rule's `match`: a field and the values any of which it may have.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Object<RawLine>")]
pub struct Line {
    /// A field of `rules/fields.json`.
    pub field: String,
    /// The comparison.
    pub op: Op,
    /// The values.
    pub values: Vec<String>,
    /// The field has something in it and none of the values.
    pub not: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLine {
    field: String,
    equals: Option<Values>,
    prefix: Option<Values>,
    suffix: Option<Values>,
    contains: Option<Values>,
    #[serde(default)]
    not: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Values {
    One(String),
    Many(Vec<String>),
}

impl TryFrom<Object<RawLine>> for Line {
    type Error = String;

    fn try_from(Object(raw): Object<RawLine>) -> Result<Self, String> {
        let mut found = [
            (Op::Equals, raw.equals),
            (Op::Prefix, raw.prefix),
            (Op::Suffix, raw.suffix),
            (Op::Contains, raw.contains),
        ]
        .into_iter()
        .filter_map(|(op, values)| values.map(|values| (op, values)));
        let (Some((op, values)), None) = (found.next(), found.next()) else {
            return Err(format!(
                "`{}` needs one of equals, prefix, suffix and contains",
                raw.field
            ));
        };
        let values = match values {
            Values::One(value) => vec![value],
            Values::Many(values) => values,
        };
        // An empty prefix would match every value.
        if values.is_empty() || values.iter().any(String::is_empty) {
            return Err(format!("`{}` has an empty value", raw.field));
        }
        Ok(Self {
            field: raw.field,
            op,
            values,
            not: raw.not,
        })
    }
}

impl Line {
    /// Whether the line holds for a field that has `text`, case included.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        let any = self.values.iter().any(|value| match self.op {
            Op::Equals => text == value,
            Op::Prefix => text.starts_with(value.as_str()),
            Op::Suffix => text.ends_with(value.as_str()),
            Op::Contains => text.contains(value.as_str()),
        });
        // An empty field is as one that isn't there, as macOS's own predicates have it.
        !text.is_empty() && any != self.not
    }
}

/// What a noise drop is filed under.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum Filed {
    /// Events of the Windows Event Log.
    WindowsEvent {
        /// The channel the event is in.
        channel: String,
        /// Its ids.
        event_ids: Vec<u32>,
        /// The provider, where ids repeat.
        provider: Option<String>,
    },
    /// Records of the macOS unified log.
    MacosLog {
        /// The process name.
        process: String,
    },
}

/// A drop of `rules/noise/`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Noise {
    /// Its id, for life.
    pub id: String,
    /// Where it applies.
    #[serde(flatten)]
    pub filed: Filed,
    /// What must all hold.
    #[serde(rename = "match")]
    pub lines: Vec<Line>,
}

/// The noise drops in force: the shipped ones, less those a site turned off.
#[derive(Debug, Clone, Default)]
pub struct NoiseFilter {
    drops: Arc<[Noise]>,
}

impl NoiseFilter {
    /// The shipped drops but the ids in `except`, or none with `on` false.
    #[must_use]
    pub fn new(on: bool, except: &[String]) -> Self {
        if !on {
            return Self::default();
        }
        let mut drops = shipped();
        drops.retain(|drop| !except.contains(&drop.id));
        Self {
            drops: drops.into(),
        }
    }

    /// The drops of a rules file's `text`.
    ///
    /// # Errors
    ///
    /// As [`parse`].
    pub fn from_text(text: &str) -> Result<Self, String> {
        Ok(Self {
            drops: parse::<Noise>(text)?.into(),
        })
    }

    /// Each drop in force.
    pub fn iter(&self) -> impl Iterator<Item = &Noise> {
        self.drops.iter()
    }
}

/// Every shipped drop. A file that can't be read filters nothing, so it never costs an event.
fn shipped() -> Vec<Noise> {
    let read = |text: &&str| {
        parse(text).unwrap_or_else(|e| {
            tracing::error!(error = %e, "a built-in noise file can't be read, so it filters nothing");
            Vec::new()
        })
    };
    NOISE.iter().flat_map(read).collect()
}

/// The ids in `except` that no shipped drop has.
#[must_use]
pub fn unknown_exceptions(except: &[String]) -> Vec<&str> {
    if except.is_empty() {
        return Vec::new();
    }
    let ids: BTreeSet<String> = shipped().into_iter().map(|drop| drop.id).collect();
    let unknown = except.iter().filter(|id| !ids.contains(*id));
    unknown.map(String::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rules_file_is_read_whole_or_refused() {
        for text in NOISE {
            parse::<Noise>(text).unwrap();
        }
        let drop = |line: &str| {
            format!(
                r#"{{"format": 1, "rules": [{{"id": "a", "source": "macos-log", "process": "p", "drop": "noise", "match": [{line}]}}]}}"#
            )
        };
        let good = drop(r#"{"field": "category", "equals": ["x", "y"], "not": true}"#);
        let filter = NoiseFilter::from_text(&good).unwrap();
        assert_eq!(filter.iter().next().unwrap().lines[0].values, ["x", "y"]);
        for (text, want) in [
            (good.replace("\"format\": 1", "\"format\": 2"), "format 2"),
            (good.replace("macos-log", "audit-key"), "unknown variant"),
            (good.replace("\"rules\"", "\"rule\""), "unknown field"),
            (drop(r#"{"field": "f"}"#), "needs one of"),
            (
                drop(r#"{"field": "f", "equals": "a", "prefix": "b"}"#),
                "needs one of",
            ),
            (drop(r#"{"field": "f", "prefix": ""}"#), "empty value"),
            (drop(r#"{"field": "f", "equals": []}"#), "empty value"),
            (drop(r#"{"field": "f", "regex": "a"}"#), "unknown field"),
            ("[1, []]".to_owned(), "an object"),
            (r#"{"format": 1, "rules": [["a"]]}"#.to_owned(), "an object"),
            (drop(r#"["f", "a"]"#), "an object"),
        ] {
            let why = NoiseFilter::from_text(&text).unwrap_err();
            assert!(why.contains(want), "{text}: {why}");
        }
    }

    #[test]
    fn a_line_compares_as_its_operator_says() {
        for (line, hits, misses) in [
            (r#""equals": "ab""#, &["ab"][..], &["abc", "AB", ""][..]),
            (r#""prefix": ["ab", "x"]"#, &["abc", "xy"], &["cab", ""]),
            (r#""suffix": "bc""#, &["abc"], &["bcd"]),
            (r#""contains": "b""#, &["abc"], &["ac"]),
            (
                r#""equals": ["a", "b"], "not": true"#,
                &["c"],
                &["a", "b", ""],
            ),
        ] {
            let line: Line = serde_json::from_str(&format!(r#"{{"field": "f", {line}}}"#)).unwrap();
            assert!(hits.iter().all(|text| line.matches(text)), "{line:?}");
            assert!(!misses.iter().any(|text| line.matches(text)), "{line:?}");
        }
    }

    #[test]
    fn an_exception_that_names_no_drop_is_told() {
        assert!(NoiseFilter::new(false, &[]).iter().next().is_none());
        let except = ["not-a-drop".to_owned()];
        assert_eq!(unknown_exceptions(&except), ["not-a-drop"]);
    }
}
