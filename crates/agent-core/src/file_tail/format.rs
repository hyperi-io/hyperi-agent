// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/format.rs
// Purpose:   W3C, CSV and container log line formats for the file tail
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! W3C extended, CSV, container and Windows DNS debug log lines: which fields a line holds and
//! how it splits.
//!
//! The field names a stream has seen are part of its cursor, so a file resumed past its
//! header still knows them.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Map, Value};

use super::container::{self, Piece};
use super::dns::DateOrder;

/// The most bytes of field names kept in one stream's cursor. Names past it are not kept, and
/// the lines they would have named go out with a `parse_error`.
pub const MAX_NAMES_BYTES: usize = 16 * 1024;

/// How a file's lines become fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    /// A line is the message and nothing more.
    Plain,
    /// W3C extended log format: `#Fields:` names the fields of the lines after it.
    W3c,
    /// RFC 4180 lines.
    Csv {
        /// The field names, or `None` when the first line of the file holds them.
        columns: Option<Vec<String>>,
    },
    /// Kubernetes CRI lines: time, stream, a `P` or `F` tag and the content.
    Cri,
    /// Docker json-file lines.
    DockerJson,
    /// Windows DNS Server debug log: each `PACKET` line is a record and every other line is
    /// dropped.
    WindowsDnsDebug {
        /// The order of day, month and year in the date the server writes.
        date_order: DateOrder,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    W3c,
    Csv,
}

impl Kind {
    const fn tag(self) -> u8 {
        match self {
            Self::W3c => 1,
            Self::Csv => 2,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::W3c),
            2 => Some(Self::Csv),
            _ => None,
        }
    }
}

/// The field names in force for a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Names {
    kind: Kind,
    list: Arc<[String]>,
    /// The form kept in a cursor. `None` for names the config gives, which a restart reads
    /// from the config again.
    stored: Option<Bytes>,
}

impl Names {
    /// Names read from a file, or `None` when they are too long to keep in a cursor.
    fn from_file(kind: Kind, list: Vec<String>) -> Option<Self> {
        let mut stored = vec![kind.tag()];
        for name in &list {
            let len = u16::try_from(name.len()).ok()?;
            stored.extend_from_slice(&len.to_le_bytes());
            stored.extend_from_slice(name.as_bytes());
        }
        if stored.len() > MAX_NAMES_BYTES {
            return None;
        }
        Some(Self {
            kind,
            list: list.into(),
            stored: Some(Bytes::from(stored)),
        })
    }

    /// The names a cursor holds.
    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let (&tag, mut rest) = bytes.split_first()?;
        let kind = Kind::from_tag(tag)?;
        let mut list = Vec::new();
        while !rest.is_empty() {
            let (len, after) = rest.split_first_chunk::<2>()?;
            let len = usize::from(u16::from_le_bytes(*len));
            let name = after.get(..len)?;
            list.push(String::from_utf8(name.to_vec()).ok()?);
            rest = &after[len..];
        }
        Some(Self {
            kind,
            list: list.into(),
            stored: Some(Bytes::copy_from_slice(bytes)),
        })
    }

    /// What goes into a cursor, if these names go there at all.
    pub(super) fn stored(&self) -> Option<&[u8]> {
        self.stored.as_deref()
    }
}

impl Format {
    /// Whether a line is split into named columns.
    pub(super) const fn is_tabular(&self) -> bool {
        matches!(self, Self::W3c | Self::Csv { .. })
    }

    /// Whether a line is one piece of a container's log, wrapped with its time and stream.
    pub(super) const fn is_container(&self) -> bool {
        matches!(self, Self::Cri | Self::DockerJson)
    }

    /// A container log line taken apart, or why it is not in the format.
    pub(super) fn piece(&self, line: &[u8]) -> Result<Piece, String> {
        match self {
            Self::Cri => container::parse_cri(line),
            Self::DockerJson => container::parse_docker(line),
            _ => Err("the format wraps no container lines".to_owned()),
        }
    }

    const fn kind(&self) -> Option<Kind> {
        match self {
            Self::Plain | Self::Cri | Self::DockerJson | Self::WindowsDnsDebug { .. } => None,
            Self::W3c => Some(Kind::W3c),
            Self::Csv { .. } => Some(Kind::Csv),
        }
    }

    /// The names a stream starts with before any line is read.
    pub(super) fn initial_names(&self) -> Option<Names> {
        match self {
            Self::Csv {
                columns: Some(columns),
            } => Some(Names {
                kind: Kind::Csv,
                list: columns.as_slice().into(),
                stored: None,
            }),
            _ => None,
        }
    }

    /// Whether names read from a cursor belong to this format.
    pub(super) fn accepts(&self, names: &Names) -> bool {
        self.kind() == Some(names.kind) && self.names_in_file()
    }

    /// Whether the names live in the file, so a stream resumed past them has to find them.
    pub(super) const fn names_in_file(&self) -> bool {
        matches!(self, Self::W3c | Self::Csv { columns: None })
    }

    /// Takes a line that sets state rather than being a record: a W3C directive, or the CSV
    /// header, which is the first line of the file. True when `text` was one.
    pub(super) fn takes_state(
        &self,
        text: &str,
        names: &mut Option<Names>,
        first_line: bool,
    ) -> bool {
        match self {
            Self::Plain
            | Self::Cri
            | Self::DockerJson
            | Self::WindowsDnsDebug { .. }
            | Self::Csv { columns: Some(_) } => false,
            Self::W3c => {
                let Some(directive) = text.strip_prefix('#') else {
                    return false;
                };
                if let Some(fields) = directive.strip_prefix("Fields:") {
                    let list = fields.split_ascii_whitespace().map(str::to_owned).collect();
                    *names = keep(Kind::W3c, list);
                }
                true
            }
            Self::Csv { columns: None } => {
                if names.is_some() || !first_line {
                    return false;
                }
                split_csv(text).is_ok_and(|list| {
                    *names = keep(Kind::Csv, list);
                    true
                })
            }
        }
    }

    /// The fields of a data line, named, or why it does not split.
    pub(super) fn fields(
        &self,
        text: &str,
        names: Option<&Names>,
    ) -> Result<Map<String, Value>, String> {
        let Some(names) = names else {
            return Err(match self {
                Self::Csv { .. } => "no header line was found for this file".to_owned(),
                _ => "no #Fields line was found for this file".to_owned(),
            });
        };
        let values: Vec<String> = match self {
            Self::Plain | Self::Cri | Self::DockerJson | Self::WindowsDnsDebug { .. } => {
                return Err("the format splits nothing".to_owned());
            }
            Self::W3c => text
                .split_ascii_whitespace()
                .map(|v| {
                    if v == "-" {
                        String::new()
                    } else {
                        v.to_owned()
                    }
                })
                .collect(),
            Self::Csv { .. } => split_csv(text).map_err(str::to_owned)?,
        };
        if values.len() != names.list.len() {
            return Err(format!(
                "expected {} fields, got {}",
                names.list.len(),
                values.len()
            ));
        }
        Ok(names
            .list
            .iter()
            .cloned()
            .zip(values.into_iter().map(Value::String))
            .collect())
    }
}

fn keep(kind: Kind, list: Vec<String>) -> Option<Names> {
    let names = Names::from_file(kind, list);
    if names.is_none() {
        tracing::warn!(
            limit = MAX_NAMES_BYTES,
            "field names too long to keep; lines go out unsplit until the next header"
        );
    }
    names
}

/// Why a record with a quote left open does not split.
pub(super) const UNCLOSED_QUOTE: &str = "a quoted field is not closed";

/// One RFC 4180 record. A quoted field may hold commas, doubled quotes and newlines. A quote
/// inside an unquoted field is kept as it is.
pub(super) fn split_csv(text: &str) -> Result<Vec<String>, &'static str> {
    let mut fields = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next() {
                    None => return Err(UNCLOSED_QUOTE),
                    Some('"') if chars.next_if_eq(&'"').is_some() => field.push('"'),
                    Some('"') => break,
                    Some(c) => field.push(c),
                }
            }
            match chars.next() {
                None => {
                    fields.push(field);
                    return Ok(fields);
                }
                Some(',') => fields.push(field),
                Some(_) => return Err("text follows a closing quote"),
            }
        } else {
            loop {
                match chars.next() {
                    None => {
                        fields.push(field);
                        return Ok(fields);
                    }
                    Some(',') => {
                        fields.push(field);
                        break;
                    }
                    Some(c) => field.push(c),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_records_split_by_rfc_4180() {
        let cases: &[(&str, Result<Vec<&str>, &str>)] = &[
            ("a,b,c", Ok(vec!["a", "b", "c"])),
            ("a,,c", Ok(vec!["a", "", "c"])),
            ("a,", Ok(vec!["a", ""])),
            ("\"a,b\",c", Ok(vec!["a,b", "c"])),
            ("\"say \"\"hi\"\"\",x", Ok(vec!["say \"hi\"", "x"])),
            ("\"two\nlines\",x", Ok(vec!["two\nlines", "x"])),
            ("x\"y,z", Ok(vec!["x\"y", "z"])),
            ("\"\"", Ok(vec![""])),
            ("\"open", Err("a quoted field is not closed")),
            ("\"ab\"c,d", Err("text follows a closing quote")),
        ];
        for (text, want) in cases {
            let want: Result<Vec<String>, &str> = want
                .clone()
                .map(|v| v.into_iter().map(str::to_owned).collect());
            assert_eq!(split_csv(text), want, "{text:?}");
        }
    }

    fn w3c_with(fields: &str) -> Option<Names> {
        let mut names = None;
        assert!(Format::W3c.takes_state(&format!("#Fields: {fields}"), &mut names, false));
        names
    }

    #[test]
    fn w3c_directives_are_state_and_a_fields_line_names_the_fields() {
        let mut names = None;
        for directive in ["#Software: IIS", "#Version: 1.0", "#Date: 2024-01-01"] {
            assert!(Format::W3c.takes_state(directive, &mut names, false));
            assert!(names.is_none());
        }
        let names = w3c_with("date time cs-method");
        assert!(!Format::W3c.takes_state("2024-01-01 00:00:01 GET", &mut None, false));
        let fields = Format::W3c
            .fields("2024-01-01 00:00:01 -", names.as_ref())
            .unwrap();
        assert_eq!(fields["date"], "2024-01-01");
        assert_eq!(fields["cs-method"], "", "a dash is empty");
        assert_eq!(
            Format::W3c.fields("2024-01-01 00:00:01", names.as_ref()),
            Err("expected 3 fields, got 2".to_owned())
        );
        assert_eq!(
            Format::W3c.fields("a b c", None),
            Err("no #Fields line was found for this file".to_owned())
        );
    }

    #[test]
    fn csv_names_come_from_the_first_line_or_the_config() {
        let header = Format::Csv { columns: None };
        let mut names = None;
        assert!(
            !header.takes_state("a,b", &mut names, false),
            "not the first line"
        );
        assert!(header.takes_state("a,b", &mut names, true));
        assert!(
            !header.takes_state("c,d", &mut names, true),
            "names already set"
        );
        assert_eq!(header.fields("1,2", names.as_ref()).unwrap()["b"], "2");

        let configured = Format::Csv {
            columns: Some(vec!["x".into(), "y".into()]),
        };
        let names = configured.initial_names();
        assert!(!configured.takes_state("1,2", &mut None, true));
        assert_eq!(configured.fields("1,2", names.as_ref()).unwrap()["x"], "1");
        assert!(
            names.is_some_and(|n| n.stored().is_none()),
            "configured names stay out of the cursor"
        );
    }

    #[test]
    fn names_round_trip_through_a_cursor_and_oversize_names_are_refused() {
        let names = w3c_with("date time cs(User-Agent)").unwrap();
        let back = Names::decode(names.stored().unwrap()).unwrap();
        assert_eq!(back, names);
        assert!(Format::W3c.accepts(&back));
        assert!(!Format::Csv { columns: None }.accepts(&back));

        for bad in [&[][..], &[0], &[3], &[1, 5, 0, b'a']] {
            assert!(Names::decode(bad).is_none(), "{bad:?}");
        }
        let big = vec!["n".repeat(1000); 20];
        assert!(Names::from_file(Kind::W3c, big).is_none());
    }
}
