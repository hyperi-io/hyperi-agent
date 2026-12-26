// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/state.rs
// Purpose:   What the last scan left, as cursors the pipeline stores
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the last scan left, as cursors the pipeline stores.
//!
//! Each result is a stream of its own, `checks:<set>/<target>/<check>`, and `checks:<set>` holds
//! the scan's boot and when every record was last sent. So a result moves on only once the
//! record that says so is delivered. No value that was read is in it, only a hash.

use std::collections::BTreeMap;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use super::Set;
use super::facts::{Kind, TargetId};
use super::names::{MAX_VALUE, fits, is_printable};
use super::spec::is_check_id;
use crate::cursor::{Cursor, Cursors, StreamId};

/// What every stream of the checks starts with.
pub const STREAMS: &str = "checks:";
/// Most results a set can have.
const MAX_RESULTS: usize = 5000;
/// The head of a set with no state, kept so the set's records number on.
const NO_STATE: &[u8] = b"{}";

/// What the last scan of one set left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The agent's start that the scan ran in.
    pub boot: String,
    /// When every record was last sent, to the second.
    pub full: OffsetDateTime,
    /// The results, by target id and check id with a `/` between.
    pub results: BTreeMap<String, Outcome>,
}

/// What the last scan found for one check on one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    /// The record's `compliance.status_id`.
    pub status_id: u8,
    /// The record's `compliance.status_code`.
    pub status_code: String,
    /// SHA-256 of every value found.
    pub seen: String,
    /// The target's name.
    pub name: String,
    /// What the target is.
    pub kind: Kind,
}

/// The part of a [`State`] that is not a result.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    boot: String,
    full: String,
}

impl State {
    /// The state `boot`, `full` and `results` hold, or None when any part can't be right or it
    /// is later than `now`.
    #[must_use]
    pub fn read<'a>(
        boot: &str,
        full: &str,
        results: impl IntoIterator<Item = (&'a str, Value)>,
        now: OffsetDateTime,
    ) -> Option<Self> {
        let at = OffsetDateTime::parse(full, &Rfc3339).ok()?;
        let graphic = |b: u8| b.is_ascii_graphic();
        if stamp(at) != full || at > now || !fits(boot, 64, graphic, graphic) {
            return None;
        }
        let results: BTreeMap<String, Outcome> = results
            .into_iter()
            .take(MAX_RESULTS + 1)
            .map(|(row, outcome)| {
                let (target, check) = row.split_once('/')?;
                TargetId::new(target).filter(|_| is_check_id(check))?;
                // An array of its fields in order would read as one.
                let is_text = |key| outcome.get(key).is_some_and(Value::is_string);
                if !is_text("kind") {
                    return None;
                }
                let outcome = serde_json::from_value::<Outcome>(outcome).ok()?;
                outcome.holds().then(|| (row.to_owned(), outcome))
            })
            .collect::<Option<_>>()?;
        if results.len() > MAX_RESULTS {
            return None;
        }
        Some(Self {
            boot: boot.to_owned(),
            full: at,
            results,
        })
    }

    /// The state of `set` that `cursors` hold, or None as [`State::read`].
    pub(super) fn from_cursors(set: Set, cursors: &Cursors, now: OffsetDateTime) -> Option<Self> {
        let head: Value = serde_json::from_slice(&cursors.get(&head_stream(set))?.0).ok()?;
        let head: Head = serde_json::from_value(Some(head).filter(Value::is_object)?).ok()?;
        let prefix = rows_prefix(set);
        let rows = cursors
            .iter()
            .filter_map(|(stream, cursor)| Some((stream.0.strip_prefix(&prefix)?, cursor)))
            .map(|(row, cursor)| (row, serde_json::from_slice(&cursor.0).unwrap_or_default()));
        Self::read(&head.boot, &head.full, rows, now)
    }

    /// The cursor of the set's own stream.
    pub(super) fn head(&self) -> Cursor {
        cursor(&Head {
            boot: self.boot.clone(),
            full: stamp(self.full),
        })
    }
}

impl Outcome {
    fn holds(&self) -> bool {
        let code = |b: u8| b.is_ascii_lowercase() || b == b'_';
        let hex = |b: u8| b.is_ascii_digit() || matches!(b, b'a'..=b'f');
        matches!(self.status_id, 0..=3 | 99)
            && fits(&self.status_code, 32, code, code)
            && self.seen.len() == 64
            && self.seen.bytes().all(hex)
            && self.name.len() <= MAX_VALUE
            && self.name.bytes().all(is_printable)
    }

    /// Whether `other` found the same, whatever the target is called.
    pub(super) fn is_same(&self, other: &Self) -> bool {
        (self.status_id, &self.status_code, &self.seen)
            == (other.status_id, &other.status_code, &other.seen)
    }

    /// The cursor of the result's stream.
    pub(super) fn cursor(&self) -> Cursor {
        cursor(self)
    }
}

/// The stream of the set's own cursor.
pub(super) fn head_stream(set: Set) -> StreamId {
    StreamId(format!("{STREAMS}{}", set.as_str()))
}

/// What the stream of each of the set's results starts with.
pub(super) fn rows_prefix(set: Set) -> String {
    format!("{STREAMS}{}/", set.as_str())
}

/// The cursor of a set with no state.
pub(super) const fn no_state() -> Cursor {
    Cursor(Bytes::from_static(NO_STATE))
}

/// `value` as JSON. One that can't be written holds no state.
fn cursor(value: &impl Serialize) -> Cursor {
    serde_json::to_vec(value).map_or_else(|_| no_state(), |json| Cursor(json.into()))
}

/// `at` as a record has it: UTC, to the second.
#[must_use]
pub fn stamp(at: OffsetDateTime) -> String {
    at.to_offset(UtcOffset::UTC)
        .truncate_to_second()
        .format(&Rfc3339)
        .unwrap_or_default()
}
