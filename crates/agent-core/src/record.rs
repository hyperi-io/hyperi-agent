// Project:   hyperi-agent
// File:      crates/agent-core/src/record.rs
// Purpose:   The record every source emits and every sink ships
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The record every source emits and every sink ships.

use std::collections::{BTreeMap, HashSet};
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::attack::Threat;
use crate::tags::{Dataset, Tags};

/// One collected event in the agent's own envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Derived from where the event came from, so a replayed event keeps its id.
    pub id: String,
    /// When the event happened, where the source knows it.
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub time: Option<OffsetDateTime>,
    /// When the agent read it.
    #[serde(with = "time::serde::rfc3339")]
    pub collected: OffsetDateTime,
    /// The host, agent and source, written as the record's `host`, `agent` and `source`.
    #[serde(flatten)]
    pub stamp: Interned<Stamp>,
    /// Site tags and fields from the config, at the top level of the record.
    #[serde(flatten, default)]
    pub labels: Interned<Labels>,
    /// What a receiver routes on, written as `_tags`.
    #[serde(rename = "_tags", default, skip_serializing_if = "Tags::is_empty")]
    pub tags: Tags,
    /// Where the record sits in its stream, stamped by the pipeline just before delivery.
    #[serde(flatten, default)]
    pub sequence: Option<Sequence>,
    /// The ATT&CK techniques the event is relevant to, with `attack_labels` on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<Arc<Threat>>,
    /// The event in the source's own shape.
    pub event: serde_json::Value,
}

impl Record {
    /// This record as one of `dataset`.
    #[must_use]
    pub fn tagged(mut self, dataset: Interned<Dataset>) -> Self {
        self.tags = dataset.into();
        self
    }
}

/// A value kept for the life of the process: a copy is a pointer copy, and equal values share
/// one allocation.
///
/// Never freed, so its table holds one entry per host, source and label set the agent has seen.
pub struct Interned<T: 'static>(&'static T);

/// A type [`Interned`] can keep, with the table holding every value of it.
pub trait Intern: Eq + Hash + Send + Sync + 'static {
    /// Every value of this type interned so far.
    fn table() -> &'static Mutex<HashSet<&'static Self>>;
}

impl<T: Intern> Interned<T> {
    /// The kept copy of `value`, leaked the first time it is seen.
    #[must_use]
    pub fn new(value: T) -> Self {
        let mut table = T::table().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&kept) = table.get(&value) {
            return Self(kept);
        }
        let kept: &'static T = Box::leak(Box::new(value));
        table.insert(kept);
        drop(table);
        Self(kept)
    }

    /// The kept copy of this value after `change`.
    #[must_use]
    pub fn with(self, change: impl FnOnce(&mut T)) -> Self
    where
        T: Clone,
    {
        let mut value = self.0.clone();
        change(&mut value);
        Self::new(value)
    }
}

impl<T> Clone for Interned<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Interned<T> {}

impl<T> Deref for Interned<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0
    }
}

/// Equal values share one copy, so comparing the pointers compares the values.
impl<T> PartialEq for Interned<T> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}

impl<T> Eq for Interned<T> {}

impl<T: fmt::Debug> fmt::Debug for Interned<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// No labels, interned once so a record without labels takes no lock.
impl Default for Interned<Labels> {
    fn default() -> Self {
        static NONE: LazyLock<Interned<Labels>> =
            LazyLock::new(|| Interned::new(Labels::default()));
        *NONE
    }
}

impl<T: Serialize> Serialize for Interned<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Intern + Deserialize<'de>> Deserialize<'de> for Interned<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::new)
    }
}

/// Where a record came from, the same for every record one source reads from one host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Stamp {
    /// The host the event belongs to.
    pub host: Host,
    /// The agent that read it.
    pub agent: AgentInfo,
    /// The source that read it.
    pub source: SourceInfo,
}

impl Intern for Stamp {
    fn table() -> &'static Mutex<HashSet<&'static Self>> {
        static TABLE: LazyLock<Mutex<HashSet<&'static Stamp>>> = LazyLock::new(Mutex::default);
        &TABLE
    }
}

/// A record's place in its stream.
///
/// The first record of a stream is 1 and every record after it is one more, across restarts, so
/// a receiver that sees a number missing knows a record was lost between the agent and itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sequence {
    /// The stream the number counts, such as `journald:journal` or `file:logs:1-3`.
    pub stream: String,
    /// The record's number in that stream.
    pub seq: u64,
}

/// Tags and static fields the config stamps on every record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Labels {
    /// Free-form tags, such as a site or a role.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Static fields, under `fields` so they never collide with the record's own keys.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, serde_json::Value>,
}

/// Hashes the tags and field names: a JSON value has no hash, and `Eq` settles a collision.
impl Hash for Labels {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.tags.hash(state);
        for name in self.fields.keys() {
            name.hash(state);
        }
    }
}

impl Intern for Labels {
    fn table() -> &'static Mutex<HashSet<&'static Self>> {
        static TABLE: LazyLock<Mutex<HashSet<&'static Labels>>> = LazyLock::new(Mutex::default);
        &TABLE
    }
}

/// The host an event belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Host {
    /// Stable machine id, which survives a rename: `MachineGuid`, `/etc/machine-id` or
    /// `IOPlatformUUID`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub id: Option<String>,
    /// Host name.
    pub name: String,
    /// `windows`, `linux` or `macos`.
    pub os: String,
    /// The host that relayed the event, set only for a forwarded event.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub via: Option<String>,
}

/// The agent that read an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Agent version.
    pub version: String,
    /// Configured agent id.
    pub id: String,
}

/// The source that read an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Source type, such as `file` or `windows_event_log`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The configured source name.
    pub name: String,
}

/// Returns a record id from the parts that place an event uniquely.
///
/// Each part is length-prefixed before hashing, so `["ab", "c"]` and `["a", "bc"]` differ.
#[must_use]
pub fn derive_id(parts: &[&[u8]]) -> String {
    derive_id_from(parts.iter().copied())
}

/// [`derive_id`] of parts that are not held in one slice.
pub(crate) fn derive_id_from<'a>(parts: impl Iterator<Item = &'a [u8]>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// What a record id hashes in place of the host name.
///
/// This install's id once the agent has minted it, so hosts cloned from one image don't share
/// ids. Before that (a `validate` run, a test) it is the host name.
#[must_use]
pub fn id_scope(host: &Host) -> &str {
    scope_of(crate::heartbeat::INSTANCE.get().map(String::as_str), host)
}

fn scope_of<'a>(instance: Option<&'a str>, host: &'a Host) -> &'a str {
    instance.unwrap_or(host.name.as_str())
}

/// A record saying events may have been lost. `id` comes from where the loss happened, so a
/// replayed gap keeps it. The keys of `detail`, an object, sit beside `message`, `gap` and
/// `reason` in the event.
#[must_use]
pub fn gap_record(
    id: String,
    stamp: Interned<Stamp>,
    message: &str,
    reason: &str,
    detail: serde_json::Value,
) -> Record {
    let now = OffsetDateTime::now_utc();
    let mut event = serde_json::json!({ "message": message, "gap": true, "reason": reason });
    if let (Some(fields), serde_json::Value::Object(extra)) = (event.as_object_mut(), detail) {
        fields.extend(extra);
    }
    Record {
        id,
        time: Some(now),
        collected: now,
        stamp,
        labels: Interned::default(),
        tags: Tags::default(),
        sequence: None,
        threat: None,
        event,
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id};

    /// The stamp of a test host, agent and source, each named `test`.
    pub fn stamp() -> Interned<Stamp> {
        Interned::new(Stamp {
            host: Host {
                id: None,
                name: "test".into(),
                os: "linux".into(),
                via: None,
            },
            agent: AgentInfo {
                version: "0.0.0".into(),
                id: "test".into(),
            },
            source: SourceInfo {
                kind: "test".into(),
                name: "test".into(),
            },
        })
    }

    /// A record whose event is `{"message": message}`, for tests that only count and compare.
    pub fn record(message: &str) -> Record {
        Record {
            id: derive_id(&[message.as_bytes()]),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
            stamp: stamp(),
            labels: Interned::default(),
            tags: crate::tags::Tags::default(),
            sequence: None,
            threat: None,
            event: serde_json::json!({ "message": message }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_scope_is_the_install_and_falls_back_to_the_host_name() {
        let host = |name: &str| Host {
            id: None,
            name: name.into(),
            os: "linux".into(),
            via: None,
        };
        assert_eq!(scope_of(Some("install-a"), &host("web1")), "install-a");
        assert_eq!(
            scope_of(Some("install-a"), &host("web1")),
            scope_of(Some("install-a"), &host("renamed")),
            "a rename does not move the scope"
        );
        assert_eq!(scope_of(None, &host("web1")), "web1");
    }

    #[test]
    fn id_is_stable_and_separates_parts() {
        let a = derive_id(&[b"host", b"file:1", b"42"]);
        assert_eq!(a, derive_id(&[b"host", b"file:1", b"42"]));
        assert_eq!(a.len(), 32);
        assert_ne!(derive_id(&[b"ab", b"c"]), derive_id(&[b"a", b"bc"]));
        assert_ne!(a, derive_id(&[b"host", b"file:1", b"43"]));
    }

    #[test]
    fn equal_values_intern_to_one_copy_and_unequal_ones_do_not() {
        let a = tests_support::stamp();
        assert!(std::ptr::eq(a.0, tests_support::stamp().0));
        let mut other = (*a).clone();
        other.source.name = "other".into();
        assert_ne!(Interned::new(other), a);

        let labels = |team: &str| Labels {
            tags: vec!["site-a".into()],
            fields: BTreeMap::from([("team".to_owned(), serde_json::json!(team))]),
        };
        assert_eq!(Interned::new(labels("soc")), Interned::new(labels("soc")));
        assert_ne!(
            Interned::new(labels("soc")),
            Interned::new(labels("noc")),
            "labels differing only in a field value are two entries"
        );
    }

    #[test]
    fn forwarded_host_round_trips_and_local_host_omits_via() {
        let local = Host {
            id: None,
            name: "w1".into(),
            os: "windows".into(),
            via: None,
        };
        let text = serde_json::to_string(&local).unwrap();
        assert!(
            !text.contains("via"),
            "local host serialised with via: {text}"
        );

        let forwarded = Host {
            id: Some("4c4c4544-0044".into()),
            via: Some("wec1".into()),
            ..local
        };
        let back: Host = serde_json::from_str(&serde_json::to_string(&forwarded).unwrap()).unwrap();
        assert_eq!(back, forwarded);
    }

    #[test]
    fn the_stamp_is_written_as_host_agent_and_source_and_read_back_to_the_same_copy() {
        let record = tests_support::record("m");
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["host"]["name"], "test");
        assert_eq!(value["agent"]["version"], "0.0.0");
        assert_eq!(value["source"]["type"], "test");
        assert!(value.get("stamp").is_none(), "{value}");
        let back: Record = serde_json::from_value(value).unwrap();
        assert!(std::ptr::eq(back.stamp.0, record.stamp.0));
    }

    #[test]
    fn labels_sit_at_the_top_level_and_are_left_out_when_empty() {
        let mut record = tests_support::record("m");
        let bare = serde_json::to_value(&record).unwrap();
        assert!(bare.get("tags").is_none() && bare.get("fields").is_none());

        record.labels = Interned::new(Labels {
            tags: vec!["site-a".into()],
            fields: BTreeMap::from([("team".to_owned(), serde_json::json!("soc"))]),
        });
        let text = serde_json::to_string(&record).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["tags"], serde_json::json!(["site-a"]));
        assert_eq!(value["fields"]["team"], "soc");
        let back: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(back, record);
    }

    #[test]
    fn a_sequence_sits_flat_beside_the_labels_and_is_left_out_until_stamped() {
        let mut record = tests_support::record("m");
        record.labels = Interned::new(Labels {
            tags: vec!["site-a".into()],
            fields: BTreeMap::new(),
        });
        let bare = serde_json::to_value(&record).unwrap();
        assert!(bare.get("seq").is_none() && bare.get("stream").is_none());

        record.sequence = Some(Sequence {
            stream: "journald:journal".into(),
            seq: 7,
        });
        let text = serde_json::to_string(&record).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["stream"], "journald:journal");
        assert_eq!(value["seq"], 7);
        assert_eq!(value["tags"], serde_json::json!(["site-a"]));
        let back: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(back, record);
    }

    #[test]
    fn a_gap_record_carries_its_detail_and_keeps_the_id_it_was_given() {
        let gap = gap_record(
            "id-1".into(),
            tests_support::stamp(),
            "possible gap in /x: rewritten",
            "rewritten",
            serde_json::json!({ "path": "/x", "lost_after_offset": 9 }),
        );
        assert_eq!(gap.id, "id-1");
        assert_eq!(gap.time, Some(gap.collected));
        assert_eq!(gap.event["gap"], true);
        assert_eq!(gap.event["reason"], "rewritten");
        assert_eq!(gap.event["message"], "possible gap in /x: rewritten");
        assert_eq!(gap.event["path"], "/x");
        assert_eq!(gap.event["lost_after_offset"], 9);
        assert!(gap.sequence.is_none());
    }
}
