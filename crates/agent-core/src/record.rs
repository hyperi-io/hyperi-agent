// Project:   hyperi-agent
// File:      crates/agent-core/src/record.rs
// Purpose:   The record every source emits and every sink ships
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The record every source emits and every sink ships.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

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
    /// The host the event belongs to.
    pub host: Host,
    /// The agent that read it.
    pub agent: AgentInfo,
    /// The source that read it.
    pub source: SourceInfo,
    /// Site tags and fields from the config, at the top level of the record.
    #[serde(flatten, default)]
    pub labels: Labels,
    /// The event in the source's own shape.
    pub event: serde_json::Value,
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

/// The host an event belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Agent version.
    pub version: String,
    /// Configured agent id.
    pub id: String,
}

/// The source that read an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[cfg(test)]
pub(crate) mod tests_support {
    use super::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};

    /// A record whose event is `{"message": message}`, for tests that only count and compare.
    pub fn record(message: &str) -> Record {
        Record {
            id: derive_id(&[message.as_bytes()]),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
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
            labels: Labels::default(),
            event: serde_json::json!({ "message": message }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_separates_parts() {
        let a = derive_id(&[b"host", b"file:1", b"42"]);
        assert_eq!(a, derive_id(&[b"host", b"file:1", b"42"]));
        assert_eq!(a.len(), 32);
        assert_ne!(derive_id(&[b"ab", b"c"]), derive_id(&[b"a", b"bc"]));
        assert_ne!(a, derive_id(&[b"host", b"file:1", b"43"]));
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
    fn labels_sit_at_the_top_level_and_are_left_out_when_empty() {
        let mut record = tests_support::record("m");
        let bare = serde_json::to_value(&record).unwrap();
        assert!(bare.get("tags").is_none() && bare.get("fields").is_none());

        record.labels.tags = vec!["site-a".into()];
        record
            .labels
            .fields
            .insert("team".into(), serde_json::json!("soc"));
        let text = serde_json::to_string(&record).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["tags"], serde_json::json!(["site-a"]));
        assert_eq!(value["fields"]["team"], "soc");
        let back: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(back, record);
    }
}
