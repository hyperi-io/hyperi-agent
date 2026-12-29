// Project:   hyperi-agent
// File:      crates/agent-core/src/unit_journals.rs
// Purpose:   The journals of discovered services that the source of the whole journal reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The journals of discovered services that the source of the whole journal reads.
//!
//! One reader takes the whole journal at its level and every entry of these units, so an entry
//! goes out once, under its service's name. The discovery of services says which units they are.

use std::fmt;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;

use crate::config::{FilterSection, JournaldSection, SourceSection};
use crate::filter::RecordFilter;
use crate::record::{Interned, Record};
use crate::source::Source;
use crate::tags::Dataset;

/// The name of the source of the whole journal.
pub const WHOLE_JOURNAL: &str = "system";

/// What becomes of a service's entries.
#[derive(Clone)]
pub enum Entries {
    /// Each goes through the service's rules, then the whole journal's and those of every source.
    Filtered(Option<Arc<RecordFilter>>),
    /// None is sent, as one of those rules can't run under this config.
    Held,
}

impl Entries {
    /// `record` as the rules leave it, or none where it isn't sent.
    #[must_use]
    pub fn kept(&self, mut record: Record) -> Option<Record> {
        let is_kept = match self {
            Self::Filtered(Some(filter)) => filter.apply(&mut record),
            Self::Filtered(None) => true,
            Self::Held => false,
        };
        is_kept.then_some(record)
    }
}

/// One discovered service's journal.
#[derive(Clone)]
pub struct UnitJournal {
    /// The source name its records carry.
    pub name: String,
    /// Its systemd units, each with its suffix.
    pub units: Vec<String>,
    /// The dataset its records carry.
    pub dataset: Option<Interned<Dataset>>,
    /// What becomes of its entries.
    pub entries: Entries,
}

impl fmt::Debug for UnitJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnitJournal")
            .field("name", &self.name)
            .field("units", &self.units)
            .finish_non_exhaustive()
    }
}

/// What the last look for services found.
#[derive(Debug, Clone)]
struct Found {
    /// The sections the journals came from, compared to tell whether any changed.
    shapes: Vec<serde_json::Value>,
    journals: Arc<[UnitJournal]>,
    /// Whether no look will ever change it.
    is_final: bool,
}

/// The journals the discovery of services leaves to the source of the whole journal. Its clones
/// share one state.
#[derive(Debug, Clone, Default)]
pub struct UnitJournals {
    /// `None` until a look for services ends with the source of the whole journal running, or its
    /// first lines would miss a service's own rules.
    found: watch::Sender<Option<Found>>,
    /// Whether a source of the whole journal is among those running.
    read: watch::Sender<bool>,
    /// The rules of the source of the whole journal. Unset where that name is a log file's.
    rules: Arc<OnceLock<Vec<FilterSection>>>,
}

impl UnitJournals {
    /// Has the source of the whole journal among `sections` read these journals once it runs.
    pub fn share<'a>(&self, sections: impl IntoIterator<Item = &'a mut SourceSection>) {
        for section in sections {
            if let SourceSection::Journald(JournaldSection {
                unit_journals: Some(journals),
                filters,
                ..
            }) = section
            {
                *journals = self.clone();
                let _ = self.rules.set(filters.clone());
            }
        }
    }

    /// The rules of the source of the whole journal, which hold for what it reads here too.
    #[must_use]
    pub fn rules(&self) -> &[FilterSection] {
        self.rules.get().map_or(&[], Vec::as_slice)
    }

    /// Notes that `sources` are the ones to run from now on. What was found before the source of
    /// the whole journal came back no longer counts.
    pub fn running(&self, sources: &[Arc<dyn Source>]) {
        let whole = sources.iter().any(|source| source.name() == WHOLE_JOURNAL);
        let read = whole && self.rules.get().is_some();
        if read && !*self.read.borrow() {
            self.found.send_if_modified(|found| {
                let is_old = found.as_ref().is_some_and(|found| !found.is_final);
                if is_old {
                    *found = None;
                }
                is_old
            });
        }
        self.read
            .send_if_modified(|was| std::mem::replace(was, read) != read);
    }

    /// Whether a source of the whole journal reads these journals, and each change of that.
    #[must_use]
    pub fn reader(&self) -> watch::Receiver<bool> {
        self.read.subscribe()
    }

    /// Sets what a look for services found, and says whether that changed anything. The same
    /// `shapes` as before change nothing, and `journals` is not called.
    pub fn set(
        &self,
        shapes: Vec<serde_json::Value>,
        journals: impl FnOnce() -> Vec<UnitJournal>,
    ) -> bool {
        let found = self.found.borrow();
        let changed = found.as_ref().is_none_or(|found| found.shapes != shapes);
        // Their rules are built with no reader waiting.
        drop(found);
        if changed {
            self.found.send_replace(Some(Found {
                shapes,
                journals: journals().into(),
                is_final: false,
            }));
        }
        changed
    }

    /// Says that nothing looks for services.
    pub fn set_none(&self) {
        self.found.send_replace(Some(Found {
            shapes: Vec::new(),
            journals: Arc::default(),
            is_final: true,
        }));
    }

    /// Follows the journals from what is set now.
    #[must_use]
    pub fn follow(&self) -> UnitJournalsFollower {
        UnitJournalsFollower(self.found.subscribe())
    }
}

/// The journals as one reader follows them.
#[derive(Debug, Clone)]
pub struct UnitJournalsFollower(watch::Receiver<Option<Found>>);

impl UnitJournalsFollower {
    /// Waits for a look for services to end.
    pub async fn looked(&mut self) {
        let _ = self.0.wait_for(Option::is_some).await;
    }

    /// The journals set now, seen from here on.
    pub fn now(&mut self) -> Arc<[UnitJournal]> {
        let found = self.0.borrow_and_update();
        found
            .as_ref()
            .map_or_else(Arc::default, |found| Arc::clone(&found.journals))
    }

    /// Waits for journals [`Self::now`] has not given. Never ends once nothing can set them.
    pub async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_follower_sees_a_change_once_and_not_the_same_journals_again() {
        let journals = UnitJournals::default();
        let mut follower = journals.follow();
        assert!(follower.now().is_empty());
        let soon = std::time::Duration::from_millis(20);
        let unlooked = tokio::time::timeout(soon, follower.looked()).await;
        assert!(unlooked.is_err(), "no look has ended");

        for (shape, changes) in [("a", true), ("a", false), ("b", true)] {
            let journal = UnitJournal {
                name: shape.into(),
                units: vec![format!("{shape}.service")],
                dataset: None,
                entries: Entries::Filtered(None),
            };
            assert_eq!(
                journals.set(vec![shape.into()], || {
                    assert!(changes, "built again");
                    vec![journal]
                }),
                changes,
                "{shape}"
            );
            let changed = tokio::time::timeout(soon, follower.clone().changed()).await;
            assert_eq!(changed.is_ok(), changes, "{shape}");
            assert_eq!(follower.now()[0].name, shape);
        }
    }
}
