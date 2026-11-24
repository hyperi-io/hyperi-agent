// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/probe.rs
// Purpose:   What service discovery reads from a host, on any OS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What service discovery reads from a host, on any OS.
//!
//! Each OS crate implements [`Probe`] over the real host, and tests implement it over a host
//! held in memory, so every definition runs against fixtures on any OS.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Why a file was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// Someone besides root and the agent's own user can change it, a folder above it or a
    /// link on the way to it. The text names the part that failed.
    Untrusted(String),
    /// Missing, not a regular file, too large or unreadable.
    Failed(String),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(why) => write!(f, "fails the file trust check: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl From<Unread> for String {
    fn from(why: Unread) -> Self {
        why.to_string()
    }
}

/// What discovery reads from a host. Registry keys are under `HKEY_LOCAL_MACHINE`, or under
/// `HKEY_USERS` when they start with `HKU\`, written with backslashes, and match without regard
/// to case.
///
/// The systemd and registry methods default to a host that has neither.
pub trait Probe: Send + Sync {
    /// Whether a file or folder exists.
    fn exists(&self, path: &Path) -> bool;

    /// A text file. On Unix it is read only when it passes the file trust check.
    ///
    /// # Errors
    ///
    /// Why the file was not read.
    fn read_text(&self, path: &Path) -> Result<String, Unread>;

    /// A text file through the same check as [`Probe::read_text`], with the account `owner`
    /// trusted in place of the agent's own. Defaults to [`Probe::read_text`].
    ///
    /// # Errors
    ///
    /// Why the file was not read, including an `owner` the host does not have.
    fn read_text_owned_by(&self, path: &Path, _owner: &str) -> Result<String, Unread> {
        self.read_text(path)
    }

    /// The names in a folder, sorted.
    ///
    /// # Errors
    ///
    /// Why the folder could not be listed.
    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String>;

    /// Whether a folder a log is written to passes the log folder check: neither it nor a folder
    /// above it is writable by anyone without the sticky bit. Its owner is not checked.
    ///
    /// # Errors
    ///
    /// Names the folder that failed.
    fn trust_folder(&self, dir: &Path) -> Result<(), String>;

    /// An environment variable of the agent's process.
    fn var(&self, name: &str) -> Option<String>;

    /// The file of the systemd unit `name`, as systemd's own search order finds it.
    fn unit_file(&self, _name: &str) -> Option<PathBuf> {
        None
    }

    /// Whether the registry key exists.
    fn key_exists(&self, _key: &str) -> bool {
        false
    }

    /// A string value, not expanded. `None` for a missing key or value, or another type.
    fn string(&self, _key: &str, _name: &str) -> Option<String> {
        None
    }

    /// A `DWORD` value. `None` for a missing key or value, or another type.
    fn dword(&self, _key: &str, _name: &str) -> Option<u32> {
        None
    }

    /// Every string value of a key, as name and data. `None` when the key is missing.
    fn string_values(&self, _key: &str) -> Option<Vec<(String, String)>> {
        None
    }
}

/// One service's view of a host: a file the trust check refuses is tried again trusting each of
/// the definition's `config_owners`, and the first refusal is kept when none passes.
pub(crate) struct OwnedBy {
    pub(crate) inner: Arc<dyn Probe>,
    pub(crate) owners: Vec<String>,
}

impl Probe for OwnedBy {
    fn exists(&self, path: &Path) -> bool {
        self.inner.exists(path)
    }

    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        let refused = match self.inner.read_text(path) {
            Err(Unread::Untrusted(why)) => why,
            read => return read,
        };
        self.owners
            .iter()
            .find_map(|owner| self.inner.read_text_owned_by(path, owner).ok())
            .ok_or(Unread::Untrusted(refused))
    }

    fn read_text_owned_by(&self, path: &Path, owner: &str) -> Result<String, Unread> {
        self.inner.read_text_owned_by(path, owner)
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        self.inner.list_dir(path)
    }

    fn trust_folder(&self, dir: &Path) -> Result<(), String> {
        self.inner.trust_folder(dir)
    }

    fn var(&self, name: &str) -> Option<String> {
        self.inner.var(name)
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        self.inner.unit_file(name)
    }

    fn key_exists(&self, key: &str) -> bool {
        self.inner.key_exists(key)
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        self.inner.string(key, name)
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        self.inner.dword(key, name)
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        self.inner.string_values(key)
    }
}
