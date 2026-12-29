// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/registry.rs
// Purpose:   The host's registry, environment and files, as service discovery reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's registry, environment and files, as service discovery reads them.

use std::path::Path;

use agent_core::catalogue::{Unread, read_config, unseen};
use agent_core::file_tail::decode_text;
use agent_core::secret::check_trusted_path;
use windows_registry::{Key, LOCAL_MACHINE, Result as KeyResult, USERS};

use super::Machine;
use crate::trusted_key::{DENIED, MISSING};

/// Opens `key` under `HKEY_USERS` when it starts with `HKU\`, else under `HKEY_LOCAL_MACHINE`.
fn open(key: &str) -> KeyResult<Key> {
    let user = key
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("HKU\\"))
        .map(|prefix| &key[prefix.len()..]);
    user.map_or_else(|| LOCAL_MACHINE.open(key), |rest| USERS.open(rest))
}

/// Reads `HKEY_LOCAL_MACHINE`, `HKEY_USERS`, the process environment and the file system.
#[derive(Debug, Default, Clone, Copy)]
pub struct RegistryMachine;

impl Machine for RegistryMachine {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn unseen(&self, path: &Path) -> Option<String> {
        unseen(path)
    }

    /// Read only when nobody besides SYSTEM, Administrators and the agent's own account can
    /// change the file or a folder above it, so a config another account can write cannot
    /// steer discovery.
    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        // A file that is both unreadable and open to others is told as the second.
        if path.is_file() {
            check_trusted_path(path).map_err(|e| Unread::Untrusted(e.to_string()))?;
        }
        read_config(path, None).map(|bytes| decode_text(&bytes))
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .map_err(|e| format!("cannot be listed: {e}"))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    /// Log folders are left to the file tail's own checks on Windows.
    fn trust_folder(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn key_exists(&self, key: &str) -> bool {
        open(key).is_ok()
    }

    fn unread_key(&self, key: &str) -> Option<String> {
        let failed = open(key).and_then(|key| key.values().map(drop)).err()?;
        match failed.code().0 {
            MISSING => None,
            DENIED => Some(format!("the agent's account can't open HKLM\\{key}")),
            _ => Some(format!("HKLM\\{key} can't be read: {failed}")),
        }
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        open(key).ok()?.get_string(name).ok()
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        open(key).ok()?.get_u32(name).ok()
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        let key = open(key).ok()?;
        let values = key.values().ok()?;
        Some(
            values
                .filter_map(|(name, value)| Some((name, String::try_from(value).ok()?)))
                .collect(),
        )
    }
}
