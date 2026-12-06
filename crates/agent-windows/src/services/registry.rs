// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/registry.rs
// Purpose:   The host's registry, environment and files, as service discovery reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's registry, environment and files, as service discovery reads them.

use std::io::Read;
use std::path::Path;

use agent_core::catalogue::Unread;
use agent_core::file_tail::decode_text;
use agent_core::secret::check_trusted_path;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use super::Machine;

/// Largest config file read.
const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// Opens `key` under `HKEY_USERS` when it starts with `HKU\`, else under `HKEY_LOCAL_MACHINE`.
fn open(key: &str) -> Option<Key> {
    let user = key
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("HKU\\"))
        .map(|prefix| &key[prefix.len()..]);
    user.map_or_else(
        || LOCAL_MACHINE.open(key).ok(),
        |rest| USERS.open(rest).ok(),
    )
}

/// Reads `HKEY_LOCAL_MACHINE`, `HKEY_USERS`, the process environment and the file system.
#[derive(Debug, Default, Clone, Copy)]
pub struct RegistryMachine;

impl Machine for RegistryMachine {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    /// Read only when nobody besides SYSTEM, Administrators and the agent's own account can
    /// change the file or a folder above it, so a config another account can write cannot
    /// steer discovery.
    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        let kind = std::fs::metadata(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        if !kind.is_file() {
            return Err(Unread::Failed("is not a regular file".to_owned()));
        }
        check_trusted_path(path).map_err(|e| Unread::Untrusted(e.to_string()))?;
        let file = std::fs::File::open(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Unread::Failed(format!("cannot be read: {e}")))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Unread::Failed(format!(
                "is larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        Ok(decode_text(&bytes))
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
        open(key).is_some()
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        open(key)?.get_string(name).ok()
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        open(key)?.get_u32(name).ok()
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        let key = open(key)?;
        let values = key.values().ok()?;
        Some(
            values
                .filter_map(|(name, value)| Some((name, String::try_from(value).ok()?)))
                .collect(),
        )
    }
}
