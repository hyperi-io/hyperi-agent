// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/registry.rs
// Purpose:   The host's registry, environment and files, as service discovery reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's registry, environment and files, as service discovery reads them.

use std::path::Path;

use windows_registry::LOCAL_MACHINE;

use super::{Machine, decode_text};

/// Reads `HKEY_LOCAL_MACHINE`, the process environment and the file system.
#[derive(Debug, Default, Clone, Copy)]
pub struct RegistryMachine;

impl Machine for RegistryMachine {
    fn key_exists(&self, key: &str) -> bool {
        LOCAL_MACHINE.open(key).is_ok()
    }

    fn string(&self, key: &str, name: &str) -> Option<String> {
        LOCAL_MACHINE.open(key).ok()?.get_string(name).ok()
    }

    fn dword(&self, key: &str, name: &str) -> Option<u32> {
        LOCAL_MACHINE.open(key).ok()?.get_u32(name).ok()
    }

    fn string_values(&self, key: &str) -> Option<Vec<(String, String)>> {
        let key = LOCAL_MACHINE.open(key).ok()?;
        let values = key.values().ok()?;
        Some(
            values
                .filter_map(|(name, value)| Some((name, String::try_from(value).ok()?)))
                .collect(),
        )
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_text(&self, path: &Path) -> Result<String, String> {
        std::fs::read(path)
            .map(|bytes| decode_text(&bytes))
            .map_err(|e| e.to_string())
    }
}
