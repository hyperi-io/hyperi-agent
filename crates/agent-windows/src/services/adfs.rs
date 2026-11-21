// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/adfs.rs
// Purpose:   AD FS: its Admin channel
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! AD FS: its Admin channel.
//!
//! AD FS writes no log file. Its audit events, under the provider `AD FS Auditing` in the
//! Security log, are selected in the shared `QueryList` with every other Security selection.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, LogSource, Service};

use super::{Machine, channel_log, key_of, registered_service, registry_config, service_key};

const SERVICE: &str = "adfssrv";

/// AD FS.
pub struct AdFs {
    machine: Arc<dyn Machine>,
}

impl AdFs {
    /// AD FS as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }
}

impl Service for AdFs {
    fn id(&self) -> &'static str {
        "adfs"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        registered_service(self.machine.as_ref(), SERVICE)
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let key = service_key(SERVICE);
        if self.machine.key_exists(&key) {
            Ok(registry_config(&key))
        } else {
            Err(format!("HKLM\\{key} is absent"))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        key_of(config, self.id())?;
        Ok(vec![channel_log("admin", "AD FS/Admin", None, true)])
    }
}
