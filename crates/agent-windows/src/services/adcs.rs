// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/adcs.rs
// Purpose:   AD Certificate Services: the CA's Application events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! AD Certificate Services: the CA's events in the Application log.
//!
//! The CA writes no log file. Its audit events, 4868 to 4898 in the Security log, are selected
//! in the shared `QueryList` with every other Security selection.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::discover::{Installed, Logs, Service};

use super::{Machine, channel_log, key_of, registered_service, registry_config, service_key};

const SERVICE: &str = "CertSvc";

/// Application events from the CA service.
const SERVICE_EVENTS: &str =
    "*[System[Provider[@Name='Microsoft-Windows-CertificationAuthority']]]";

/// AD Certificate Services.
pub struct AdCs {
    machine: Arc<dyn Machine>,
}

impl AdCs {
    /// AD CS as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }

    fn configuration_key() -> String {
        format!(r"{}\Configuration", service_key(SERVICE))
    }
}

impl Service for AdCs {
    fn id(&self) -> &'static str {
        "adcs"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        registered_service(self.machine.as_ref(), SERVICE)
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let key = Self::configuration_key();
        if self.machine.key_exists(&key) {
            Ok(registry_config(&key))
        } else {
            Err(format!(
                "HKLM\\{key} is absent: the role is installed but no CA is set up"
            ))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, String> {
        key_of(config, self.id())?;
        Ok(vec![channel_log(
            "service",
            "Application",
            Some(SERVICE_EVENTS),
            false,
        )]
        .into())
    }
}
