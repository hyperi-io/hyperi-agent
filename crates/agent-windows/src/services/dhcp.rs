// Project:   hyperi-agent
// File:      crates/agent-windows/src/services/dhcp.rs
// Purpose:   DHCP Server: the audit log, from the folder its registry parameters name
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! DHCP Server: the audit log, from the folder its registry parameters name.
//!
//! The audit files are `DhcpSrvLog-<Day>.log` and `DhcpV6SrvLog-<Day>.log`, each opening with
//! text lines before the CSV records.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::SourceSection;
use agent_core::discover::{Installed, LogSource, Service};

use super::{
    Machine, absolute_dir, escape_glob, file_log, join, key_of, registered_service,
    registry_config, service_key,
};

const SERVICE: &str = "DHCPServer";
/// The folder the DHCP server writes to when `DhcpLogFilePath` is not set.
const DEFAULT_DIR: &str = r"%SystemRoot%\System32\dhcp";
/// A record starts with its numeric event id.
const RECORD: &str = r"^\d+,";

/// DHCP Server.
pub struct Dhcp {
    machine: Arc<dyn Machine>,
}

impl Dhcp {
    /// DHCP Server as `machine` has it.
    #[must_use]
    pub fn new(machine: Arc<dyn Machine>) -> Self {
        Self { machine }
    }

    fn parameters_key() -> String {
        format!(r"{}\Parameters", service_key(SERVICE))
    }
}

impl Service for Dhcp {
    fn id(&self) -> &'static str {
        "dhcp"
    }

    fn installed(&self) -> Result<Vec<Installed>, String> {
        registered_service(self.machine.as_ref(), SERVICE)
    }

    fn config_of(&self, _installed: &Installed) -> Result<PathBuf, String> {
        let key = Self::parameters_key();
        if self.machine.key_exists(&key) {
            Ok(registry_config(&key))
        } else {
            Err(format!("HKLM\\{key} is absent"))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Vec<LogSource>, String> {
        let key = key_of(config, self.id())?;
        if self.machine.dword(&key, "ActivityLogFlag") == Some(0) {
            return Err("audit logging is off: ActivityLogFlag is 0".into());
        }
        let env = |name: &str| self.machine.var(name);
        let raw = self.machine.string(&key, "DhcpLogFilePath");
        let dir = absolute_dir(raw.as_deref().unwrap_or(DEFAULT_DIR), &env)
            .map_err(|why| format!("DhcpLogFilePath: {why}"))?;
        let dir = escape_glob(&dir);
        let mut log = file_log(
            "audit",
            vec![
                join(&dir, "DhcpSrvLog-*.log"),
                join(&dir, "DhcpV6SrvLog-*.log"),
            ],
        );
        if let SourceSection::File(file) = &mut log.section {
            file.include = vec![RECORD.to_owned()];
        }
        Ok(vec![log])
    }
}
