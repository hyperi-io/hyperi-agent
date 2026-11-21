// Project:   hyperi-agent
// File:      crates/agent-linux/src/lib.rs
// Purpose:   Linux host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Linux host facts, default paths and detected sources.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FileSection, SourceSection};
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

/// Authentication logs, by distribution family.
const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

/// The Linux platform.
#[derive(Debug, Default)]
pub struct LinuxPlatform;

impl Platform for LinuxPlatform {
    fn host(&self) -> HostFacts {
        let id = std::fs::read_to_string("/etc/machine-id")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        HostFacts {
            id,
            name: host_name(),
            fqdn: None,
            os: "linux".into(),
            roles: BTreeSet::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        DefaultPaths {
            config: PathBuf::from("/etc/hyperi-agent/agent.yaml"),
            state: PathBuf::from("/var/lib/hyperi-agent"),
        }
    }

    fn detect_sources(&self, _host: &HostFacts) -> Vec<Detected> {
        AUTH_LOGS
            .iter()
            .filter(|p| Path::new(p).exists())
            .map(|p| Detected {
                section: SourceSection::File(FileSection::new("auth", vec![format!("{p}*")])),
                reason: format!("{p} exists"),
            })
            .take(1)
            .collect()
    }

    fn build_source(
        &self,
        section: &SourceSection,
        _host: &Host,
        _agent: &AgentInfo,
    ) -> Result<Arc<dyn Source>, BuildError> {
        Err(UnsupportedSource::new(section).into())
    }
}
