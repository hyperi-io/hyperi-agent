// Project:   hyperi-agent
// File:      crates/agent-linux/src/lib.rs
// Purpose:   Linux host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Linux host facts, default paths, detected sources and the journal source.

#![forbid(unsafe_code)]

pub mod journald;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{FileSection, SourceSection};
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

use crate::journald::{JournaldConfig, JournaldSource};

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
        detect_auth(AUTH_LOGS)
    }

    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
    ) -> Result<Arc<dyn Source>, BuildError> {
        match section {
            SourceSection::Journald(journal) => {
                let config = JournaldConfig::from_section(journal, host, agent);
                Ok(Arc::new(JournaldSource::try_new(config)?))
            }
            _ => Err(UnsupportedSource::new(section).into()),
        }
    }
}

/// The first of `candidates` that exists, as the `auth` source. Rotated copies are left out:
/// an open file is read to its end after rotation, and `auth.log.2.gz` is not text.
fn detect_auth(candidates: &[&str]) -> Vec<Detected> {
    candidates
        .iter()
        .find(|p| Path::new(p).exists())
        .map(|p| Detected {
            section: SourceSection::File(FileSection::new("auth", vec![(*p).to_owned()])),
            reason: format!("{p} exists"),
        })
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_is_the_first_existing_log_by_exact_name() {
        let dir = std::env::temp_dir().join(format!("agent-linux-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (secure, other) = (dir.join("secure"), dir.join("other"));
        std::fs::write(&secure, "").unwrap();
        std::fs::write(&other, "").unwrap();
        let (secure, other) = (secure.display().to_string(), other.display().to_string());

        let found = detect_auth(&["/no/such/auth.log", &secure, &other]);
        assert_eq!(found.len(), 1);
        let SourceSection::File(file) = &found[0].section else {
            panic!("not a file source")
        };
        assert_eq!(file.paths, vec![secure], "no glob, no rotated copies");

        assert!(detect_auth(&["/no/such/auth.log", "/no/such/secure"]).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
