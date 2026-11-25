// Project:   hyperi-agent
// File:      crates/agent-linux/src/lib.rs
// Purpose:   Linux host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Linux host facts, default paths, detected sources and the journal source.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod host;
pub mod journald;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod notify;
pub mod services;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    CollectionSection, ConfigError, FileSection, JournaldSection, SourceSection, StartSection,
};
use agent_core::discover::Service;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

use crate::journald::{JournaldConfig, JournaldSource};

/// Authentication logs, by distribution family.
const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

/// Present while systemd-journald runs.
const JOURNALD_RUNNING: &str = "/run/systemd/journal";

/// The syslog facilities auth (4) and authpriv (10), which a host with no syslog daemon keeps
/// only in the journal.
const AUTH_FACILITIES: &[&str] = &["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"];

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

    fn detect_sources(&self, _host: &HostFacts, _collection: &CollectionSection) -> Vec<Detected> {
        detect_auth(AUTH_LOGS, Path::new(JOURNALD_RUNNING))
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

    fn services(&self, catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let host: Arc<dyn services::Host> = Arc::new(services::FsHost);
        services::catalogue(catalogue, &host)
    }

    #[cfg(target_os = "linux")]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::LinuxNet)
    }

    #[cfg(target_os = "linux")]
    fn cpu_times(&self) -> Option<agent_core::platform::CpuTimes> {
        host::cpu_times()
    }

    #[cfg(target_os = "linux")]
    fn interface_drops(&self) -> Vec<agent_core::platform::InterfaceDrops> {
        host::interface_drops()
    }
}

/// The first of `candidates` that exists, as the `auth` source, else the journal's auth
/// facilities while `journald` exists. Rotated copies are left out: an open file is read to
/// its end after rotation, and `auth.log.2.gz` is not text.
fn detect_auth(candidates: &[&str], journald: &Path) -> Vec<Detected> {
    let file = candidates
        .iter()
        .find(|p| Path::new(p).exists())
        .map(|p| Detected {
            section: SourceSection::File(FileSection::new("auth", vec![(*p).to_owned()])),
            reason: format!("{p} exists"),
        });
    file.or_else(|| {
        journald.exists().then(|| Detected {
            section: SourceSection::Journald(JournaldSection {
                name: "auth".into(),
                matches: AUTH_FACILITIES.iter().map(|m| (*m).to_owned()).collect(),
                units: Vec::new(),
                start: StartSection::default(),
                filters: Vec::new(),
            }),
            reason: format!(
                "no {} but {} exists",
                candidates.join(" or "),
                journald.display()
            ),
        })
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

        let found = detect_auth(&["/no/such/auth.log", &secure, &other], &dir);
        assert_eq!(found.len(), 1);
        let SourceSection::File(file) = &found[0].section else {
            panic!("a file beats the journal")
        };
        assert_eq!(file.paths, vec![secure], "no glob, no rotated copies");

        let none = ["/no/such/auth.log", "/no/such/secure"];
        let found = detect_auth(&none, &dir);
        assert_eq!(found.len(), 1);
        let SourceSection::Journald(journal) = &found[0].section else {
            panic!("no auth file, so the journal")
        };
        assert_eq!(journal.name, "auth");
        assert_eq!(
            journal.all_matches(),
            ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
        );

        assert!(detect_auth(&none, Path::new("/no/such/journal")).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
