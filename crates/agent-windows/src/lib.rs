// Project:   hyperi-agent
// File:      crates/agent-windows/src/lib.rs
// Purpose:   Windows host facts, default paths and the Event Log source
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Windows host facts, default paths and the Event Log source.
//!
//! The parsing modules build on every OS so their tests run anywhere. The handles and the
//! reader are Windows-only, and `ffi` holds every `unsafe` call. The service catalogue reads
//! the host through a trait, so only its registry reader is Windows-only.

#![deny(unsafe_code)]

#[cfg(windows)]
pub mod acl;
pub mod audit;
pub mod event;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
mod ffi;
#[doc(hidden)]
pub mod fuzz;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod priority;
pub mod query;
#[cfg(windows)]
pub mod service;
pub mod services;
#[cfg(windows)]
pub mod tap_pipe;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{ConfigError, SourceSection, StartSection, WindowsEventLogSection};
use agent_core::discover::Service;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

/// The Windows platform.
#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl Platform for WindowsPlatform {
    fn host(&self) -> HostFacts {
        HostFacts {
            id: None,
            name: host_name(),
            fqdn: None,
            os: "windows".into(),
            roles: BTreeSet::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        let base = std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        let root = base.join("HyperI").join("Agent");
        DefaultPaths {
            config: root.join("agent.yaml"),
            state: root.join("state"),
        }
    }

    fn detect_sources(&self, _host: &HostFacts) -> Vec<Detected> {
        let path = self.paths().config.with_file_name("queries.xml");
        default_event_log(&path).into_iter().collect()
    }

    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
    ) -> Result<Arc<dyn Source>, BuildError> {
        #[cfg(windows)]
        if let SourceSection::WindowsEventLog(eventlog) = section {
            return eventlog::build(eventlog, host, agent);
        }
        #[cfg(not(windows))]
        let _ = (host, agent);
        Err(UnsupportedSource::new(section).into())
    }

    #[cfg_attr(
        not(windows),
        allow(clippy::unused_self, reason = "only Windows has services to find")
    )]
    fn services(&self, catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        #[cfg(windows)]
        {
            let machine: Arc<dyn services::Machine> = Arc::new(services::RegistryMachine);
            services::catalogue(catalogue, &machine)
        }
        #[cfg(not(windows))]
        {
            let _ = catalogue;
            Ok(Vec::new())
        }
    }

    #[cfg(windows)]
    fn audit(&self) -> Option<serde_json::Value> {
        Some(audit::heartbeat())
    }

    #[cfg(windows)]
    fn explain_audit(&self) -> Vec<String> {
        audit::explain()
    }

    #[cfg(windows)]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::WindowsNet)
    }
}

/// Channels every Windows host has. The default's other channels are optional, as a host may
/// lack the `AppLocker` log, Sysmon or a role's log.
const CORE_CHANNELS: [&str; 3] = ["Security", "System", "Application"];

/// The Event Log source over the selection the MSI installs at `path`, when it is there.
fn default_event_log(path: &Path) -> Option<Detected> {
    let text = std::fs::read_to_string(path).ok()?;
    let channels = query::from_query_list(&text).ok()?;
    let optional = channels
        .into_iter()
        .map(|q| q.channel)
        .filter(|c| {
            !CORE_CHANNELS
                .iter()
                .any(|core| core.eq_ignore_ascii_case(c))
        })
        .collect();
    Some(Detected {
        section: SourceSection::WindowsEventLog(WindowsEventLogSection {
            name: "default".into(),
            channel: None,
            query: None,
            query_list: Some(path.to_path_buf()),
            optional_channels: optional,
            start: StartSection::Now,
        }),
        reason: format!("{} exists", path.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installed_selection_becomes_the_default_source_with_only_core_channels_required() {
        let dir =
            std::env::temp_dir().join(format!("agent-windows-default-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("queries.xml");
        assert!(default_event_log(&path).is_none(), "no file, no source");

        std::fs::write(&path, include_str!("../assets/queries.xml")).unwrap();
        let found = default_event_log(&path).unwrap();
        let SourceSection::WindowsEventLog(section) = &found.section else {
            panic!("not an Event Log source")
        };
        assert_eq!(section.query_list.as_deref(), Some(path.as_path()));
        assert!(
            section
                .optional_channels
                .iter()
                .any(|c| c.contains("AppLocker")),
            "{:?}",
            section.optional_channels
        );
        for core in CORE_CHANNELS {
            assert!(
                !section.optional_channels.iter().any(|c| c == core),
                "{core} optional"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
