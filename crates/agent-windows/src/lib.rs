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
//! reader are Windows-only, and `ffi` holds every `unsafe` call.

#![deny(unsafe_code)]

pub mod event;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
mod ffi;
pub mod query;
#[cfg(windows)]
pub mod service;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agent_core::config::SourceSection;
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
        Vec::new()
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
}
