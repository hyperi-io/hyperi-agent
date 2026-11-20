// Project:   hyperi-agent
// File:      crates/agent-windows/src/lib.rs
// Purpose:   Windows host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Windows host facts, default paths and detected sources.
//!
//! The Event Log source, service hosting and the machine id arrive with the Windows stage.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agent_core::config::SourceSection;
use agent_core::platform::{
    DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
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
        _host: &Host,
        _agent: &AgentInfo,
    ) -> Result<Arc<dyn Source>, UnsupportedSource> {
        Err(UnsupportedSource::new(section))
    }
}
