// Project:   hyperi-agent
// File:      crates/agent-macos/src/lib.rs
// Purpose:   macOS host facts and default paths
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! macOS host facts, default paths and network signals. The unified log source arrives with the
//! macOS stage.

#[cfg(target_os = "macos")]
mod net;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agent_core::config::{CollectionSection, SourceSection};
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

/// The macOS platform.
#[derive(Debug, Default)]
pub struct MacosPlatform;

impl Platform for MacosPlatform {
    fn host(&self) -> HostFacts {
        HostFacts {
            id: None,
            name: host_name(),
            fqdn: None,
            os: "macos".into(),
            roles: BTreeSet::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        let root = PathBuf::from("/Library/Application Support/HyperI/Agent");
        DefaultPaths {
            config: root.join("agent.yaml"),
            state: root.join("state"),
        }
    }

    #[cfg(target_os = "macos")]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::MacosNet::default())
    }

    fn detect_sources(&self, _host: &HostFacts, _collection: &CollectionSection) -> Vec<Detected> {
        Vec::new()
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
