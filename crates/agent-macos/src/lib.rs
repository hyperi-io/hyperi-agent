// Project:   hyperi-agent
// File:      crates/agent-macos/src/lib.rs
// Purpose:   macOS host facts and default paths
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! macOS host facts, default paths and network signals.

#[cfg(target_os = "macos")]
mod host;
#[cfg(target_os = "macos")]
mod net;
#[cfg(target_os = "macos")]
pub mod service_log;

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
            id: platform_uuid(),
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

    #[cfg(target_os = "macos")]
    fn cpu_times(&self) -> Option<agent_core::platform::CpuTimes> {
        host::cpu_times()
    }

    #[cfg(target_os = "macos")]
    fn interface_drops(&self) -> Vec<agent_core::platform::InterfaceDrops> {
        host::interface_drops()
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

/// The hardware's `IOPlatformUUID`, which `gethostuuid` returns, in the form `ioreg` shows.
#[cfg(target_os = "macos")]
fn platform_uuid() -> Option<String> {
    use std::fmt::Write as _;
    let mut id = [0u8; 16];
    let wait = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: id is the 16-byte uuid_t the call fills, and wait outlives it.
    let status = unsafe { libc::gethostuuid(id.as_mut_ptr(), &raw const wait) };
    if status != 0 || id == [0u8; 16] {
        return None;
    }
    let mut text = String::with_capacity(36);
    for (i, byte) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        let _ = write!(text, "{byte:02X}");
    }
    Some(text)
}

#[cfg(not(target_os = "macos"))]
const fn platform_uuid() -> Option<String> {
    None
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn the_host_id_is_the_platform_uuid_ioreg_shows() {
        let out = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.contains("\"IOPlatformUUID\""))
            .unwrap();
        let shown = line.rsplit('"').nth(1).unwrap();
        assert_eq!(platform_uuid().as_deref(), Some(shown));
    }
}
