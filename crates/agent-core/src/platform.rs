// Project:   hyperi-agent
// File:      crates/agent-core/src/platform.rs
// Purpose:   What the core asks of each operating system
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the core asks of each operating system.
//!
//! Each OS crate implements [`Platform`]. The core never calls an OS API or names an OS path.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use crate::catalogue::Catalogue;
use crate::config::{CollectionSection, ConfigError, SourceSection};
use crate::discover::Service;
use crate::record::{AgentInfo, Host};
use crate::route::{Net, NoGateway};
use crate::source::Source;

/// Facts about this host, read once at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFacts {
    /// Stable machine id: survives a rename.
    pub id: Option<String>,
    /// Short host name.
    pub name: String,
    /// Fully qualified name, where the host has one.
    pub fqdn: Option<String>,
    /// `windows`, `linux` or `macos`.
    pub os: String,
    /// Roles that change what is collected by default.
    pub roles: BTreeSet<Role>,
}

/// A host role detection keys on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Sysmon's channel exists.
    Sysmon,
    /// `ForwardedEvents` has subscriptions: a Windows Event Collector.
    EventCollector,
    /// The DNS Server role is installed.
    DnsServer,
    /// IIS is installed.
    Iis,
    /// A SQL Server instance is installed.
    SqlServer,
    /// An Active Directory domain controller.
    DomainController,
}

impl Role {
    /// Why an overlay keyed on this role is on.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Sysmon => "Sysmon is installed",
            Self::EventCollector => "this host collects forwarded events",
            Self::DnsServer => "this host is a DNS server",
            Self::Iis => "IIS is installed",
            Self::SqlServer => "SQL Server is installed",
            Self::DomainController => "this host is a domain controller",
        }
    }
}

/// Where things live on this OS when the config does not say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultPaths {
    /// The config file read when `--config` is not given.
    pub config: PathBuf,
    /// Cursors and the reject file.
    pub state: PathBuf,
}

/// A source the platform found, and why.
#[derive(Debug, Clone)]
pub struct Detected {
    /// The source, as if written in the config.
    pub section: SourceSection,
    /// One line for `validate --explain`.
    pub reason: String,
}

/// A source type this OS cannot build.
#[derive(Debug)]
pub struct UnsupportedSource {
    /// The configured name.
    pub name: String,
    /// The configured type.
    pub kind: String,
    /// The OS the type needs, where it needs one.
    pub needs: Option<&'static str>,
    /// This OS.
    pub os: String,
}

impl std::fmt::Display for UnsupportedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            name,
            kind,
            needs,
            os,
        } = self;
        match needs {
            Some(needs) => write!(
                f,
                "source `{name}` is {kind}, which needs {needs}: this build for {os} does not have it"
            ),
            None => write!(
                f,
                "source `{name}` is {kind}, which this build for {os} does not have"
            ),
        }
    }
}

impl std::error::Error for UnsupportedSource {}

/// Why this OS could not build a source.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The type is not on this OS.
    #[error(transparent)]
    Unsupported(#[from] UnsupportedSource),
    /// The section does not fit this host, such as a channel it lacks.
    #[error("source `{name}`: {message}")]
    Invalid {
        /// The configured name.
        name: String,
        /// What is wrong, naming the key or the channel.
        message: String,
    },
}

/// Everything OS-shaped the core needs.
pub trait Platform: Send + Sync {
    /// Facts about this host.
    fn host(&self) -> HostFacts;

    /// Default locations.
    fn paths(&self) -> DefaultPaths;

    /// The sources this host should send when the config names none, at `collection`'s level.
    fn detect_sources(&self, host: &HostFacts, collection: &CollectionSection) -> Vec<Detected>;

    /// Whether [`Self::detect_sources`] picks different sources at each collection level, so the
    /// load budget can step the level.
    fn levels_change_selection(&self) -> bool {
        false
    }

    /// Builds a source only this OS has. The core builds the shared ones itself.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Unsupported`] for a type this OS does not have, and
    /// [`BuildError::Invalid`] for a section that does not fit this host.
    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
    ) -> Result<Arc<dyn Source>, BuildError>;

    /// The services of `catalogue` this OS can find.
    ///
    /// # Errors
    ///
    /// A definition names a handler this build does not have.
    fn services(&self, _catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        Ok(Vec::new())
    }

    /// Whether the host is set to write the events the agent reads, as far as the service
    /// account can tell. The heartbeat carries it as `audit`.
    fn audit(&self) -> Option<serde_json::Value> {
        None
    }

    /// The audit settings `validate --explain` prints, one line each.
    fn explain_audit(&self) -> Vec<String> {
        Vec::new()
    }

    /// The gateway and the change signals location routes prove against.
    fn net(&self) -> Arc<dyn Net> {
        Arc::new(NoGateway)
    }
}

/// This host's short name, or `unknown` when the OS will not say.
#[must_use]
pub fn host_name() -> String {
    hostname::get().map_or_else(|_| "unknown".into(), |n| n.to_string_lossy().into_owned())
}

impl UnsupportedSource {
    /// The error for `section` on this OS.
    #[must_use]
    pub fn new(section: &SourceSection) -> Self {
        Self {
            name: section.name().to_owned(),
            kind: section.kind().to_owned(),
            needs: section.needs_os(),
            os: std::env::consts::OS.to_owned(),
        }
    }
}
