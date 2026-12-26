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
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::catalogue::Catalogue;
use crate::checks::facts::{Fact, FactRequest, Unreadable};
use crate::checks::service::Packages;
use crate::config::{CollectionSection, ConfigError, SourceSection};
use crate::discover::Service;
use crate::record::{AgentInfo, Host};
use crate::route::{Net, NoGateway};
use crate::rules::NoiseFilter;
use crate::secret::{self, Untrusted};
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

/// A `cpu.mode` of the OpenTelemetry system conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuMode {
    /// Running user code, guests included.
    User,
    /// Running user code at a lowered priority.
    Nice,
    /// Running kernel code.
    System,
    /// Doing nothing.
    Idle,
    /// Waiting on disk or network I/O.
    Iowait,
    /// Serving hardware and software interrupts.
    Interrupt,
    /// Held back by the hypervisor for another guest.
    Steal,
}

impl CpuMode {
    /// The attribute value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Nice => "nice",
            Self::System => "system",
            Self::Idle => "idle",
            Self::Iowait => "iowait",
            Self::Interrupt => "interrupt",
            Self::Steal => "steal",
        }
    }
}

/// CPU time since boot, summed over every logical CPU, in the OS's own unit. A mode the OS has
/// no figure for is absent, and the modes listed add up to all the time there is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTimes {
    modes: Vec<(CpuMode, u64)>,
}

impl CpuTimes {
    /// Adds `time` to `mode`, so two OS counters that share a mode, such as hardware and
    /// software interrupts, are one figure.
    pub fn add(&mut self, mode: CpuMode, time: u64) {
        match self.modes.iter_mut().find(|(m, _)| *m == mode) {
            Some((_, total)) => *total = total.saturating_add(time),
            None => self.modes.push((mode, time)),
        }
    }

    /// The time in `mode`, or None where the OS has no figure for it.
    #[must_use]
    pub fn get(&self, mode: CpuMode) -> Option<u64> {
        self.modes.iter().find(|(m, _)| *m == mode).map(|(_, t)| *t)
    }

    /// Every mode with its time.
    pub fn iter(&self) -> impl Iterator<Item = (CpuMode, u64)> + '_ {
        self.modes.iter().copied()
    }
}

/// Packets an interface dropped with no error, since the host started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceDrops {
    /// The name the OS gives the interface, the one the interface filters match.
    pub name: String,
    /// Dropped on receive.
    pub received: u64,
    /// Dropped on transmit. None where the OS has no such count.
    pub transmitted: Option<u64>,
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

    /// Builds a source only this OS has. The core builds the shared ones itself. One that reads
    /// the agent's own selection leaves out what `noise` drops.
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
        noise: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError>;

    /// The labels file of the macOS endpoint integration, where this OS has one.
    fn labels_file(&self) -> Option<PathBuf> {
        None
    }

    /// The services of `catalogue` this OS can find.
    ///
    /// # Errors
    ///
    /// A definition names a handler this build does not have.
    fn services(&self, _catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        Ok(Vec::new())
    }

    /// The services whose settings the checks read. A copy whose logs aren't collected unasked is
    /// found here alone.
    ///
    /// # Errors
    ///
    /// As [`Self::services`].
    fn checked_services(
        &self,
        catalogue: &Catalogue,
    ) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        self.services(catalogue)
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

    /// CPU time by mode, read natively because the host metrics' crate gives none by mode.
    /// None where it can't be read.
    fn cpu_times(&self) -> Option<CpuTimes> {
        None
    }

    /// Dropped packets per interface, read natively. Empty where they can't be read.
    fn interface_drops(&self) -> Vec<InterfaceDrops> {
        Vec::new()
    }

    /// The name set on the host, which a finding's id starts with. `name` is the one the agent
    /// goes by, and here it is that name.
    fn device_name(&self, name: &str) -> String {
        name.to_owned()
    }

    /// What `request`'s checks find on this host. It runs on a blocking thread, starts no
    /// process, and keeps to `compliance/reader-rules.md`.
    fn check_facts(&self, _request: &FactRequest<'_>) -> Vec<Fact> {
        Vec::new()
    }

    /// The installed copies of each package in `names`. One that isn't installed isn't in the map.
    ///
    /// # Errors
    ///
    /// Why the host's package database was not read.
    fn packages(&self, _names: &[&str]) -> Result<Packages, Unreadable> {
        Err(Unreadable::Error)
    }

    /// Whether root or one of `owners` runs a process of one of `names` on the host itself, and
    /// not in a container.
    fn is_running(&self, _names: &[String], _owners: &[String]) -> bool {
        false
    }

    /// Whether an administrator alone can change `path` and what it hangs from, the agent's own
    /// account left out. The checks run only while this holds for the config and the program.
    ///
    /// # Errors
    ///
    /// Why not, and the part of the path that failed.
    fn check_admin_only(&self, path: &Path) -> Result<(), Untrusted> {
        secret::check_admin_only(path)
    }
}

/// This host's short name, or `unknown` when the OS will not say.
#[must_use]
pub fn host_name() -> String {
    system_host_name().unwrap_or_else(|| "unknown".into())
}

/// A Linux distribution's `ID`, such as `ubuntu`.
#[must_use]
pub fn os_id() -> String {
    sysinfo::System::distribution_id()
}

/// The OS's version, such as `27.2.1`, or a distribution's `VERSION_ID`. `None` when the OS will
/// not say.
#[must_use]
pub fn os_version() -> Option<String> {
    sysinfo::System::os_version().ok()
}

/// The host's name as `gethostname` gives it, or `None` when the call fails.
#[must_use]
pub fn system_host_name() -> Option<String> {
    hostname::get()
        .ok()
        .map(|n| n.to_string_lossy().into_owned())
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
