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
use crate::file_tail::LineFacts;
use crate::host::{Disk, Extras, HostReading, Mount, Space};
use crate::record::{AgentInfo, Host};
use crate::route::{Net, NoGateway};
use crate::rules::NoiseFilter;
use crate::secret::{self, Untrusted};
use crate::service_metrics::counters::CounterValue;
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

/// What an account needs to get further.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Right {
    /// To read a file.
    Read,
    /// To pass a folder.
    Search,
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

    /// Reads the host's figures for the host metrics, all but its disks and filesystems. Empty
    /// where this OS has no reader.
    fn read_host(&self, _extras: Extras) -> HostReading {
        HostReading::default()
    }

    /// The work of each disk, and why each of the others gives none.
    fn read_disks(&self) -> (Vec<Disk>, Vec<String>) {
        (Vec::new(), Vec::new())
    }

    /// The values of each performance counter at `paths`, in that order, and why one of them
    /// couldn't be read. One this host doesn't have gives none.
    ///
    /// # Errors
    ///
    /// Why none could be read.
    fn counters(
        &self,
        _paths: &[String],
    ) -> Result<(Vec<Vec<CounterValue>>, Option<String>), String> {
        Err("only Windows has performance counters".into())
    }

    /// Where the host's filesystems are mounted, with nothing on them read. One mounted in several
    /// places is there for each, the best to name it by first.
    fn mounts(&self) -> Vec<Mount> {
        Vec::new()
    }

    /// Where filesystems are mounted as this process has them, in a container too.
    fn own_mounts(&self) -> Vec<Mount> {
        self.mounts()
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

    /// What the host can add to each line of the log at `paths`, such as the container an audit
    /// record is from. Asked where the site has turned container logs on.
    fn container_facts(&self, _paths: &[String]) -> Option<Arc<dyn LineFacts>> {
        None
    }

    /// Whether an access list has a say in who has that right to what `fd` holds.
    #[cfg(target_os = "linux")]
    fn has_access_list(&self, fd: std::os::fd::BorrowedFd<'_>, _: Right) -> bool {
        crate::catalogue::holds_acl(fd)
    }

    /// Whether an access list has a say in who has that right to what `fd` holds. Only the OS's
    /// own platform can tell.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn has_access_list(&self, _fd: std::os::fd::BorrowedFd<'_>, _: Right) -> bool {
        false
    }

    /// The room on the filesystem at `path`, which can wait for good on a dead one.
    ///
    /// # Errors
    ///
    /// Returns why the OS doesn't say.
    fn space(&self, _path: &Path) -> std::io::Result<Space> {
        Err(std::io::ErrorKind::Unsupported.into())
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
