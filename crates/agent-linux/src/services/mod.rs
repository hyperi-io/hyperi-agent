// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/mod.rs
// Purpose:   The Linux services the catalogue finds, and what each one reads from the host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Linux services the catalogue finds.
//!
//! Each service answers the three discovery steps from the host: is it installed (its config or
//! its systemd unit is present), where is its config (the path its unit names, else the file
//! the distro puts it in), and which logs does that config name. What the host holds is read
//! through [`Host`], so the parsing runs on any Unix against fixtures and only [`FsHost`] touches
//! the real file system. A service with a definition in `catalogue/linux/` is found by the
//! core's engine, and the rest here in Rust.
//!
//! Every config file, include, unit file and `envvars` file is read only when nobody besides
//! root and the agent's own user can change it, a folder above it or a link on the way, so a
//! config another user can write cannot point the agent at a file only root may read. A log
//! folder is named by a config that passed that check, so any account may own it, and it is
//! refused only when it or a folder above it is writable by anyone without the sticky bit.
//! Links in a log path are left to the file tail's own checks. A path that fails is named in
//! the discovery report and passed over.
//!
//! A service that logs to syslog or stderr, or whose config names no file, is read from the
//! journal by its unit. No log path is assumed: a service whose config is silent about a log
//! has no source for it, except where the service itself documents its default in the config
//! (Squid), or where a setting's default is a name the config's own settings complete.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::conf;
use agent_core::catalogue::found::open_folder;
use agent_core::catalogue::unit::{self, Unit};
use agent_core::catalogue::{Catalogue, Handlers};
use agent_core::config::ConfigError;
use agent_core::discover::{Installed, Service};
use agent_core::secret::check_trusted_path;

mod bind;
mod dovecot;
mod haproxy;
mod httpd;
mod mysql;
mod postfix;
mod postgresql;
mod samba;
mod slapd;
mod squid;

pub use bind::Bind;
pub use dovecot::Dovecot;
pub use haproxy::HaProxy;
pub use httpd::Httpd;
pub use mysql::MySql;
pub use postfix::Postfix;
pub use postgresql::PostgreSql;
pub use samba::Samba;
pub use slapd::Slapd;
pub use squid::Squid;

/// What a service's discovery reads from the host.
pub use agent_core::catalogue::Probe as Host;
pub use agent_core::catalogue::Unread;

pub(crate) use agent_core::catalogue::found::{Found, glob_pattern, percent_variable};

/// The folders systemd reads unit files from, highest precedence first.
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Largest config file read.
const MAX_CONFIG_BYTES: u64 = 4 << 20;

/// The host this process runs on.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsHost;

impl Host for FsHost {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    /// The check holds every folder and link on the way to the file to root and the agent's
    /// user, which is what stops a swap between the check and the open.
    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        let kind = std::fs::metadata(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        if !kind.is_file() {
            return Err(Unread::Failed("is not a regular file".to_owned()));
        }
        check_trusted_path(path).map_err(|e| Unread::Untrusted(e.to_string()))?;
        let file = std::fs::File::open(path)
            .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Unread::Failed(format!("cannot be read: {e}")))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Unread::Failed(format!(
                "is larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .map_err(|e| format!("cannot be listed: {e}"))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    fn trust_folder(&self, dir: &Path) -> Result<(), String> {
        open_folder(dir).map_or(Ok(()), Err)
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        UNIT_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.is_file())
    }
}

/// Every Linux service `catalogue` holds, coded or defined, in its order.
///
/// # Errors
///
/// A definition names a handler this build does not have.
pub fn catalogue(
    catalogue: &Catalogue,
    host: &Arc<dyn Host>,
) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
    let coded: Vec<Arc<dyn Service>> = vec![
        Arc::new(Httpd::new(Arc::clone(host))),
        Arc::new(PostgreSql::new(Arc::clone(host))),
        Arc::new(MySql::new(Arc::clone(host))),
        Arc::new(HaProxy::new(Arc::clone(host))),
        Arc::new(Squid::new(Arc::clone(host))),
        Arc::new(Bind::new(Arc::clone(host))),
        Arc::new(Postfix::new(Arc::clone(host))),
        Arc::new(Dovecot::new(Arc::clone(host))),
        Arc::new(Slapd::new(Arc::clone(host))),
        Arc::new(Samba::new(Arc::clone(host))),
    ];
    catalogue.services("linux", coded, host, &Handlers::new())
}

/// Where a service is installed and configured, by distro family.
pub(crate) struct Layout {
    /// The systemd units of the service, tried in order.
    pub units: &'static [&'static str],
    /// The command-line flags that name the config file.
    pub flags: &'static [&'static str],
    /// Config files the distros use, Debian family then RHEL family.
    pub configs: &'static [&'static str],
    /// Whether only a unit shows the service is installed, because a client package ships the
    /// config too.
    pub unit_only: bool,
}

impl Layout {
    /// Step 1: the unit or the config is present.
    pub fn installed(&self, host: &dyn Host) -> Result<Vec<Installed>, String> {
        for name in self.units {
            if let Some(path) = host.unit_file(name) {
                return Ok(vec![Installed {
                    instance: None,
                    detail: format!("systemd unit {name} is at {}", path.display()),
                }]);
            }
        }
        for config in self.configs.iter().filter(|_| !self.unit_only) {
            if host.exists(Path::new(config)) {
                return Ok(vec![Installed {
                    instance: None,
                    detail: format!("{config} exists"),
                }]);
            }
        }
        let mut wanted: Vec<String> = self
            .units
            .iter()
            .map(|u| format!("systemd unit {u}"))
            .collect();
        if !self.unit_only {
            wanted.extend(self.configs.iter().map(|c| (*c).to_owned()));
        }
        Err(format!("none of {} is present", wanted.join(", ")))
    }

    /// Step 2: the config a unit starts the daemon with, else the first distro path present.
    pub fn config(&self, host: &dyn Host) -> Result<PathBuf, String> {
        for name in self.units {
            let named = Unit::read(host, name).and_then(|unit| unit.path_after(self.flags));
            if let Some(path) = named {
                return if host.exists(&path) {
                    Ok(path)
                } else {
                    Err(format!(
                        "unit {name} names {}, which does not exist",
                        path.display()
                    ))
                };
            }
        }
        self.configs
            .iter()
            .map(Path::new)
            .find(|path| host.exists(path))
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                format!(
                    "no unit names one and none of {} exists: set discover.overrides.<id>.config",
                    self.configs.join(", ")
                )
            })
    }

    /// The units of this service that exist, as names.
    pub fn present_units(&self, host: &dyn Host) -> Vec<String> {
        present(host, self.units)
    }
}

/// The names in `units` the host has a unit file for.
pub(crate) fn present(host: &dyn Host, units: &[&str]) -> Vec<String> {
    units
        .iter()
        .filter(|name| host.unit_file(name).is_some())
        .map(|name| (*name).to_owned())
        .collect()
}

/// `raw` as an absolute path: used as it is when it already is one, else under `base`.
pub(crate) fn absolute(raw: &str, base: Option<&Path>, what: &str) -> Result<PathBuf, String> {
    if raw.starts_with('/') {
        return Ok(PathBuf::from(raw));
    }
    base.map(|dir| conf::resolve(dir, raw)).ok_or_else(|| {
        format!("{what} `{raw}` is relative, and the config names no folder to read it against")
    })
}
