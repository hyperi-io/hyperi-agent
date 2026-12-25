// Project:   hyperi-agent
// File:      crates/agent-linux/src/services/mod.rs
// Purpose:   The Linux services the catalogue finds, and what each one reads from the host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Linux services the catalogue finds.
//!
//! The services are definitions in `catalogue/linux/`, run by the core's engine. Two keep code
//! where data cannot say what they do, and name it as a handler: PostgreSQL and BIND. What the
//! host holds is read through [`Host`], so the parsing runs on any Unix against fixtures and only
//! [`FsHost`] touches the real file system.
//!
//! Every config file, include, unit file and `envvars` file is read only when nobody besides
//! root and the agent's own user can change it, a folder above it or a link on the way, so a
//! config another user can write cannot point the agent at a file only root may read. A
//! definition's `config_owners` (PostgreSQL's `postgres`, slapd's `openldap`) may own that
//! service's files too, as the stock packages install them. A log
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
use agent_core::catalogue::{Catalogue, Handler, Handlers};
use agent_core::config::ConfigError;
use agent_core::discover::Service;
use agent_core::secret::{check_trusted_path, check_trusted_path_owned_by};

mod bind;
mod postgresql;

/// What a service's discovery reads from the host.
pub use agent_core::catalogue::Probe as Host;
pub use agent_core::catalogue::Unread;

pub(crate) use agent_core::catalogue::found::{
    Found, glob_pattern, percent_variable, whole_segment,
};

/// The folders systemd reads unit files from, highest precedence first. It writes units of its
/// own to the generator folders, such as one for a service that ships only an init script.
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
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
        read_config(path, None)
    }

    fn read_text_owned_by(&self, path: &Path, owner: &str) -> Result<String, Unread> {
        read_config(path, Some(owner))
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

    fn host_name(&self) -> Option<String> {
        agent_core::platform::system_host_name()
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        UNIT_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.is_file())
    }
}

/// A config file of at most [`MAX_CONFIG_BYTES`], after the trust check, with `owner` trusted in
/// place of the agent's own user when given. A link to `/dev/null` is an empty file: systemd
/// masks a unit's drop-in that way.
fn read_config(path: &Path, owner: Option<&str>) -> Result<String, Unread> {
    let kind =
        std::fs::metadata(path).map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
    let check = |path: &Path| {
        let checked = owner.map_or_else(
            || check_trusted_path(path),
            |owner| check_trusted_path_owned_by(path, owner),
        );
        checked.map_err(|e| Unread::Untrusted(e.to_string()))
    };
    if !kind.is_file() {
        if path
            .canonicalize()
            .is_ok_and(|to| to == Path::new("/dev/null"))
        {
            // Anyone may write to the device, so its link's folder is what's checked.
            return check(conf::dir_of(path)).map(|()| String::new());
        }
        return Err(Unread::Failed("is not a regular file".to_owned()));
    }
    check(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // `owner` can swap a pipe in after the check, and opening one waits for a writer.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options
        .open(path)
        .map_err(|e| Unread::Failed(format!("cannot be opened: {e}")))?;
    if !file.metadata().is_ok_and(|open| open.is_file()) {
        return Err(Unread::Failed("is not a regular file".to_owned()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Unread::Failed(format!("cannot be read: {e}")))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Unread::Failed(format!(
            "is larger than {MAX_CONFIG_BYTES} bytes"
        )));
    }
    Ok(String::from_utf8_lossy_owned(bytes))
}

/// Every Linux service `catalogue` holds, in its order.
///
/// # Errors
///
/// A definition names a handler this build does not have.
pub fn catalogue(
    catalogue: &Catalogue,
    host: &Arc<dyn Host>,
) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
    let handlers: Handlers = Handlers::from([
        (
            "postgresql",
            Arc::new(postgresql::PostgreSql) as Arc<dyn Handler>,
        ),
        ("bind", Arc::new(bind::Bind) as Arc<dyn Handler>),
    ]);
    catalogue.services("linux", host, &handlers)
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
