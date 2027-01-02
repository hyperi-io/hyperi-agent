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

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::conf;
use agent_core::catalogue::found::open_folder;
use agent_core::catalogue::{Catalogue, Handler, Handlers, read_config};
use agent_core::config::ConfigError;
use agent_core::discover::Service;

mod bind;
mod postgresql;

use postgresql::PostgreSql;

/// What a service's discovery reads from the host.
pub use agent_core::catalogue::Probe as Host;
pub use agent_core::catalogue::Unread;
use agent_core::catalogue::unseen;

pub(crate) use agent_core::catalogue::found::{
    Found, glob_pattern, percent_variable, whole_segment,
};

/// The folders systemd reads unit files from, highest precedence first. It writes units of its
/// own to the generator folders, such as one for a service that ships only an init script.
pub(crate) const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// Most files the unit folders may hold together.
const MAX_UNIT_FILES: usize = 50_000;
/// Most links systemd follows from one unit's name to the next.
const MAX_UNIT_LINKS: usize = 8;

/// The host this process runs on.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsHost;

impl Host for FsHost {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn unseen(&self, path: &Path) -> Option<String> {
        unseen(path)
    }

    fn unseen_unit(&self, name: &str) -> Option<String> {
        let mut dirs = UNIT_DIRS.iter();
        dirs.find_map(|dir| unseen(&Path::new(dir).join(name)))
    }

    /// The check holds every folder and link on the way to the file to root and the agent's
    /// user, and what is read is the file that passed.
    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        read_config(path, None).map(String::from_utf8_lossy_owned)
    }

    fn read_text_owned_by(&self, path: &Path, owner: &str) -> Result<String, Unread> {
        read_config(path, Some(owner)).map(String::from_utf8_lossy_owned)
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
        unit_file(UNIT_DIRS, name)
    }

    fn unit_names(&self, name: &str) -> Result<Vec<String>, String> {
        unit_names(UNIT_DIRS, name, MAX_UNIT_FILES)
    }
}

/// The file of the unit `name` in the first of the folders `dirs` that has one. A site masks a unit
/// with a link to `/dev/null`, which hides the package's file, as Debian does the half of Samba the
/// host isn't.
fn unit_file<D: AsRef<Path>>(dirs: &[D], name: &str) -> Option<PathBuf> {
    let mut paths = dirs.iter().map(|dir| dir.as_ref().join(name));
    let found = paths.find_map(|path| {
        let is_mask = path.canonicalize().ok()? == Path::new("/dev/null");
        (is_mask || path.is_file()).then(|| (!is_mask).then_some(path))
    });
    found.flatten()
}

/// Each name the folders `dirs` have for the unit `name`: the one its file has, then every other
/// that leads to it, as systemd takes the drop-ins of them all. The first folder with a name
/// decides where that name leads.
fn unit_names<D: AsRef<Path>>(dirs: &[D], name: &str, most: usize) -> Result<Vec<String>, String> {
    let mut real: Vec<PathBuf> = Vec::new();
    for dir in dirs.iter().map(AsRef::as_ref) {
        match dir.canonicalize() {
            Ok(dir) if real.contains(&dir) => {}
            Ok(dir) => real.push(dir),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    let kind = Path::new(name).extension();
    let mut leads: BTreeMap<OsString, OsString> = BTreeMap::new();
    let mut count = 0;
    for dir in &real {
        let failed = |e: std::io::Error| format!("{}: cannot be listed: {e}", dir.display());
        for entry in dir.read_dir().map_err(failed)? {
            let entry = entry.map_err(failed)?;
            count += 1;
            if count > most {
                return Err(format!("the unit folders hold more than {most} files"));
            }
            let path = entry.path();
            if path.extension() == kind {
                let own = entry.file_name();
                let to = alias_of(&path, &real).unwrap_or_else(|| own.clone());
                leads.entry(own).or_insert(to);
            }
        }
    }
    let end = |from: &OsStr| {
        (0..MAX_UNIT_LINKS).fold(from.to_owned(), |at, _| {
            leads.get(&at).cloned().unwrap_or(at)
        })
    };
    let own = end(OsStr::new(name));
    let others = leads.keys().filter(|other| **other != own);
    let others = others.filter(|other| end(other) == own);
    let names = std::iter::once(&own).chain(others);
    Ok(names
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}

/// The unit the link at `path` is another name for, or None where it leaves the unit folders
/// `real`: systemd takes that one, and a file, as a unit of its own.
fn alias_of(path: &Path, real: &[PathBuf]) -> Option<OsString> {
    let target = path.parent()?.join(path.read_link().ok()?);
    let folder = target.parent()?.canonicalize().ok()?;
    let is_unit = real.iter().any(|dir| folder.starts_with(dir));
    is_unit.then(|| target.file_name().map(OsString::from))?
}

/// Every Linux service `catalogue` holds, in its order, as log collection finds them.
///
/// # Errors
///
/// A definition names a handler this build does not have.
pub fn catalogue(
    catalogue: &Catalogue,
    host: &Arc<dyn Host>,
) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
    catalogue.services("linux", host, &handlers(PostgreSql::ForLogs))
}

/// The services of [`catalogue()`] for the checks, with the copies of PostgreSQL that Alpine and
/// openSUSE start in their own ways. No log of those is collected unasked.
///
/// # Errors
///
/// As [`catalogue()`].
pub fn for_checks(
    catalogue: &Catalogue,
    host: &Arc<dyn Host>,
) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
    catalogue.services_for_checks("linux", host, &handlers(PostgreSql::ForChecks))
}

fn handlers(postgresql: PostgreSql) -> Handlers {
    Handlers::from([
        ("postgresql", Arc::new(postgresql) as Arc<dyn Handler>),
        ("bind", Arc::new(bind::Bind) as Arc<dyn Handler>),
    ])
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

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn a_masked_unit_has_no_file() {
        let root = tempfile::tempdir().unwrap();
        let dirs = ["etc", "lib"].map(|name| root.path().join(name));
        for dir in &dirs {
            fs::create_dir(dir).unwrap();
        }
        for name in ["samba-ad-dc.service", "smbd.service"] {
            fs::write(dirs[1].join(name), "").unwrap();
        }
        symlink("/dev/null", dirs[0].join("samba-ad-dc.service")).unwrap();
        symlink("/gone", dirs[0].join("smbd.service")).unwrap();
        fs::write(dirs[1].join("winbind.service"), "").unwrap();
        symlink("null.service", dirs[0].join("winbind.service")).unwrap();
        symlink("/dev/null", dirs[0].join("null.service")).unwrap();
        assert_eq!(unit_file(&dirs, "winbind.service"), None);
        assert_eq!(unit_file(&dirs, "samba-ad-dc.service"), None);
        let package = dirs[1].join("smbd.service");
        assert_eq!(unit_file(&dirs, "smbd.service"), Some(package));
        assert_eq!(unit_file(&dirs, "nmbd.service"), None);
    }

    #[test]
    fn a_unit_has_the_name_of_its_file_and_of_every_link_to_it() {
        let root = tempfile::tempdir().unwrap();
        let [etc, lib, out] = ["etc", "lib", "out"].map(|name| root.path().join(name));
        for dir in [&etc, &lib, &out, &out.join("two")] {
            fs::create_dir(dir).unwrap();
        }
        for file in [
            lib.join("web.service"),
            lib.join("other.service"),
            lib.join("app.service"),
            etc.join("old.service"),
            out.join("app.service"),
            out.join("two/app.service"),
        ] {
            fs::write(file, "").unwrap();
        }
        for (from, to) in [
            (etc.join("nginx.service"), lib.join("web.service")),
            (lib.join("www.service"), "web.service".into()),
            // A link to a link.
            (etc.join("site.service"), lib.join("www.service")),
            // The file `etc` has for this name counts, not this link.
            (lib.join("old.service"), "web.service".into()),
            (etc.join("gone.service"), "/dev/null".into()),
            // Two files of one name outside, beside a unit that has it.
            (etc.join("one.service"), out.join("app.service")),
            (etc.join("two.service"), out.join("two/app.service")),
            (etc.join("a.service"), "b.service".into()),
            (etc.join("b.service"), "a.service".into()),
        ] {
            symlink(to, from).unwrap();
        }
        // The same folder twice, as `/lib` is `/usr/lib`, and one that isn't there.
        let again = root.path().join("again");
        symlink(&lib, &again).unwrap();
        let dirs = [&etc, &lib, &again, &root.path().join("none")];
        let web = [
            "web.service",
            "nginx.service",
            "site.service",
            "www.service",
        ];
        for (name, expected) in [
            ("nginx.service", &web[..]),
            ("web.service", &web),
            ("site.service", &web),
            ("old.service", &["old.service"]),
            ("other.service", &["other.service"]),
            ("gone.service", &["gone.service"]),
            ("one.service", &["one.service"]),
            ("two.service", &["two.service"]),
            ("app.service", &["app.service"]),
            ("none.service", &["none.service"]),
        ] {
            let names = unit_names(&dirs, name, 13).unwrap();
            assert_eq!(names, expected, "{name}");
        }
        assert!(unit_names(&dirs, "a.service", 13).is_ok());
        let why = unit_names(&dirs, "web.service", 12).unwrap_err();
        assert!(why.contains("more than 12"), "{why}");
        let file = lib.join("web.service");
        let why = unit_names(&[&file], "web.service", 13).unwrap_err();
        assert!(why.contains("web.service: cannot be listed"), "{why}");
    }
}
