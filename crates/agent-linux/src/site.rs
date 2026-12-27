// Project:   hyperi-agent
// File:      crates/agent-linux/src/site.rs
// Purpose:   What a site's own checks read on Linux
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on Linux. A service is told from systemd's unit folders and
//! its cgroups, so nothing is started or asked.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use agent_core::checks::facts::{Fact, Unreadable};
#[cfg(target_os = "linux")]
use agent_core::checks::service::Package;
use agent_core::checks::site::{self, Installed, SiteHost, config_file, file_property};
use agent_core::checks::{Check, FileProperty, ServiceAspect, ServiceProperty};

use crate::services::UNIT_DIRS;

/// The unit folders that come ahead of [`UNIT_DIRS`], which hold what `systemctl` and the
/// generators set.
const FIRST_UNIT_DIRS: [&str; 4] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
];

/// Most entries of unit folders and cgroups one check of a service lists.
const MAX_ENTRIES: usize = 50_000;

/// The facts on each of a site's `checks`.
pub fn site_facts(checks: &[Check]) -> Vec<Fact> {
    site::site_facts(checks, &LinuxHost)
}

struct LinuxHost;

impl SiteHost for LinuxHost {
    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        config_file(path)
    }

    fn file(&self, file: &FileProperty) -> Result<String, Unreadable> {
        file_property(file)
    }

    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable> {
        let units = FIRST_UNIT_DIRS.iter().chain(UNIT_DIRS);
        let units: Vec<&Path> = units.map(Path::new).collect();
        let systemd = Systemd {
            units: &units,
            cgroups: Path::new("/sys/fs/cgroup"),
            left: MAX_ENTRIES.into(),
        };
        systemd.tell(&service.name, service.property)
    }

    #[cfg(target_os = "linux")]
    fn package_versions(&self, names: &[&str]) -> Result<BTreeMap<String, Installed>, Unreadable> {
        let packages = crate::packages::installed(names)?.into_iter();
        let installed = |copies| Installed {
            versions: distinct(copies),
            unread: None,
        };
        let packages = packages.map(|(name, copies)| (name, installed(copies)));
        Ok(packages.collect())
    }

    #[cfg(not(target_os = "linux"))]
    fn package_versions(&self, _names: &[&str]) -> Result<BTreeMap<String, Installed>, Unreadable> {
        Err(Unreadable::Error)
    }
}

/// Each version once, as two copies can differ by release alone.
#[cfg(target_os = "linux")]
fn distinct(copies: Vec<Package>) -> Vec<String> {
    let mut versions = Vec::new();
    for Package { version, .. } in copies {
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    versions
}

/// Where systemd keeps what it knows of a unit.
struct Systemd<'a> {
    /// The unit folders, highest precedence first.
    units: &'a [&'a Path],
    cgroups: &'a Path,
    /// How many more entries may be listed.
    left: Cell<usize>,
}

impl Systemd<'_> {
    fn tell(&self, name: &str, property: ServiceAspect) -> Result<bool, Unreadable> {
        const KINDS: [&str; 6] = [
            ".service", ".socket", ".timer", ".path", ".mount", ".target",
        ];
        let is_whole = KINDS.iter().any(|kind| name.ends_with(kind));
        let unit = if is_whole {
            name.to_owned()
        } else {
            format!("{name}.service")
        };
        match property {
            ServiceAspect::Running => self.is_running(&unit),
            ServiceAspect::Enabled => self.is_enabled(&unit),
        }
    }

    /// The file of `unit`, or of its template for one such as `getty@tty1.service`.
    fn file(&self, unit: &str) -> Result<Option<PathBuf>, Unreadable> {
        let template = unit.split_once('@').and_then(|(name, rest)| {
            let (_, kind) = rest.rsplit_once('.')?;
            Some(format!("{name}@.{kind}"))
        });
        for name in [Some(unit.to_owned()), template].into_iter().flatten() {
            for file in self.units.iter().map(|dir| dir.join(&name)) {
                // An alias of a unit that is gone is none.
                if there(file.metadata())?.is_some() {
                    return Ok(Some(file));
                }
            }
        }
        Ok(None)
    }

    /// Whether another unit wants or requires `unit`, by its own name, the one it is an alias of
    /// or another alias. A masked unit never starts.
    fn is_enabled(&self, unit: &str) -> Result<bool, Unreadable> {
        let file = self.file(unit)?.ok_or(Unreadable::NotFound)?;
        if is_masked(&file)? {
            return Ok(false);
        }
        let real = there(file.canonicalize())?.unwrap_or(file);
        let own = own_name(unit, &real);
        let names = BTreeSet::from([unit.as_ref(), own.as_os_str()]);
        let mut seen = BTreeSet::new();
        for dir in self.units {
            for folder in self.inside(dir)? {
                let kind = folder.extension().unwrap_or_default();
                if kind != "wants" && kind != "requires" && kind != "upholds" {
                    continue;
                }
                for link in self.inside(&folder)? {
                    let name = link.file_name().unwrap_or_default();
                    // The first link of a name hides those in the folders after it.
                    let place = [folder.file_name().unwrap_or_default(), name];
                    let is_first = seen.insert(place.map(ToOwned::to_owned));
                    if !is_first || !link.is_symlink() {
                        continue;
                    }
                    let is_named = names.contains(name) || self.is_alias(name, unit, &real)?;
                    if is_named && !is_masked(&link)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Whether `name`, which another unit wants, is an alias of `unit`, whose file is `real`.
    fn is_alias(&self, name: &OsStr, unit: &str, real: &Path) -> Result<bool, Unreadable> {
        let Some(name) = name
            .to_str()
            .filter(|name| instance(name) == instance(unit))
        else {
            return Ok(false);
        };
        let file = self.file(name)?;
        Ok(file.is_some_and(|file| file.canonicalize().is_ok_and(|to| to == real)))
    }

    /// Whether a process of the service `unit` is alive, from its cgroup.
    fn is_running(&self, unit: &str) -> Result<bool, Unreadable> {
        let by_name = self.cgroups.join("systemd");
        let root = if by_name.is_dir() {
            by_name
        } else {
            self.cgroups.to_owned()
        };
        // Any other kind of unit has no process of its own.
        if !unit.ends_with(".service") || !root.join("system.slice").is_dir() {
            return Err(Unreadable::Error);
        }
        let file = self.file(unit)?;
        let real = file.as_ref().map(|file| there(file.canonicalize()));
        let real = real.transpose()?.flatten();
        let own = real.map_or_default(|real| own_name(unit, &real));
        let mut slices = vec![root];
        while let Some(slice) = slices.pop() {
            for name in [unit.as_ref(), own.as_os_str()] {
                if !name.is_empty() && self.has_process(&slice.join(name))? {
                    return Ok(true);
                }
            }
            let is_slice = |path: &PathBuf| path.extension().is_some_and(|kind| kind == "slice");
            slices.extend(self.inside(&slice)?.into_iter().filter(is_slice));
        }
        file.map(|_| false).ok_or(Unreadable::NotFound)
    }

    /// Whether the cgroup at `path`, or one below it, has a process.
    fn has_process(&self, path: &Path) -> Result<bool, Unreadable> {
        if let Some(events) = there(std::fs::read_to_string(path.join("cgroup.events")))? {
            return Ok(events.lines().any(|line| line == "populated 1"));
        }
        // The older cgroups have no such file, so each is looked at.
        let own = there(std::fs::read_to_string(path.join("cgroup.procs")))?;
        if own.is_some_and(|ids| !ids.is_empty()) {
            return Ok(true);
        }
        for entry in self.inside(path)? {
            if entry.is_dir() && self.has_process(&entry)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The path of each entry of the folder `dir`, and none where there is no such folder.
    fn inside(&self, dir: &Path) -> Result<Vec<PathBuf>, Unreadable> {
        let Some(entries) = there(dir.read_dir())? else {
            return Ok(Vec::new());
        };
        let mut paths = Vec::new();
        for entry in entries {
            let left = self.left.get().checked_sub(1);
            self.left.set(left.ok_or(Unreadable::TooLarge)?);
            paths.push(entry?.path());
        }
        Ok(paths)
    }
}

/// The instance of a unit made from a template, such as `tty1` in `getty@tty1.service`.
fn instance(unit: &str) -> Option<&str> {
    let (instance, _) = unit.split_once('@')?.1.rsplit_once('.')?;
    Some(instance)
}

/// The name systemd has for `unit`, whose file is `real`: the file's own, with the instance of
/// `unit` where that is a template.
fn own_name(unit: &str, real: &Path) -> OsString {
    let file = real.file_name().unwrap_or_default();
    let filled = file
        .to_str()
        .zip(instance(unit))
        .and_then(|(file, instance)| {
            let (template, kind) = file.split_once("@.")?;
            Some(format!("{template}@{instance}.{kind}").into())
        });
    filled.unwrap_or_else(|| file.to_owned())
}

/// What `read` gave, or None where nothing is at its path. A cgroup that ends while it is read
/// gives `ENODEV`.
fn there<T>(read: io::Result<T>) -> Result<Option<T>, Unreadable> {
    match read {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENODEV) => {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Whether the unit file at `path` is empty or a link to `/dev/null`, which systemd takes as one
/// that is never to start.
fn is_masked(path: &Path) -> Result<bool, Unreadable> {
    let about = there(path.metadata())?;
    Ok(about.is_some_and(|about| !about.is_dir() && about.len() == 0))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_version_two_copies_have_is_told_once() {
        let copy = |version: &str, release: &str| Package {
            version: version.to_owned(),
            release: release.to_owned(),
        };
        let copies = vec![
            copy("6.12.0", "211.el10"),
            copy("6.11.0", "1"),
            copy("6.12.0", "55.el10"),
        ];
        assert_eq!(distinct(copies), ["6.12.0", "6.11.0"]);
    }

    #[test]
    fn systemd_folders_say_what_runs_and_what_starts_with_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let at = |path: &str| dir.path().join(path);
        for folder in [
            "etc/multi-user.target.wants",
            "lib/sockets.target.wants",
            "cg2/system.slice/ssh.service",
            "cg2/system.slice/idle.service",
            "cg2/system.slice/system-getty.slice/getty@tty1.service",
            "cg1/systemd/system.slice/ssh.service/child",
            "bare",
            "etc/other.target.requires",
            "lib/other.target.requires",
            "lib/other.target.upholds",
            "cg2/system.slice/system-worker.slice/worker@blue.service",
            "cg3/system.slice/ssh.service/cgroup.events",
            "cg4/system.slice",
        ] {
            fs::create_dir_all(at(folder)).unwrap();
        }
        for (file, text) in [
            ("lib/ssh.service", "[Unit]\n"),
            ("lib/idle.service", "[Unit]\n"),
            ("lib/getty@.service", "[Unit]\n"),
            ("lib/a.socket", "[Unit]\n"),
            ("lib/hidden.service", "[Unit]\n"),
            ("lib/held.service", "[Unit]\n"),
            ("lib/odd.service", "[Unit]\n"),
            ("lib/worker@.service", "[Unit]\n"),
            (
                "cg2/system.slice/system-worker.slice/worker@blue.service/cgroup.events",
                "populated 1\n",
            ),
            ("lib/empty.service", ""),
            ("lib/other.target.upholds/idle.service", "[Unit]\n"),
            ("cg4/broken.slice", ""),
            ("file", ""),
            (
                "cg2/system.slice/ssh.service/cgroup.events",
                "populated 1\nfrozen 0\n",
            ),
            (
                "cg2/system.slice/idle.service/cgroup.events",
                "populated 0\nfrozen 0\n",
            ),
            (
                "cg2/system.slice/system-getty.slice/getty@tty1.service/cgroup.events",
                "populated 1\n",
            ),
            ("cg1/systemd/system.slice/ssh.service/cgroup.procs", ""),
            (
                "cg1/systemd/system.slice/ssh.service/child/cgroup.procs",
                "12\n",
            ),
        ] {
            fs::write(at(file), text).unwrap();
        }
        for (to, link) in [
            ("lib/ssh.service", "etc/sshd.service"),
            ("lib/ssh.service", "etc/multi-user.target.wants/ssh.service"),
            ("lib/a.socket", "lib/sockets.target.wants/a.socket"),
            (
                "lib/getty@.service",
                "etc/multi-user.target.wants/getty@tty1.service",
            ),
            (
                "lib/hidden.service",
                "lib/other.target.requires/hidden.service",
            ),
            ("lib/held.service", "lib/alias.service"),
            (
                "lib/alias.service",
                "lib/other.target.upholds/alias.service",
            ),
            // The name of the link is the one that is wanted, and no unit has it.
            ("lib/odd.service", "lib/other.target.upholds/none.service"),
            ("lib/worker@.service", "lib/job@.service"),
            ("lib/removed.service", "lib/left.service"),
            (
                "lib/worker@.service",
                "lib/other.target.upholds/worker@blue.service",
            ),
            (
                "lib/job@.service",
                "lib/other.target.upholds/job@red.service",
            ),
            (
                "lib/getty@.service",
                "lib/other.target.upholds/getty@tty3.service",
            ),
            (
                "lib/empty.service",
                "lib/other.target.upholds/empty.service",
            ),
        ] {
            symlink(at(to), at(link)).unwrap();
        }
        symlink("/dev/null", at("etc/masked.service")).unwrap();
        symlink("/dev/null", at("etc/other.target.requires/hidden.service")).unwrap();
        symlink(
            "/dev/null",
            at("etc/multi-user.target.wants/masked.service"),
        )
        .unwrap();

        let (etc, lib, file) = (at("etc"), at("lib"), at("file"));
        let units = [etc.as_path(), lib.as_path()];
        let (missing, unknown) = (Err(Unreadable::NotFound), Err(Unreadable::Error));
        // (cgroups, unit, whether it runs, whether it is enabled).
        for (cgroups, unit, running, enabled) in [
            ("cg2", "ssh", Ok(true), Ok(true)),
            ("cg2", "sshd.service", Ok(true), Ok(true)),
            ("cg1", "sshd", Ok(true), Ok(true)),
            ("cg2", "idle", Ok(false), Ok(false)),
            ("cg2", "getty@tty1", Ok(true), Ok(true)),
            ("cg2", "getty@tty2", Ok(false), Ok(false)),
            ("cg2", "a.socket", unknown, Ok(true)),
            ("cg2", "masked", Ok(false), Ok(false)),
            ("cg2", "telnet", missing, missing),
            ("cg2", "left", missing, missing),
            ("bare", "ssh", unknown, Ok(true)),
            ("cg2", "hidden", Ok(false), Ok(false)),
            ("cg2", "held", Ok(false), Ok(true)),
            ("cg2", "odd", Ok(false), Ok(false)),
            ("cg2", "job@blue", Ok(true), Ok(true)),
            ("cg2", "worker@red", Ok(false), Ok(true)),
            ("cg2", "job@green", Ok(false), Ok(false)),
            ("cg2", "empty", Ok(false), Ok(false)),
            // Its events, then a slice, can't be read.
            ("cg3", "ssh", unknown, Ok(true)),
            ("cg4", "idle", unknown, Ok(false)),
        ] {
            let cgroups = at(cgroups);
            let systemd = Systemd {
                units: &units,
                cgroups: &cgroups,
                left: MAX_ENTRIES.into(),
            };
            assert_eq!(
                systemd.tell(unit, ServiceAspect::Running),
                running,
                "{unit}"
            );
            assert_eq!(
                systemd.tell(unit, ServiceAspect::Enabled),
                enabled,
                "{unit}"
            );
        }
        // A unit folder that can't be read may want any unit.
        let systemd = Systemd {
            units: &[lib.as_path(), file.as_path()],
            cgroups: &at("cg2"),
            left: MAX_ENTRIES.into(),
        };
        assert_eq!(systemd.tell("idle", ServiceAspect::Enabled), unknown);
        for aspect in [ServiceAspect::Enabled, ServiceAspect::Running] {
            let systemd = Systemd {
                units: &units,
                cgroups: &at("cg2"),
                left: 1.into(),
            };
            let given = systemd.tell("idle", aspect);
            assert_eq!(given, Err(Unreadable::TooLarge), "{aspect:?}");
        }
    }
}
