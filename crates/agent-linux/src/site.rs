// Project:   hyperi-agent
// File:      crates/agent-linux/src/site.rs
// Purpose:   What a site's own checks read on Linux
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on Linux. A service is told from systemd's unit folders and
//! its cgroups, so nothing is started or asked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agent_core::checks::facts::{Fact, Unreadable};
#[cfg(target_os = "linux")]
use agent_core::checks::service::Package;
use agent_core::checks::site::{self, SiteHost, config_file, file_property};
use agent_core::checks::{Check, FileProperty, ServiceAspect, ServiceProperty};

use crate::services::UNIT_DIRS;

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
        let units: Vec<&Path> = UNIT_DIRS.iter().map(Path::new).collect();
        let systemd = Systemd {
            units: &units,
            cgroups: Path::new("/sys/fs/cgroup"),
        };
        systemd.tell(&service.name, service.property)
    }

    #[cfg(target_os = "linux")]
    fn package_versions(
        &self,
        names: &[&str],
    ) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
        let packages = crate::packages::installed(names)?.into_iter();
        let versions = packages.map(|(name, copies)| (name, distinct(copies)));
        Ok(versions.collect())
    }

    #[cfg(not(target_os = "linux"))]
    fn package_versions(
        &self,
        _names: &[&str],
    ) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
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
    fn file(&self, unit: &str) -> Option<PathBuf> {
        let template = unit.split_once('@').and_then(|(name, rest)| {
            let (_, kind) = rest.rsplit_once('.')?;
            Some(format!("{name}@.{kind}"))
        });
        let find = |name: &str| {
            let mut files = self.units.iter().map(|dir| dir.join(name));
            files.find(|file| file.symlink_metadata().is_ok())
        };
        find(unit).or_else(|| find(&template?))
    }

    /// Whether another unit wants or requires `unit`, by its own name or the one it is an alias
    /// of. A masked unit never starts.
    fn is_enabled(&self, unit: &str) -> Result<bool, Unreadable> {
        let file = self.file(unit).ok_or(Unreadable::NotFound)?;
        let real = file.canonicalize().unwrap_or(file);
        if real == Path::new("/dev/null") {
            return Ok(false);
        }
        let alias = real.file_name().unwrap_or_default();
        let is_wanted = |folder: &Path| {
            let kind = folder.extension().unwrap_or_default();
            let wants = kind == "wants" || kind == "requires" || kind == "upholds";
            wants
                && [unit.as_ref(), alias]
                    .iter()
                    .any(|name| folder.join(name).symlink_metadata().is_ok())
        };
        let folders = self
            .units
            .iter()
            .filter_map(|dir| dir.read_dir().ok())
            .flatten();
        Ok(folders.flatten().any(|folder| is_wanted(&folder.path())))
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
        let file = self.file(unit);
        let real = file.as_deref().and_then(|file| file.canonicalize().ok());
        let alias = real
            .as_deref()
            .and_then(Path::file_name)
            .unwrap_or_default();
        let mut slices = vec![root];
        while let Some(slice) = slices.pop() {
            if [unit.as_ref(), alias]
                .iter()
                .any(|name| !name.is_empty() && has_process(&slice.join(name)))
            {
                return Ok(true);
            }
            let inside = slice
                .read_dir()
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path());
            slices
                .extend(inside.filter(|path| path.extension().is_some_and(|kind| kind == "slice")));
        }
        file.map(|_| false).ok_or(Unreadable::NotFound)
    }
}

/// Whether the cgroup at `path`, or one below it, has a process.
fn has_process(path: &Path) -> bool {
    if let Ok(events) = std::fs::read_to_string(path.join("cgroup.events")) {
        return events.lines().any(|line| line == "populated 1");
    }
    // The older cgroups have no such file, so each is looked at.
    let has_own =
        std::fs::read_to_string(path.join("cgroup.procs")).is_ok_and(|ids| !ids.is_empty());
    has_own
        || path
            .read_dir()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                entry.file_type().is_ok_and(|kind| kind.is_dir()) && has_process(&entry.path())
            })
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
        ] {
            fs::create_dir_all(at(folder)).unwrap();
        }
        for (file, text) in [
            ("lib/ssh.service", ""),
            ("lib/idle.service", ""),
            ("lib/getty@.service", ""),
            ("lib/a.socket", ""),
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
        ] {
            symlink(at(to), at(link)).unwrap();
        }
        symlink("/dev/null", at("etc/masked.service")).unwrap();
        symlink(
            "/dev/null",
            at("etc/multi-user.target.wants/masked.service"),
        )
        .unwrap();

        let (etc, lib) = (at("etc"), at("lib"));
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
            ("bare", "ssh", unknown, Ok(true)),
        ] {
            let cgroups = at(cgroups);
            let systemd = Systemd {
                units: &units,
                cgroups: &cgroups,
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
    }
}
