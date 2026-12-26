// Project:   hyperi-agent
// File:      crates/agent-windows/src/site.rs
// Purpose:   What a site's own checks read on Windows
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on Windows: the registry, the service manager, a file's owner
//! and the installed programs.

use std::cell::{Cell, OnceCell};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;

use agent_core::catalogue::read_where;
use agent_core::checks::facts::{Fact, Unreadable};
use agent_core::checks::site::{self, SiteHost};
use agent_core::checks::{
    Check, FileAspect, FileProperty, Registry, ServiceAspect, ServiceProperty,
};
use agent_core::secret::{Distrust, Untrusted};
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::acl::{check_admin_only, check_way_to, every_user_reads, owner};
use crate::trusted_key::{Data, UNINSTALL, open, value, value_in};

/// `ERROR_SERVICE_DOES_NOT_EXIST` and `ERROR_ACCESS_DENIED`.
const NO_SERVICE: i32 = 1060;
const DENIED: i32 = 5;

/// The facts on each of a site's `checks`.
pub fn site_facts(checks: &[Check]) -> Vec<Fact> {
    let host = WindowsHost::default();
    // One at a time, so a program that can't be told leaves the other checks their answers.
    let each = checks.iter().map(std::slice::from_ref);
    each.flat_map(|check| site::site_facts(check, &host))
        .collect()
}

/// What one scan reads.
#[derive(Default)]
struct WindowsHost {
    programs: OnceCell<Result<Programs, Unreadable>>,
}

impl SiteHost for WindowsHost {
    fn may_look_in(&self, folder: &Path) -> Result<(), Unreadable> {
        check_way_to(&folder.join("any")).map_err(|Untrusted { why, detail }| {
            tracing::debug!(folder = %folder.display(), "a check did not look in this folder: {detail}");
            match why {
                Distrust::Unread => Unreadable::Error,
                _ => Unreadable::Untrusted,
            }
        })
    }

    fn config(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.may_look_in(path.parent().unwrap_or(path))?;
        // A file that is a link is not opened either.
        if let Err(Untrusted { why, detail }) = check_admin_only(path)
            && why != Distrust::Unread
        {
            tracing::debug!(path = %path.display(), "a check did not open this file: {detail}");
            return Err(Unreadable::Untrusted);
        }
        // Both are asked of the open file, before a byte of it is read.
        let hidden = Cell::new(None);
        let trust = |path: &Path| {
            check_admin_only(path).map_err(|e| e.detail)?;
            let (why, detail) = match every_user_reads(path) {
                Ok(true) => return Ok(()),
                Ok(false) => (
                    Unreadable::PermissionDenied,
                    "some users can't read it".to_owned(),
                ),
                Err(detail) => (Unreadable::Error, detail),
            };
            hidden.set(Some(why));
            Err(detail)
        };
        read_where(path, trust).map_err(|why| hidden.get().unwrap_or(why))
    }

    /// The owner's SID, as an account's name changes with the language of the host and can take
    /// a domain controller to find. A link is followed where the rule for a folder's would be.
    fn file(&self, file: &FileProperty) -> Result<String, Unreadable> {
        let path = Path::new(&file.path);
        self.may_look_in(path)?;
        std::fs::metadata(path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Unreadable::NotFound,
            ErrorKind::PermissionDenied => Unreadable::PermissionDenied,
            _ => Unreadable::Error,
        })?;
        match file.property {
            FileAspect::Owner => owner(path).map_err(|_| Unreadable::Error),
            FileAspect::Group | FileAspect::Mode => Err(Unreadable::Error),
        }
    }

    fn service(&self, service: &ServiceProperty) -> Result<bool, Unreadable> {
        let failed = |e: windows_service::Error| match e {
            windows_service::Error::Winapi(e) => match e.raw_os_error() {
                Some(NO_SERVICE) => Unreadable::NotFound,
                Some(DENIED) => Unreadable::PermissionDenied,
                _ => Unreadable::Error,
            },
            _ => Unreadable::Error,
        };
        let access = ServiceManagerAccess::CONNECT;
        let manager = ServiceManager::local_computer(None::<&str>, access).map_err(failed)?;
        let open = |access| manager.open_service(&service.name, access).map_err(failed);
        Ok(match service.property {
            ServiceAspect::Running => {
                let status = open(ServiceAccess::QUERY_STATUS)?.query_status();
                status.map_err(failed)?.current_state == ServiceState::Running
            }
            ServiceAspect::Enabled => {
                let config = open(ServiceAccess::QUERY_CONFIG)?.query_config();
                let start = config.map_err(failed)?.start_type;
                !matches!(
                    start,
                    ServiceStartType::OnDemand | ServiceStartType::Disabled
                )
            }
        })
    }

    fn package_versions(
        &self,
        names: &[&str],
    ) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
        let programs = self.programs.get_or_init(Programs::read);
        let programs = programs.as_ref().map_err(|why| *why)?;
        let mut found = BTreeMap::new();
        for name in names {
            if let Some(versions) = programs.versions(name)? {
                found.insert((*name).to_owned(), versions);
            }
        }
        Ok(found)
    }

    fn registry(&self, registry: &Registry) -> Result<Vec<String>, Unreadable> {
        let key = registry.key.strip_prefix(r"HKLM\");
        Ok(
            match value(key.ok_or(Unreadable::Error)?, &registry.value)? {
                None => Vec::new(),
                Some(Data::Number(number)) => vec![number.to_string()],
                Some(Data::Long(number)) => vec![number.to_string()],
                Some(Data::Text(text)) => vec![text],
                // Set to nothing is not the same as not set.
                Some(Data::Texts(texts)) if texts.is_empty() => vec![String::new()],
                Some(Data::Texts(texts)) => texts,
            },
        )
    }
}

/// The programs installed for every user.
#[derive(Default)]
struct Programs {
    /// The versions of each, by the exact name Installed apps has for it.
    found: BTreeMap<String, Result<Vec<String>, Unreadable>>,
    /// Why one that could have any name was not read.
    unread: Option<Unreadable>,
}

type Told = Result<Option<Data>, Unreadable>;

impl Programs {
    /// Reads each program's key between two lists of them, as one put in or taken out moves the
    /// others while they are listed.
    fn read() -> Result<Self, Unreadable> {
        let mut listed = program_keys()?;
        for _ in 0..2 {
            let mut programs = Self::default();
            for path in &listed {
                match open(path) {
                    Ok(Some(key)) => {
                        let told = |name| value_in(&key, name);
                        programs.add(told("DisplayName"), told("DisplayVersion"));
                    }
                    Ok(None) => programs.unread = Some(Unreadable::Error),
                    Err(why) => programs.unread = Some(why),
                }
            }
            let now = program_keys()?;
            if now == listed {
                return Ok(programs);
            }
            listed = now;
        }
        Err(Unreadable::Error)
    }

    /// Adds a program by what its key gives. One with no name is not in Installed apps.
    fn add(&mut self, name: Told, version: Told) {
        let name = match name {
            Ok(Some(Data::Text(name))) => name,
            Ok(None) => return,
            name => {
                self.unread = Some(name.err().unwrap_or(Unreadable::Error));
                return;
            }
        };
        let versions = self.found.entry(name).or_insert_with(|| Ok(Vec::new()));
        match version {
            Ok(Some(Data::Text(version))) if is_version(&version) => {
                if let Ok(versions) = versions {
                    versions.push(version);
                }
            }
            version => *versions = Err(version.err().unwrap_or(Unreadable::Error)),
        }
    }

    /// The versions of the program `name`, or None where it is not installed.
    fn versions(&self, name: &str) -> Result<Option<Vec<String>>, Unreadable> {
        match (self.found.get(name), self.unread) {
            (Some(versions), _) => versions.clone().map(Some),
            (None, Some(why)) => Err(why),
            (None, None) => Ok(None),
        }
    }
}

/// The path of each program's key.
fn program_keys() -> Result<Vec<String>, Unreadable> {
    let (mut paths, mut is_there) = (Vec::new(), false);
    for root in UNINSTALL {
        if let Some(programs) = open(root)? {
            is_there = true;
            let programs = programs.keys().map_err(|_| Unreadable::Error)?;
            paths.extend(programs.map(|program| format!(r"{root}\{program}")));
        }
    }
    is_there.then_some(paths).ok_or(Unreadable::NotFound)
}

/// Whether `text` is numbers and dots alone.
fn is_version(text: &str) -> bool {
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    text.split('.').all(is_number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_told_by_the_service_manager() {
        let tell = |name: &str, property| {
            let name = name.to_owned();
            WindowsHost::default().service(&ServiceProperty { name, property })
        };
        for property in [ServiceAspect::Running, ServiceAspect::Enabled] {
            // The event log runs from boot on every host.
            assert_eq!(tell("EventLog", property), Ok(true), "{property:?}");
            assert_eq!(tell("HyperI-none", property), Err(Unreadable::NotFound));
        }
    }

    #[test]
    fn a_registry_value_is_a_number_a_text_or_a_list() {
        let read = |key: &str, value: &str| {
            WindowsHost::default().registry(&Registry {
                key: key.to_owned(),
                value: value.to_owned(),
                default: None,
            })
        };
        let version = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let major = read(version, "CurrentMajorVersionNumber");
        assert_eq!(major, Ok(vec!["10".to_owned()]));
        assert_eq!(read(version, "SystemRoot").unwrap().len(), 1);
        let session = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager";
        assert_ne!(read(session, "BootExecute"), Ok(Vec::new()));
        assert_eq!(read(version, "none"), Ok(Vec::new()));
        // A key that isn't there has no value, so the check's default stands in.
        assert_eq!(read(r"HKLM\SOFTWARE\HyperI-none", "x"), Ok(Vec::new()));
    }

    #[test]
    fn a_file_gives_its_owner_and_a_config_only_what_every_user_reads() {
        let system = std::env::var("SystemRoot").unwrap();
        let file = |path: &str, property| {
            let path = format!(r"{system}\{path}");
            WindowsHost::default().file(&FileProperty { path, property })
        };
        let library = r"System32\kernel32.dll";
        let owner = file(library, FileAspect::Owner).unwrap();
        assert!(owner.starts_with("S-1-5-80-"), "{owner}");
        assert_eq!(file(library, FileAspect::Mode), Err(Unreadable::Error));
        assert_eq!(file("none", FileAspect::Owner), Err(Unreadable::NotFound));

        let config = |path: &str| WindowsHost::default().config(&Path::new(&system).join(path));
        config(r"System32\drivers\etc\hosts").unwrap();
        assert_eq!(config("none"), Err(Unreadable::NotFound));
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("app.ini");
        std::fs::write(&own, "a = 1").unwrap();
        // The user can change it, and other users can't read it.
        WindowsHost::default().config(&own).unwrap_err();

        // A stock link that administrators alone control leads to another folder.
        let owner = |path: &str| {
            let path = format!("{}{path}", &system[..2]);
            let property = FileAspect::Owner;
            WindowsHost::default().file(&FileProperty { path, property })
        };
        assert_eq!(owner(r"\Users\All Users"), owner(r"\ProgramData"));
        owner(r"\Users\All Users").unwrap();
    }

    #[test]
    fn a_config_some_users_cannot_read_is_never_read() {
        let system = std::env::var("SystemRoot").unwrap();
        let dir = tempfile::tempdir_in(Path::new(&system).join("Temp")).unwrap();
        let file = dir.path().join("app.ini");
        // Reading it would say that it is too large.
        std::fs::write(&file, vec![b'a'; (4 << 20) + 1]).unwrap();
        let icacls = |path: &Path, args: &[&str]| {
            let mut command = std::process::Command::new("icacls");
            let status = command.arg(path).args(args).status().unwrap();
            assert!(status.success(), "{args:?}");
        };
        let admins = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
        icacls(
            dir.path(),
            &["/inheritance:r", "/grant", admins[0], "/grant", admins[1]],
        );
        icacls(dir.path(), &["/setowner", "*S-1-5-32-544", "/T"]);
        for (args, why) in [
            (None, Unreadable::PermissionDenied),
            (Some(["/grant", "*S-1-5-32-545:R"]), Unreadable::TooLarge),
            (
                Some(["/deny", "*S-1-5-32-546:R"]),
                Unreadable::PermissionDenied,
            ),
        ] {
            if let Some(args) = args {
                icacls(&file, &args);
            }
            let read = WindowsHost::default().config(&file);
            assert_eq!(read, Err(why), "{args:?}");
        }
    }

    #[test]
    fn nothing_is_looked_up_through_a_link_others_can_repoint_or_on_a_share() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("app.ini"), "a = 1").unwrap();
        let link = dir.path().join("link");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &folder])
            .status();
        assert!(made.unwrap().success());
        let linked = dir.path().join("linked.ini");
        std::os::windows::fs::symlink_file(folder.join("app.ini"), &linked).unwrap();

        // The account that made the link is not one an administrator alone controls.
        let cases = [
            (folder.join("app.ini"), None),
            (
                folder.join("none").join("app.ini"),
                Some(Unreadable::NotFound),
            ),
            (link.join("app.ini"), Some(Unreadable::Untrusted)),
            (linked, Some(Unreadable::Untrusted)),
            (
                r"\\127.0.0.1\none\app.ini".into(),
                Some(Unreadable::Untrusted),
            ),
            (
                r"\\?\UNC\127.0.0.1\none\app.ini".into(),
                Some(Unreadable::Untrusted),
            ),
        ];
        for (path, why) in cases {
            let property = FileAspect::Owner;
            let host = WindowsHost::default();
            let file = host.file(&FileProperty {
                path: path.display().to_string(),
                property,
            });
            assert_eq!(file.err(), why, "{}", path.display());
            let may = host.may_look_in(path.parent().unwrap());
            let is_refused = why == Some(Unreadable::Untrusted) && !path.ends_with("linked.ini");
            assert_eq!(may.is_err(), is_refused, "{}", path.display());
        }
    }

    #[test]
    fn an_installed_program_has_its_version_and_no_other_has_one() {
        let mut names = Vec::new();
        for root in UNINSTALL {
            let programs = windows_registry::LOCAL_MACHINE.open(root).unwrap();
            for program in programs.keys().unwrap() {
                names.extend(
                    programs
                        .open(program)
                        .unwrap()
                        .get_string("DisplayName")
                        .ok(),
                );
            }
        }
        let programs = Programs::read().unwrap();
        assert_eq!(programs.versions("HyperI none"), Ok(None));
        assert!(
            names.iter().all(|name| programs.found.contains_key(name)),
            "{:?}",
            programs.found
        );
        assert!(programs.found.values().any(Result::is_ok));
    }

    #[test]
    fn a_program_that_cannot_be_told_is_unknown_and_the_others_are_not() {
        let text = |text: &str| Ok(Some(Data::Text(text.to_owned())));
        let mut programs = Programs::default();
        for (name, version) in [
            (text("One"), text("1.0")),
            (text("One"), text("2.0")),
            (text("Odd"), text("1.0 beta")),
            (text("None"), Ok(None)),
            (text("Number"), Ok(Some(Data::Number(1)))),
            (text("Large"), Err(Unreadable::TooLarge)),
            (text("Two"), Ok(None)),
            (text("Two"), text("1.0")),
            (Ok(None), text("1.0")),
        ] {
            programs.add(name, version);
        }
        let error = Err(Unreadable::Error);
        let versions = Ok(Some(vec!["1.0".to_owned(), "2.0".to_owned()]));
        for (name, expected) in [
            ("One", versions.clone()),
            ("Odd", error.clone()),
            ("None", error.clone()),
            ("Number", error.clone()),
            ("Large", Err(Unreadable::TooLarge)),
            ("Two", error),
            ("absent", Ok(None)),
        ] {
            assert_eq!(programs.versions(name), expected, "{name}");
        }
        // One whose name is not known could be any that wasn't found.
        for (name, why) in [
            (Ok(Some(Data::Number(1))), Unreadable::Error),
            (Err(Unreadable::Untrusted), Unreadable::Untrusted),
        ] {
            programs.add(name, text("1.0"));
            assert_eq!(programs.versions("absent"), Err(why));
            assert_eq!(programs.versions("One"), versions);
        }
    }
}
