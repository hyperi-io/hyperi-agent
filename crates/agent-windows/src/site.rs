// Project:   hyperi-agent
// File:      crates/agent-windows/src/site.rs
// Purpose:   What a site's own checks read on Windows
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a site's own checks read on Windows: the registry, the service manager, a file's owner
//! and the installed programs.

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
use crate::trusted_key::{Data, UNINSTALL, open, value};

/// `ERROR_SERVICE_DOES_NOT_EXIST` and `ERROR_ACCESS_DENIED`.
const NO_SERVICE: i32 = 1060;
const DENIED: i32 = 5;

/// The facts on each of a site's `checks`.
pub fn site_facts(checks: &[Check]) -> Vec<Fact> {
    site::site_facts(checks, &WindowsHost)
}

struct WindowsHost;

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
        let bytes = read_where(path, |path| check_admin_only(path).map_err(|e| e.detail))?;
        match every_user_reads(path) {
            Ok(true) => Ok(bytes),
            Ok(false) => Err(Unreadable::PermissionDenied),
            Err(_) => Err(Unreadable::Error),
        }
    }

    /// The owner's SID, as an account's name changes with the language of the host and can take
    /// a domain controller to find.
    fn file(&self, file: &FileProperty) -> Result<String, Unreadable> {
        let path = Path::new(&file.path);
        self.may_look_in(path.parent().unwrap_or(path))?;
        let about = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Unreadable::NotFound,
            ErrorKind::PermissionDenied => Unreadable::PermissionDenied,
            _ => Unreadable::Error,
        })?;
        if about.file_type().is_symlink() {
            return Err(Unreadable::Untrusted);
        }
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
        package_versions(names)
    }

    fn registry(&self, registry: &Registry) -> Result<Vec<String>, Unreadable> {
        let key = registry.key.strip_prefix(r"HKLM\");
        Ok(
            match value(key.ok_or(Unreadable::Error)?, &registry.value)? {
                None => Vec::new(),
                Some(Data::Number(number)) => vec![number.to_string()],
                Some(Data::Texts(texts)) => texts,
            },
        )
    }
}

/// The version of each program in `names`, by the exact name Installed apps has for it. One
/// that gives no version has an empty one.
///
/// # Errors
///
/// Why the list of programs was not read.
pub fn package_versions(names: &[&str]) -> Result<BTreeMap<String, Vec<String>>, Unreadable> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for root in UNINSTALL {
        let Some(programs) = open(root)? else {
            continue;
        };
        for program in programs.keys().map_err(|_| Unreadable::Error)? {
            let text = |name| match value(&format!(r"{root}\{program}"), name)? {
                Some(Data::Texts(texts)) => Ok(texts.into_iter().next()),
                _ => Ok(None),
            };
            let name = text("DisplayName")?;
            if let Some(name) = name.filter(|name| names.contains(&name.as_str())) {
                let version = text("DisplayVersion")?.unwrap_or_default();
                found.entry(name).or_default().push(version);
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_told_by_the_service_manager() {
        let tell = |name: &str, property| {
            let name = name.to_owned();
            WindowsHost.service(&ServiceProperty { name, property })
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
            WindowsHost.registry(&Registry {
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
            WindowsHost.file(&FileProperty { path, property })
        };
        let library = r"System32\kernel32.dll";
        let owner = file(library, FileAspect::Owner).unwrap();
        assert!(owner.starts_with("S-1-5-80-"), "{owner}");
        assert_eq!(file(library, FileAspect::Mode), Err(Unreadable::Error));
        assert_eq!(file("none", FileAspect::Owner), Err(Unreadable::NotFound));

        let config = |path: &str| WindowsHost.config(&Path::new(&system).join(path));
        config(r"System32\drivers\etc\hosts").unwrap();
        assert_eq!(config("none"), Err(Unreadable::NotFound));
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("app.ini");
        std::fs::write(&own, "a = 1").unwrap();
        // The user can change it, and other users can't read it.
        WindowsHost.config(&own).unwrap_err();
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
            let file = WindowsHost.file(&FileProperty {
                path: path.display().to_string(),
                property,
            });
            assert_eq!(file.err(), why, "{}", path.display());
            let may = WindowsHost.may_look_in(path.parent().unwrap());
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
        let mut wanted: Vec<&str> = names.iter().map(String::as_str).collect();
        wanted.push("HyperI none");
        let found = package_versions(&wanted).unwrap();
        assert!(!found.contains_key("HyperI none"));
        assert!(
            names.iter().all(|name| found.contains_key(name)),
            "{found:?}"
        );
    }
}
