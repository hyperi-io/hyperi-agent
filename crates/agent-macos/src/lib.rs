// Project:   hyperi-agent
// File:      crates/agent-macos/src/lib.rs
// Purpose:   macOS host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! macOS host facts, default paths, network signals, and the sources that read
//! the macOS endpoint integration's spool, or the unified log and the packages installed.

#[cfg(target_os = "macos")]
mod acl;
pub mod audit_spool;
#[cfg(target_os = "macos")]
mod host;
#[cfg(target_os = "macos")]
mod net;
#[cfg(target_os = "macos")]
pub mod service_log;
#[cfg(target_os = "macos")]
mod site;
mod tls;
pub mod unified_log;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::checks::facts::{Fact, FactRequest};
use agent_core::config::{
    CollectionSection, FileSection, FilterActionSection, FilterSection, HyperiAuditSection,
    HyperiAuditStream, Level, SourceSection, StartSection, UnifiedLogSection,
};
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::rules::NoiseFilter;
use agent_core::source::Source;

use crate::audit_spool::{HyperiAuditSource, INSTALLED, STATE_DIR, SpoolConfig};
use crate::unified_log::{UnifiedLogConfig, UnifiedLogSource};

/// The agent's process name, whose own records the sources drop: its TLS checks log through
/// securityd, which the macOS endpoint integration's predicate reads.
const OWN_PROCESS: &str = "hyperi-agent";

/// Where the macOS endpoint integration's installer puts its labels, beside its audit rules.
const LABELS_FILE: &str = "/Library/Application Support/HyperI/audit/labels.json";

/// A refused sudo's command from the name of an Apple tool that takes a password as an argument,
/// some of them, such as `dscl`, with no flag before it. The first such name counts, in any case as
/// most Macs' disks take either. `/etc/security` is a folder, so a path counts below `bin` or
/// `sbin` alone, or where it starts with `./` or `../`.
const PASSWORD_TOOL: &str = r#"(?is)(COMMAND=(?:(?:s?bin|\.{1,2})/+|.*?(?:[\s"'`;|&(){}\\!]|[\s"'`;|&(){}\\!=/](?:s?bin|\.{1,2})/+))??(?:bputil|diskutil|dscl|dsconfigad|dseditgroup|dsenableroot|dsimport|networksetup|pwpolicy|security|sysadminctl))[\s"'`\\<>$].*"#;

/// The masks of the default source, which `keep_credentials` turns off.
fn masks(collection: &CollectionSection) -> Vec<FilterSection> {
    if collection.keep_credentials {
        Vec::new()
    } else {
        vec![password_tools()]
    }
}

/// The mask that leaves out what follows a [`PASSWORD_TOOL`]'s name.
fn password_tools() -> FilterSection {
    FilterSection {
        action: FilterActionSection::Mask,
        field: Some("event.message".to_owned()),
        pattern: Some(PASSWORD_TOOL.to_owned()),
        replace: Some("${1} [CREDENTIAL_FIELD_REDACTED]".to_owned()),
        ..FilterSection::drop(r#"event.process == "sudo""#)
    }
}

/// Whether an event is one of the agent's own unified log records: the name and root, as any user
/// can name a program `hyperi-agent`.
fn is_own(event: &serde_json::Value) -> bool {
    event.get("process").and_then(serde_json::Value::as_str) == Some(OWN_PROCESS)
        && event.get("uid").and_then(serde_json::Value::as_u64) == Some(0)
}

/// Counts the records a source couldn't read, and warns of the first, second, fourth and so on, so
/// a damaged file can't fill the log.
#[derive(Debug, Default)]
struct Skipped(Cell<u64>);

impl Skipped {
    fn warn(&self, source: &str, text: &str) {
        let count = self.0.get().saturating_add(1);
        self.0.set(count);
        if count.is_power_of_two() {
            tracing::warn!(%source, count, "{text}");
        }
    }
}

/// The macOS platform.
#[derive(Debug, Default)]
pub struct MacosPlatform;

impl Platform for MacosPlatform {
    fn host(&self) -> HostFacts {
        HostFacts {
            id: platform_uuid(),
            name: host_name(),
            fqdn: None,
            os: "macos".into(),
            services: BTreeMap::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        let root = PathBuf::from("/Library/Application Support/HyperI/Agent");
        DefaultPaths {
            config: root.join("agent.yaml"),
            state: root.join("state"),
        }
    }

    #[cfg(target_os = "macos")]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::MacosNet::default())
    }

    #[cfg(target_os = "macos")]
    fn read_host(&self, extras: agent_core::host::Extras) -> agent_core::host::HostReading {
        host::read(extras)
    }

    #[cfg(target_os = "macos")]
    fn read_disks(&self) -> (Vec<agent_core::host::Disk>, Vec<String>) {
        (host::disks(), Vec::new())
    }

    #[cfg(target_os = "macos")]
    fn mounts(&self) -> Vec<agent_core::host::Mount> {
        host::mounts()
    }

    #[cfg(target_os = "macos")]
    fn space(&self, path: &Path) -> std::io::Result<agent_core::host::Space> {
        host::space(path)
    }

    fn device_name(&self, name: &str) -> String {
        tls::local_host_name(name)
    }

    fn check_facts(&self, request: &FactRequest<'_>) -> Vec<Fact> {
        match *request {
            FactRequest::Tls { shared } => tls::os_facts(&shared.os_targets, &shared.defaults),
            #[cfg(target_os = "macos")]
            FactRequest::Site(checks) => site::site_facts(checks),
            #[cfg(not(target_os = "macos"))]
            FactRequest::Site(_) => Vec::new(),
        }
    }

    fn labels_file(&self) -> Option<PathBuf> {
        Some(PathBuf::from(LABELS_FILE))
    }

    #[cfg(target_os = "macos")]
    fn check_admin_only(&self, path: &Path) -> Result<(), agent_core::secret::Untrusted> {
        acl::check_admin_only(path)
    }

    #[cfg(target_os = "macos")]
    fn has_access_list(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
        right: agent_core::platform::Right,
    ) -> bool {
        acl::has_say(fd, right)
    }

    fn detect_sources(&self, _host: &HostFacts, collection: &CollectionSection) -> Vec<Detected> {
        let installed = Path::new(STATE_DIR).join(INSTALLED);
        let (level, why) = (collection.current(), collection.why());
        default_sources(&installed, level, why, masks(collection))
    }

    /// The integration's own level picks what is in its spool. The budget steps between `low` and
    /// `medium`, and a step that changes nothing would restart `log stream`, which can lose lines.
    fn levels_change_selection(&self) -> bool {
        let installed = std::fs::metadata(Path::new(STATE_DIR).join(INSTALLED));
        unified_log::steps_select_less()
            && installed.is_err_and(|e| e.kind() != io::ErrorKind::PermissionDenied)
    }

    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
        noise: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        match section {
            SourceSection::HyperiAudit(spool) => Ok(Arc::new(HyperiAuditSource::new(
                SpoolConfig::from_section(spool, host, agent),
            ))),
            SourceSection::UnifiedLog(log) => Ok(Arc::new(UnifiedLogSource::try_new(
                UnifiedLogConfig::from_section(log, host, agent, noise)?,
            )?)),
            _ => Err(UnsupportedSource::new(section).into()),
        }
    }
}

/// Where the installer daemons write each package they put on, beside every step they take.
const INSTALL_LOG: &str = "/var/log/install.log";

/// The one line of a package's install that names it, from either daemon.
const INSTALLED_LINE: &str = r#"^\S+ \S+ \S+ (?:system_)?installd\[\d+\]: Installed ""#;

/// The three streams of the macOS endpoint integration's spool where `installed` shows it is installed,
/// else the unified log at `level`, through `filters`, and the packages installed.
fn default_sources(
    installed: &Path,
    level: Level,
    why: &str,
    filters: Vec<FilterSection>,
) -> Vec<Detected> {
    let found = match std::fs::metadata(installed) {
        Ok(_) => format!("{} exists", installed.display()),
        // Its state folder is root's alone, so another account can't look inside.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => format!(
            "{} can't be read by this account, so the macOS endpoint integration is taken to be \
             installed: run as root to check",
            installed.display()
        ),
        Err(_) => {
            let mut packages = FileSection::new("packages", vec![INSTALL_LOG.into()]);
            packages.include = vec![INSTALLED_LINE.into()];
            let absent = format!(
                "the macOS endpoint integration isn't installed ({} is absent)",
                installed.display()
            );
            return vec![
                Detected {
                    reason: format!(
                        "{absent}, so the unified log through `log stream`, at level {level} ({why})"
                    ),
                    section: SourceSection::UnifiedLog(UnifiedLogSection {
                        name: "syslog".into(),
                        predicate: None,
                        level: Some(level),
                        start: StartSection::default(),
                        filters,
                    }),
                },
                Detected {
                    reason: format!("{absent}, so each package installed, from {INSTALL_LOG}"),
                    section: SourceSection::File(packages),
                },
            ];
        }
    };
    [
        (HyperiAuditStream::Audit, "Endpoint Security events"),
        (HyperiAuditStream::Syslog, "unified log records"),
        (
            HyperiAuditStream::Files,
            "changed files and installed packages",
        ),
    ]
    .into_iter()
    .map(|(stream, what)| Detected {
        section: SourceSection::HyperiAudit(HyperiAuditSection {
            name: stream.as_str().into(),
            stream,
            filters: Vec::new(),
        }),
        reason: format!(
            "{found}: the macOS endpoint integration's {what}, read from its spool with its \
             forwarder told what the agent has stored"
        ),
    })
    .collect()
}

/// The hardware's `IOPlatformUUID`, which `gethostuuid` returns, in the form `ioreg` shows.
#[cfg(target_os = "macos")]
fn platform_uuid() -> Option<String> {
    use std::fmt::Write as _;
    let mut id = [0u8; 16];
    let wait = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: id is the 16-byte uuid_t the call fills, and wait outlives it.
    let status = unsafe { libc::gethostuuid(id.as_mut_ptr(), &raw const wait) };
    if status != 0 || id == [0u8; 16] {
        return None;
    }
    let mut text = String::with_capacity(36);
    for (i, byte) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        let _ = write!(text, "{byte:02X}");
    }
    Some(text)
}

#[cfg(not(target_os = "macos"))]
const fn platform_uuid() -> Option<String> {
    None
}

#[cfg(test)]
mod detect_tests {
    use agent_core::filter::RecordFilter;
    use agent_core::record::Record;
    use agent_core::tags;

    use super::*;

    #[test]
    fn a_refused_sudo_keeps_no_argument_of_a_tool_that_takes_a_password() {
        let filter = RecordFilter::new(&[password_tools()], false, Arc::new(|| {}))
            .unwrap()
            .unwrap();
        let line = |command: &str| {
            format!("bob : user NOT in sudoers ; TTY=ttys001 ; USER=root ; COMMAND={command}")
        };
        let cut = "[CREDENTIAL_FIELD_REDACTED]";
        for (process, command, want) in [
            (
                "sudo",
                "/usr/bin/dscl . -passwd /Users/a hunter2",
                format!("/usr/bin/dscl {cut}"),
            ),
            (
                "sudo",
                "security unlock-keychain -p x",
                format!("security {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c 'sysadminctl -addUser a -password x'",
                format!("/bin/sh -c 'sysadminctl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c 'dscl . -passwd /Users/a hunter2; dscl . -list /Users'",
                format!("/bin/sh -c 'dscl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c \"'dscl' . -passwd /Users/a hunter2\"",
                format!("/bin/sh -c \"'dscl {cut}"),
            ),
            (
                "sudo",
                "security add-generic-password -w hunter2 -s 'my security service'",
                format!("security {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c 'true;DSCL . -passwd /Users/a \nhunter2'",
                format!("/bin/sh -c 'true;DSCL {cut}"),
            ),
            (
                "sudo",
                r"/bin/sh -c '\dscl . -passwd /Users/a hunter2'",
                format!(r"/bin/sh -c '\dscl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c '{dscl</dev/null . -passwd /Users/a hunter2;}'",
                format!("/bin/sh -c '{{dscl {cut}"),
            ),
            (
                "sudo",
                "/bin/cat /etc/security/audit_control",
                "/bin/cat /etc/security/audit_control".into(),
            ),
            (
                "sudo",
                "/bin/rm -rf /etc/security /var/audit",
                "/bin/rm -rf /etc/security /var/audit".into(),
            ),
            (
                "sudo",
                "/bin/sh -c 'case x in x)./dscl . -passwd /Users/a x;; esac'",
                format!("/bin/sh -c 'case x in x)./dscl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c 'security${IFS}unlock-keychain${IFS}-p${IFS}x;/usr/bin/dscl . -list'",
                format!("/bin/sh -c 'security {cut}"),
            ),
            (
                "sudo",
                "../sbin/dsconfigad -password x",
                format!("../sbin/dsconfigad {cut}"),
            ),
            (
                "sudo",
                "/bin/rm -rf /Users/robin/security /var/audit",
                "/bin/rm -rf /Users/robin/security /var/audit".into(),
            ),
            (
                "sudo",
                "/bin/cat /tmp/v1./security /etc/hosts",
                "/bin/cat /tmp/v1./security /etc/hosts".into(),
            ),
            (
                "sudo",
                "/usr/sbin/sysadminctl -addUser a -password x",
                format!("/usr/sbin/sysadminctl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c 'cd /usr/bin;.././bin//dscl . -passwd /Users/a x'",
                format!("/bin/sh -c 'cd /usr/bin;.././bin//dscl {cut}"),
            ),
            (
                "sudo",
                "/bin/sh -c '!./dscl${IFS}. -passwd /Users/a hunter2'",
                format!("/bin/sh -c '!./dscl {cut}"),
            ),
            ("sudo", "/usr/bin/dscl", "/usr/bin/dscl".into()),
            (
                "login",
                "/usr/bin/dscl . -passwd",
                "/usr/bin/dscl . -passwd".into(),
            ),
        ] {
            let mut record: Record = serde_json::from_value(serde_json::json!({
                "id": "1",
                "collected": "2026-11-23T00:00:00Z",
                "host": {"name": "h", "os": "macos"},
                "agent": {"version": "0", "id": "a"},
                "source": {"type": "unified_log", "name": "syslog"},
                "event": {"process": process, "message": line(command)},
            }))
            .unwrap();
            filter.apply(&mut record);
            assert_eq!(record.event["message"], line(&want), "{process} {command}");
        }
    }

    #[test]
    fn keeping_credentials_turns_the_mask_off() {
        let mut collection = CollectionSection::default();
        assert_eq!(masks(&collection), [password_tools()]);
        collection.keep_credentials = true;
        assert_eq!(masks(&collection), []);
    }

    #[test]
    fn of_the_install_log_only_the_line_that_names_a_package_is_read() {
        let mut section = FileSection::new("packages", Vec::new());
        section.include = vec![INSTALLED_LINE.into()];
        let host = Host {
            id: None,
            name: "h".into(),
            os: "macos".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let named = &section.to_tail_config(&host, &agent).include[0];
        for (line, want) in [
            (
                r#"2026-12-13 17:43:55+11 mac installd[2597]: Installed "Acme VPN" (5.1)"#,
                true,
            ),
            (
                r#"2026-12-19 03:10:53+11 mac system_installd[941]: Installed "XProtect" (5380)"#,
                true,
            ),
            (
                r#"2026-12-13 17:43:55+11 mac installd[2597]: PackageKit: Installed "Acme VPN""#,
                false,
            ),
            (
                r#"2026-12-13 17:43:55+11 mac Installer[1]: Installed "Acme VPN" (5.1)"#,
                false,
            ),
        ] {
            assert_eq!(named.is_match(line), want, "{line}");
        }
    }

    #[test]
    fn the_spool_is_read_where_the_integration_is_installed_and_the_unified_log_where_not() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join(INSTALLED);
        let picked = |found: &[Detected]| -> Vec<(String, &'static str)> {
            found
                .iter()
                .map(|d| (d.section.name().to_owned(), d.section.kind()))
                .collect()
        };
        let found = default_sources(&installed, Level::High, "test", vec![password_tools()]);
        assert_eq!(
            picked(&found),
            [
                ("syslog".to_owned(), "unified_log"),
                ("packages".to_owned(), "file")
            ]
        );
        let SourceSection::File(packages) = &found[1].section else {
            panic!("not a file")
        };
        let dataset = tags::files(&packages.paths, "macos");
        assert_eq!(dataset.as_str(), "macos.packages");
        assert_eq!(packages.include, [INSTALLED_LINE]);
        let SourceSection::UnifiedLog(log) = &found[0].section else {
            panic!("not the unified log")
        };
        assert_eq!(log.level, Some(Level::High));
        assert_eq!(log.filters, [password_tools()]);
        assert!(
            found[0]
                .reason
                .starts_with("the macOS endpoint integration isn't installed"),
            "{}",
            found[0].reason
        );

        std::fs::write(&installed, "2629e73\n").unwrap();
        let found = default_sources(&installed, Level::High, "test", Vec::new());
        assert_eq!(
            picked(&found),
            [
                ("audit".to_owned(), "hyperi_audit"),
                ("syslog".to_owned(), "hyperi_audit"),
                ("files".to_owned(), "hyperi_audit")
            ]
        );
        let streams: Vec<HyperiAuditStream> = found
            .iter()
            .filter_map(|d| match &d.section {
                SourceSection::HyperiAudit(s) => Some(s.stream),
                _ => None,
            })
            .collect();
        assert_eq!(
            streams,
            [
                HyperiAuditStream::Audit,
                HyperiAuditStream::Syslog,
                HyperiAuditStream::Files
            ]
        );
        assert!(found.iter().all(|d| d.reason.contains("exists")));
    }

    #[test]
    fn only_the_agents_own_process_is_its_own() {
        for (event, own) in [
            (
                serde_json::json!({"process": "hyperi-agent", "uid": 0}),
                true,
            ),
            (
                serde_json::json!({"process": "hyperi-agent", "uid": 501}),
                false,
            ),
            (serde_json::json!({"process": "hyperi-agent"}), false),
            (
                serde_json::json!({"process": "hyperi-agent-helper", "uid": 0}),
                false,
            ),
            (serde_json::json!({"process": "sshd", "uid": 0}), false),
            (
                serde_json::json!({"Image": "/usr/local/bin/hyperi-agent"}),
                false,
            ),
        ] {
            assert_eq!(is_own(&event), own, "{event}");
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn the_host_id_is_the_platform_uuid_ioreg_shows() {
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.contains("\"IOPlatformUUID\""))
            .unwrap();
        let shown = line.rsplit('"').nth(1).unwrap();
        assert_eq!(platform_uuid().as_deref(), Some(shown));
    }
}
