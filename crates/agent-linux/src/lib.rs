// Project:   hyperi-agent
// File:      crates/agent-linux/src/lib.rs
// Purpose:   Linux host facts, default paths and detected sources
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Linux host facts, default paths, detected sources and the journal source.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod audit;
#[cfg(target_os = "linux")]
pub mod host;
pub mod journald;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod notify;
#[cfg(target_os = "linux")]
mod packages;
#[cfg(target_os = "linux")]
mod processes;
pub mod quiet;
pub mod services;
#[cfg(unix)]
mod site;
mod tls;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::catalogue::{Catalogue, read_public};
#[cfg(target_os = "linux")]
use agent_core::checks::facts::Unreadable;
use agent_core::checks::facts::{Fact, FactRequest};
#[cfg(target_os = "linux")]
use agent_core::checks::service::Packages;
use agent_core::config::{
    CollectionSection, ConfigError, FileSection, FilterSection, JournaldSection, Level,
    SourceSection, StartSection,
};
use agent_core::discover::Service;
#[cfg(target_os = "linux")]
use agent_core::file_tail::LineFacts;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::rules::NoiseFilter;
use agent_core::source::Source;
use agent_core::tags;
use agent_core::unit_journals::{UnitJournals, WHOLE_JOURNAL};

use crate::journald::{JournaldConfig, JournaldSource};
use crate::quiet::{Quiet, QuietSource};

/// Authentication logs, by distribution family.
const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

/// Everything else a syslog daemon writes, by distribution family, read where there is no journal.
const SYSLOG_LOGS: &[&str] = &["/var/log/syslog", "/var/log/messages"];

/// auditd's log, where edge-integration-linux's keyed rules land.
const AUDIT_LOG: &str = "/var/log/audit/audit.log";

/// Package manager logs: what was installed, upgraded or removed.
const PACKAGE_LOGS: &[&str] = &[
    "/var/log/dpkg.log",
    "/var/log/dnf.rpm.log",
    "/var/log/yum.log",
    "/var/log/zypp/history",
];

/// Present while systemd-journald runs.
const JOURNALD_RUNNING: &str = "/run/systemd/journal";

/// The syslog facilities auth (4) and authpriv (10), which a host with no syslog daemon keeps
/// only in the journal.
const AUTH_FACILITIES: &[&str] = &["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"];

/// The auth facility alone. RHEL's syslog config writes authpriv to `secure` and auth, such as
/// systemd-logind's sessions, to `messages`.
const NOT_IN_SECURE: &[&str] = &["SYSLOG_FACILITY=4"];

/// What `secure` holds of the two.
const IN_SECURE: &[&str] = &["SYSLOG_FACILITY=10"];

/// The agent's own unit, so its logs never feed back into what it sends.
const OWN_UNIT: &str = "hyperi-agent.service";

/// How long an auth log goes unwritten before nothing is taken to write it. A host's own cron
/// jobs and logins write a live one well inside that.
const AUTH_LOG_DEAD_AFTER: Duration = Duration::from_hours(24);

/// How often a live auth log is looked at for that.
const AUTH_LOG_CHECK: Duration = Duration::from_mins(5);

/// The agent's own lines in a syslog file. The program field is matched where a syslog daemon writes
/// it, after a traditional or ISO time and the host, because a user can choose text further along
/// the line. Without systemd the lines come from `logger`, with no process id, and Alpine's syslog
/// puts the facility and level before the program.
const OWN_LINES: &str = r"^(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) \S+ (?:[a-z0-7]+\.[a-z]+ )?hyperi-agent(?:\[\d+\])?:";

/// Where the default sources are looked for, so a test can point them at a scratch directory.
struct Layout<'a> {
    auth: &'a [&'a str],
    syslog: &'a [&'a str],
    audit: &'a str,
    packages: &'a [&'a str],
    journald: &'a str,
}

const LIVE: Layout<'static> = Layout {
    auth: AUTH_LOGS,
    syslog: SYSLOG_LOGS,
    audit: AUDIT_LOG,
    packages: PACKAGE_LOGS,
    journald: JOURNALD_RUNNING,
};

/// The Linux platform.
#[derive(Debug, Default)]
pub struct LinuxPlatform;

impl Platform for LinuxPlatform {
    fn host(&self) -> HostFacts {
        let id = std::fs::read_to_string("/etc/machine-id")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        HostFacts {
            id,
            name: host_name(),
            fqdn: None,
            os: "linux".into(),
            services: BTreeMap::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        DefaultPaths {
            config: PathBuf::from("/etc/hyperi-agent/agent.yaml"),
            state: PathBuf::from("/var/lib/hyperi-agent"),
        }
    }

    fn audit_gaps(&self, chosen: &[&SourceSection]) -> Vec<String> {
        let read = std::fs::read_to_string("/proc/cmdline").ok();
        read.and_then(|line| audit_gap(chosen, &line))
            .into_iter()
            .collect()
    }

    fn detect_sources(&self, _host: &HostFacts, collection: &CollectionSection) -> Vec<Detected> {
        default_sources(&LIVE, collection.current(), collection.why())
    }

    fn levels_change_selection(&self) -> bool {
        true
    }

    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
        _noise: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        match section {
            SourceSection::Journald(journal) => {
                let config = JournaldConfig::from_section(journal, host, agent);
                Ok(match &journal.in_place_of {
                    // The log file is there to read, so no journalctl is no reason to refuse.
                    Some(file) => Arc::new(QuietSource::new(
                        JournaldSource::unchecked(config),
                        Quiet {
                            file: file.clone(),
                            after: AUTH_LOG_DEAD_AFTER,
                            check: AUTH_LOG_CHECK,
                        },
                    )),
                    None => Arc::new(JournaldSource::try_new(config)?),
                })
            }
            _ => Err(UnsupportedSource::new(section).into()),
        }
    }

    #[cfg(target_os = "linux")]
    fn container_facts(&self, paths: &[String]) -> Option<Arc<dyn LineFacts>> {
        // One that reads the older files too, or by a pattern, reads the same records.
        if !paths.iter().any(|path| path.starts_with("/var/log/audit/")) {
            return None;
        }
        let containers = audit::Containers::new();
        if containers.is_none() {
            tracing::warn!(
                "audit records have no container named: the agent runs in one itself, or can't tell"
            );
        }
        Some(Arc::new(containers?))
    }

    /// The name set in `/etc/hostname`, as DHCP can change the kernel's.
    fn device_name(&self, name: &str) -> String {
        named_in(Path::new("/etc/hostname")).unwrap_or_else(|| name.to_owned())
    }

    fn check_facts(&self, request: &FactRequest<'_>) -> Vec<Fact> {
        match *request {
            FactRequest::Tls { shared } => tls::os_facts(shared, tls::Versions::read()),
            #[cfg(unix)]
            FactRequest::Site(checks) => site::site_facts(checks),
            #[cfg(not(unix))]
            FactRequest::Site(_) => Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn packages(&self, names: &[&str]) -> Result<Packages, Unreadable> {
        packages::installed(names)
    }

    #[cfg(target_os = "linux")]
    fn is_running(&self, names: &[String], owners: &[String]) -> bool {
        processes::is_running(names, owners)
    }

    fn services(&self, catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let host: Arc<dyn services::Host> = Arc::new(services::FsHost);
        services::catalogue(catalogue, &host)
    }

    fn checked_services(
        &self,
        catalogue: &Catalogue,
    ) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let host: Arc<dyn services::Host> = Arc::new(services::FsHost);
        services::for_checks(catalogue, &host)
    }

    #[cfg(target_os = "linux")]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::LinuxNet)
    }

    #[cfg(target_os = "linux")]
    fn read_host(&self, extras: agent_core::host::Extras) -> agent_core::host::HostReading {
        host::read(extras)
    }

    #[cfg(target_os = "linux")]
    fn read_disks(&self) -> (Vec<agent_core::host::Disk>, Vec<String>) {
        (host::read_disks(), Vec::new())
    }

    #[cfg(target_os = "linux")]
    fn mounts(&self) -> Vec<agent_core::host::Mount> {
        host::mounts()
    }

    #[cfg(target_os = "linux")]
    fn own_mounts(&self) -> Vec<agent_core::host::Mount> {
        host::own_mounts()
    }

    #[cfg(target_os = "linux")]
    fn space(&self, path: &Path) -> std::io::Result<agent_core::host::Space> {
        host::space(path)
    }
}

/// The name the file at `path` sets. A pipe or a device there is never waited on.
fn named_in(path: &Path) -> Option<String> {
    let text = read_public(path).ok()?;
    set_name(&String::from_utf8_lossy(&text)).map(str::to_owned)
}

/// The name an `/etc/hostname` of `text` sets, on its first line that is neither blank nor a
/// comment. `None` for what no host name holds, and for a localhost name, which systemd takes as
/// none set.
fn set_name(text: &str) -> Option<&str> {
    let mut lines = text.lines().map(str::trim);
    let name = lines.find(|line| !line.is_empty() && !line.starts_with('#'))?;
    // systemd fills in a `?` itself.
    let is_name = name.len() <= 253
        && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    let lower = name.to_ascii_lowercase();
    let is_local = lower == "localhost.localdomain"
        || lower.rsplit('.').next() == Some("localhost")
        || lower.ends_with(".localhost.localdomain");
    (is_name && !is_local).then_some(name)
}

/// What is at `path`, refused where the file source won't read it: a link, a pipe, a device, or a
/// file with a second hard link.
pub(crate) fn log_file(path: &Path) -> std::io::Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
        return Err(std::io::Error::other("it has more than one hard link"));
    }
    Ok(meta)
}

/// Whether the host has a log at `path` that the file source can read.
fn has_log(path: &str) -> bool {
    log_file(Path::new(path))
        .inspect_err(|e| {
            if e.kind() == ErrorKind::Other {
                tracing::warn!(path, "a default log can't be read: {e}");
            }
        })
        .is_ok()
}

/// What a host with this kernel command line can lose, where a source reads auditd's log.
fn audit_gap(chosen: &[&SourceSection], cmdline: &str) -> Option<String> {
    let is_read = chosen.iter().any(|section| match section {
        SourceSection::File(file) => {
            file.takes(AUDIT_LOG) || file.paths.iter().any(|path| path.starts_with(AUDIT_LOG))
        }
        _ => false,
    });
    (is_read && !audits_from_boot(cmdline)).then(|| {
        "this host wasn't booted with `audit=1`, so audit events can be lost without a count when \
         auditd stalls"
            .to_owned()
    })
}

/// Whether the command line turns auditing on, as the kernel's `audit_enable` reads it: `0` or
/// `off` anywhere turns it off until a restart, and any other value on.
fn audits_from_boot(cmdline: &str) -> bool {
    let words = cmdline.split_ascii_whitespace();
    let ours = words.take_while(|word| *word != "--");
    let values: Vec<&str> = ours
        .filter_map(|word| word.strip_prefix("audit="))
        .collect();
    let is_off = |value: &&str| *value == "0" || value.eq_ignore_ascii_case("off");
    !values.is_empty() && !values.iter().any(is_off)
}

/// What a host's `audit.log` is. Some distros' journals keep the same records, in the auth facility
/// and with no priority.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditLog {
    Missing,
    Unreadable,
    Read,
}

/// The default sources at `level`: `auth`, `audit`, the package manager logs and the journal at
/// every level, with more of the journal at each. A system log file can't be read by priority, so
/// it waits for `medium`.
fn default_sources(layout: &Layout<'_>, level: Level, why: &str) -> Vec<Detected> {
    let journald = Path::new(layout.journald);
    // The source keeps trying a log it can't read, and the journal's copy is sent until it can.
    // Looked for once: a rotation between two looks would leave neither copy.
    let audit = if !Path::new(layout.audit).exists() {
        AuditLog::Missing
    } else if has_log(layout.audit) && File::open(layout.audit).is_ok() {
        AuditLog::Read
    } else {
        AuditLog::Unreadable
    };
    let mut found = detect_auth(layout.auth, journald, audit);
    if audit != AuditLog::Missing {
        found.push(Detected {
            section: SourceSection::File(FileSection::new("audit", vec![layout.audit.to_owned()])),
            reason: format!("{} exists", layout.audit),
        });
    }
    let at = format!("collection level {level} ({why})");
    if journald.exists() {
        found.push(Detected {
            section: SourceSection::Journald(system_journal(level, audit)),
            reason: format!("{at}, and {} exists", journald.display()),
        });
    } else if level > Level::Low
        && let Some(path) = layout.syslog.iter().find(|p| has_log(p))
    {
        let mut file = FileSection::new("system", vec![(*path).to_owned()]);
        file.exclude = vec![OWN_LINES.to_owned()];
        found.push(Detected {
            section: SourceSection::File(file),
            reason: format!("{at}, and {path} exists"),
        });
    }
    let packages: Vec<String> = layout
        .packages
        .iter()
        .filter(|p| has_log(p))
        .map(|p| (*p).to_owned())
        .collect();
    if !packages.is_empty() {
        let reason = format!("{at}, and {} exists", packages.join(" and "));
        found.push(Detected {
            section: SourceSection::File(FileSection::new("packages", packages)),
            reason,
        });
    }
    found
}

/// The kernel's info lines worth having at `medium`: a program that crashed, and a USB device put
/// in. A driver can write the rest by the thousand.
const KERNEL_LINES: [&str; 3] = ["segfault at", "traps: ", "New USB device found"];

/// The whole journal at warning and above (`low`), notice and above and [`KERNEL_LINES`]
/// (`medium`) or info and above (`high`), less what the other default sources or nobody needs: the
/// auth facilities `auth` reads, and the agent's own lines. It has the kernel's audit records only
/// while `audit.log` can't be read.
fn system_journal(level: Level, audit: AuditLog) -> JournaldSection {
    let lowest = match level {
        Level::Low => 4,
        Level::Medium => 5,
        Level::High => 6,
    };
    let mut matches: Vec<String> = (0..=lowest).map(|p| format!("PRIORITY={p}")).collect();
    let mut filters = vec![
        FilterSection::drop(format!(r#"event._SYSTEMD_UNIT == "{OWN_UNIT}""#)),
        // One rule a facility: an equality alone stays in scalo's cheapest filter tier.
        FilterSection::drop(r#"event.SYSLOG_FACILITY == "10""#),
    ];
    if audit == AuditLog::Unreadable {
        matches.push("_TRANSPORT=audit".to_owned());
        filters.push(FilterSection::drop(
            r#"event.SYSLOG_FACILITY == "4" && event._TRANSPORT != "audit""#,
        ));
    } else {
        filters.push(FilterSection::drop(r#"event.SYSLOG_FACILITY == "4""#));
    }
    if level == Level::Medium {
        matches.push("_TRANSPORT=kernel".to_owned());
        let wanted = KERNEL_LINES.map(|line| format!(r#"event.MESSAGE.contains("{line}")"#));
        filters.push(FilterSection::drop(format!(
            r#"event._TRANSPORT == "kernel" && (event.PRIORITY == "7" || event.PRIORITY == "6" && !({}))"#,
            wanted.join(" || ")
        )));
    }
    JournaldSection {
        name: WHOLE_JOURNAL.into(),
        matches,
        units: Vec::new(),
        start: StartSection::default(),
        filters,
        in_place_of: None,
        takes_over: Vec::new(),
        dataset: None,
        unit_journals: Some(UnitJournals::default()),
    }
}

/// The first of `candidates` that can be read, as the `auth` source, else the journal's auth
/// facilities while `journald` exists. The journal is read too in place of a link, which the file
/// source passes over. Rotated copies are left out, as `auth.log.2.gz` is not text.
///
/// The journal is read beside the file for what a `secure` file leaves out, and in place of a file
/// nothing writes, which a removed syslog daemon leaves behind.
fn detect_auth(candidates: &[&str], journald: &Path, audit: AuditLog) -> Vec<Detected> {
    let there = candidates.iter().find(|p| Path::new(p).exists());
    let readable = candidates.iter().find(|p| has_log(p));
    let path = readable.or_else(|| there.filter(|_| !journald.exists()));
    let mut found = Vec::new();
    if let Some(p) = path {
        let file = FileSection::new("auth", vec![(*p).to_owned()]);
        found.push(Detected {
            section: SourceSection::File(file),
            reason: format!("{p} exists"),
        });
    }
    if !journald.exists() {
        return found;
    }
    let journal = journald.display();
    let Some(p) = path else {
        let without = there.map_or_else(
            || format!("no {}", candidates.join(" or ")),
            |p| format!("{p} can't be read"),
        );
        found.push(Detected {
            section: auth_journal("auth", AUTH_FACILITIES, None, audit),
            reason: format!("{without} but {journal} exists"),
        });
        return found;
    };
    let (name, facilities) = if Path::new(p).ends_with("secure") {
        found.push(Detected {
            section: auth_journal("auth-journal", NOT_IN_SECURE, None, audit),
            reason: format!("{p} leaves out the auth facility and {journal} exists"),
        });
        ("auth-journal-secure", IN_SECURE)
    } else {
        ("auth-journal", AUTH_FACILITIES)
    };
    let hours = AUTH_LOG_DEAD_AFTER.as_secs() / 3600;
    found.push(Detected {
        section: auth_journal(name, facilities, Some(p.into()), audit),
        reason: format!("read only while nothing has written {p} for {hours} h"),
    });
    found
}

/// The journal's auth entries of `facilities`, read all the time or in place of a file. Audit
/// records another source sends are left out.
fn auth_journal(
    name: &str,
    facilities: &[&str],
    in_place_of: Option<PathBuf>,
    audit: AuditLog,
) -> SourceSection {
    let drop = FilterSection::drop(r#"event._TRANSPORT == "audit""#);
    SourceSection::Journald(JournaldSection {
        name: name.into(),
        matches: facilities.iter().map(|m| (*m).to_owned()).collect(),
        units: Vec::new(),
        start: StartSection::default(),
        filters: (audit != AuditLog::Missing)
            .then_some(drop)
            .into_iter()
            .collect(),
        in_place_of,
        // The log file they read beside can be deleted while the agent is stopped.
        takes_over: match name {
            "auth" => vec!["auth-journal".into(), "auth-journal-secure".into()],
            _ => Vec::new(),
        },
        unit_journals: None,
        dataset: Some(tags::sources().journal_auth),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_file_has_a_dataset_of_its_own() {
        let cases: [(&[&str], &str); 4] = [
            (AUTH_LOGS, "linux.auth"),
            (SYSLOG_LOGS, "linux.system"),
            (&[AUDIT_LOG], "linux.auditd"),
            (PACKAGE_LOGS, "linux.packages"),
        ];
        for (paths, want) in cases {
            for path in paths {
                let named = tags::files(&[(*path).to_owned()], "linux");
                assert_eq!(named.as_str(), want, "{path}");
            }
        }
    }

    #[test]
    fn auth_is_the_first_existing_log_by_exact_name() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let path = |name: &str| dir.join(name).display().to_string();
        let (debian, secure, other) = (path("auth.log"), path("secure"), path("other"));
        for file in [&debian, &secure, &other] {
            std::fs::write(file, "").unwrap();
        }

        let found = detect_auth(
            &["/no/such/auth.log", &debian, &other],
            dir,
            AuditLog::Missing,
        );
        let SourceSection::File(file) = &found[0].section else {
            panic!("a file beats the journal")
        };
        assert_eq!(
            file.paths,
            vec![debian.clone()],
            "no glob, no rotated copies"
        );

        // What the journal is read for beside each file, and whether only while it goes unwritten.
        let beside = |file: &str| -> Vec<(String, String, bool)> {
            assert_eq!(
                detect_auth(&[file], Path::new("/no/such/journal"), AuditLog::Missing).len(),
                1
            );
            let found = detect_auth(&[file], dir, AuditLog::Missing);
            let journals = found[1..].iter().map(|d| match &d.section {
                SourceSection::Journald(j) => {
                    let waits = j.in_place_of.as_deref();
                    assert!(waits.is_none_or(|p| p == Path::new(file)), "{waits:?}");
                    (j.name.clone(), j.all_matches().join(" "), waits.is_some())
                }
                other => panic!("{other:?}"),
            });
            journals.collect()
        };
        let row = |name: &str, matches: &str, waits| (name.to_owned(), matches.to_owned(), waits);
        let both = "SYSLOG_FACILITY=4 SYSLOG_FACILITY=10";
        assert_eq!(beside(&debian), [row("auth-journal", both, true)]);
        assert_eq!(
            beside(&secure),
            [
                row("auth-journal", "SYSLOG_FACILITY=4", false),
                row("auth-journal-secure", "SYSLOG_FACILITY=10", true)
            ]
        );

        // The file source takes no link, so the journal is read where there is one.
        #[cfg(unix)]
        {
            let (soft, hard) = (path("soft"), path("hard"));
            std::os::unix::fs::symlink(&other, &soft).unwrap();
            std::fs::hard_link(&other, &hard).unwrap();
            for link in [soft, hard] {
                let found = detect_auth(&[&link], dir, AuditLog::Missing);
                let is_journal = matches!(&found[0].section, SourceSection::Journald(_));
                assert!(is_journal && found.len() == 1, "{}", found[0].reason);
                let alone = detect_auth(&[&link], Path::new("/no/such/journal"), AuditLog::Missing);
                assert!(matches!(&alone[0].section, SourceSection::File(_)));
            }
        }

        let none = ["/no/such/auth.log", "/no/such/secure"];
        let found = detect_auth(&none, dir, AuditLog::Missing);
        assert_eq!(found.len(), 1);
        let SourceSection::Journald(journal) = &found[0].section else {
            panic!("no auth file, so the journal")
        };
        assert_eq!(journal.name, "auth");
        assert_eq!(journal.takes_over, ["auth-journal", "auth-journal-secure"]);
        assert_eq!(
            journal.all_matches(),
            ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
        );

        assert!(detect_auth(&none, Path::new("/no/such/journal"), AuditLog::Missing).is_empty());

        // The file source refuses each of these, so the journal is read and keeps its audit records.
        #[cfg(unix)]
        {
            let (linked, pipe, plain) = (path("linked"), path("pipe"), path("plain"));
            std::fs::write(&plain, "").unwrap();
            std::fs::hard_link(&other, &linked).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&pipe).status();
            assert!(made.unwrap().success());
            for refused in [&linked, &pipe] {
                let found = detect_auth(&[refused], dir, AuditLog::Missing);
                assert!(
                    matches!(&found[..], [Detected { section: SourceSection::Journald(j), .. }] if j.name == "auth"),
                    "{found:?}"
                );
                let found = detect_auth(
                    &[refused, &plain],
                    Path::new("/no/such/journal"),
                    AuditLog::Missing,
                );
                assert_eq!(found[0].reason, format!("{plain} exists"));
                let journal = dir.display().to_string();
                let layout = Layout {
                    auth: &[],
                    syslog: &[],
                    audit: refused,
                    packages: &[],
                    journald: &journal,
                };
                let found = default_sources(&layout, Level::High, "test");
                assert_eq!(picked(&found).0, ["auth", "audit", "system"]);
                let keeps = |one: &Detected| matches!(&one.section, SourceSection::Journald(j) if j.matches.contains(&"_TRANSPORT=audit".to_owned()));
                assert!(found.iter().any(keeps), "{found:?}");
            }
        }
    }

    #[test]
    fn the_name_set_on_the_host_is_the_first_line_of_etc_hostname() {
        for (text, name) in [
            ("web01\n", Some("web01")),
            ("web01.example.net", Some("web01.example.net")),
            ("# set by cloud-init\n\n  web01  \nweb02\n", Some("web01")),
            ("", None),
            ("# none\n\n", None),
            ("localhost\n", None),
            ("Localhost.localdomain\n", None),
            ("web.localhost\n", None),
            ("localhost-1.example.net\n", Some("localhost-1.example.net")),
            ("two words\n", None),
            ("caf\u{e9}\n", None),
        ] {
            assert_eq!(set_name(text), name, "{text:?}");
        }
        assert_eq!(set_name(&"a".repeat(254)), None);
        assert_eq!(set_name("web-????"), None);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hostname");
        std::fs::write(&file, "web01\n").unwrap();
        assert_eq!(named_in(&file).as_deref(), Some("web01"));
        assert_eq!(named_in(&dir.path().join("none")), None);
        // Reading this one never ends.
        #[cfg(unix)]
        assert_eq!(named_in(Path::new("/dev/zero")), None);
    }

    /// The names of the sources picked, and the system journal's matches when there is one.
    fn picked(found: &[Detected]) -> (Vec<String>, Vec<String>) {
        let names = found.iter().map(|d| d.section.name().to_owned()).collect();
        let matches = found
            .iter()
            .find_map(|d| match &d.section {
                SourceSection::Journald(j) if j.name == "system" => Some(j.all_matches()),
                _ => None,
            })
            .unwrap_or_default();
        (names, matches)
    }

    #[test]
    fn a_host_not_booted_with_audit_on_is_told_of_where_its_audit_log_is_read() {
        // (the kernel's command line, whether it says so)
        for (line, is_told) in [
            ("BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro audit=1\n", false),
            ("audit=ON quiet", false),
            ("audit=2", false),
            ("audit=1 audit=0", true),
            ("audit=off audit=1", true),
            ("ro -- audit=1", true),
            ("audit=1 -- audit=0", false),
            ("ro quiet", true),
            ("ro xaudit=1 audit_backlog_limit=8192", true),
        ] {
            let read = |path: &str| {
                let section = FileSection::new("mine", vec![path.to_owned()]);
                audit_gap(&[&SourceSection::File(section)], line).is_some()
            };
            assert_eq!(read("/var/log/audit/audit.log*"), is_told, "{line}");
            for ours in ["/var/log/*/audit.log", "/var/log/audit/audit.log.1"] {
                assert_eq!(read(ours), is_told, "{ours}: {line}");
            }
            for other in ["/var/log/*.log", "/var/log/*", "/var/log/audit/kube.log"] {
                assert!(!read(other), "{other}: {line}");
            }
        }
    }

    #[test]
    fn each_level_picks_its_sources_from_what_the_host_has() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let path = |name: &str| dir.join(name).display().to_string();
        for name in ["auth.log", "audit.log", "syslog", "dpkg.log", "journal"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        let (auth, syslog, audit) = (path("auth.log"), path("syslog"), path("audit.log"));
        let (dpkg, journal, absent) = (path("dpkg.log"), path("journal"), path("absent"));
        let warning: Vec<String> = (0..=4).map(|p| format!("PRIORITY={p}")).collect();
        let mut notice: Vec<String> = (0..=5).map(|p| format!("PRIORITY={p}")).collect();
        notice.push("_TRANSPORT=kernel".to_owned());
        let info: Vec<String> = (0..=6).map(|p| format!("PRIORITY={p}")).collect();
        let none: Vec<String> = Vec::new();
        // (audit log, syslog file, journal, level, sources picked, system journal matches)
        let cases = [
            (
                &audit,
                &syslog,
                &journal,
                Level::Low,
                vec!["auth", "auth-journal", "audit", "system", "packages"],
                &warning,
            ),
            (
                &absent,
                &syslog,
                &journal,
                Level::Low,
                vec!["auth", "auth-journal", "system", "packages"],
                &warning,
            ),
            (
                &absent,
                &syslog,
                &absent,
                Level::Low,
                vec!["auth", "packages"],
                &none,
            ),
            (
                &audit,
                &syslog,
                &journal,
                Level::Medium,
                vec!["auth", "auth-journal", "audit", "system", "packages"],
                &notice,
            ),
            (
                &audit,
                &syslog,
                &journal,
                Level::High,
                vec!["auth", "auth-journal", "audit", "system", "packages"],
                &info,
            ),
            (
                &absent,
                &syslog,
                &journal,
                Level::Medium,
                vec!["auth", "auth-journal", "system", "packages"],
                &notice,
            ),
            (
                &absent,
                &syslog,
                &absent,
                Level::Medium,
                vec!["auth", "system", "packages"],
                &none,
            ),
            (
                &absent,
                &absent,
                &absent,
                Level::Medium,
                vec!["auth", "packages"],
                &none,
            ),
        ];
        for (audit, syslog, journal, level, names, matches) in cases {
            let layout = Layout {
                auth: &[&auth],
                syslog: &[syslog],
                audit,
                packages: &["/no/such/yum.log", &dpkg],
                journald: journal,
            };
            let found = default_sources(&layout, level, "pinned");
            assert_eq!(
                picked(&found),
                (
                    names.iter().map(|n| (*n).to_owned()).collect(),
                    matches.clone()
                ),
                "{level} {audit} {syslog} {journal}"
            );
            for section in found.iter().map(|d| &d.section) {
                match section {
                    SourceSection::File(file) => {
                        let left_out: &[&str] = match file.name.as_str() {
                            "system" => &[OWN_LINES],
                            _ => &[],
                        };
                        assert_eq!(file.exclude, left_out, "{}", file.name);
                    }
                    SourceSection::Journald(auth) if auth.name != "system" => {
                        let is_read = Path::new(audit).exists();
                        assert_eq!(!auth.filters.is_empty(), is_read, "{}", auth.name);
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn the_default_drops_cut_the_noise_and_keep_the_rest() {
        let record = |source: &str, event: serde_json::Value| -> agent_core::record::Record {
            serde_json::from_value(serde_json::json!({
                "id": "1",
                "collected": "2026-11-29T00:00:00Z",
                "host": {"name": "h", "os": "linux"},
                "agent": {"version": "0", "id": "a"},
                "source": {"type": "journald", "name": source},
                "event": event,
            }))
            .unwrap()
        };
        let journal = |section: JournaldSection| {
            agent_core::filter::RecordFilter::new(&section.filters, false, Arc::new(|| {}))
                .unwrap()
                .unwrap()
        };
        let system = journal(system_journal(Level::Medium, AuditLog::Read));
        let unreadable = system_journal(Level::Medium, AuditLog::Unreadable);
        assert!(unreadable.matches.contains(&"_TRANSPORT=audit".to_owned()));
        let in_its_place = journal(unreadable);
        let SourceSection::Journald(auth) =
            auth_journal("auth", AUTH_FACILITIES, None, AuditLog::Read)
        else {
            panic!("a journal source")
        };
        let auth = journal(auth);
        // As systemd's journal keeps one.
        let audited = serde_json::json!({
            "_TRANSPORT": "audit", "SYSLOG_FACILITY": "4", "SYSLOG_IDENTIFIER": "audit",
            "_AUDIT_TYPE_NAME": "CRED_DISP", "MESSAGE": "CRED_DISP pid=1"
        });
        // (filter, event, kept)
        let cases = [
            (
                &system,
                serde_json::json!({"_SYSTEMD_UNIT": "hyperi-agent.service", "MESSAGE": "batch sent"}),
                false,
            ),
            (
                &system,
                serde_json::json!({"SYSLOG_FACILITY": "10", "MESSAGE": "sudo: session opened"}),
                false,
            ),
            (
                &system,
                serde_json::json!({"SYSLOG_FACILITY": "4", "MESSAGE": "New session 1 of user alice."}),
                false,
            ),
            (&system, audited.clone(), false),
            (&auth, audited.clone(), false),
            (&in_its_place, audited, true),
            (
                &in_its_place,
                serde_json::json!({"_TRANSPORT": "syslog", "SYSLOG_FACILITY": "4", "MESSAGE": "New session 1 of user alice."}),
                false,
            ),
            (
                &auth,
                serde_json::json!({"SYSLOG_FACILITY": "4", "MESSAGE": "New session 1 of user alice."}),
                true,
            ),
            (
                &system,
                serde_json::json!({"_SYSTEMD_UNIT": "nginx.service", "PRIORITY": "3", "MESSAGE": "bind failed"}),
                true,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "kernel", "MESSAGE": "Out of memory: Killed process 42"}),
                true,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "kernel", "PRIORITY": "6", "MESSAGE": "app[42]: segfault at 0 ip 0"}),
                true,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "kernel", "PRIORITY": "6", "MESSAGE": "usb 1-2: New USB device found, idVendor=0951"}),
                true,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "kernel", "PRIORITY": "6", "MESSAGE": "eth0: link up"}),
                false,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "kernel", "PRIORITY": "7", "MESSAGE": "traps: probe"}),
                false,
            ),
            (
                &system,
                serde_json::json!({"_TRANSPORT": "journal", "PRIORITY": "6", "MESSAGE": "a found service's line"}),
                true,
            ),
        ];
        for (filter, event, kept) in cases {
            let mut r = record("system", event.clone());
            assert_eq!(filter.apply(&mut r), kept, "{event}");
        }

        let own = scalo::grippo::regex::Regex::new(OWN_LINES).unwrap();
        for (line, dropped) in [
            ("Nov 29 10:00:01 h hyperi-agent[42]: batch sent", true),
            ("Nov 29 10:00:01 h hyperi-agent: batch sent", true),
            (
                "Dec 28 10:30:33 web1 daemon.info hyperi-agent: one line",
                true,
            ),
            ("Nov 29 10:00:01 h daemon.info sudo: hyperi-agent: x", false),
            ("Nov 29 10:00:01 h hyperi-agent-x: other", false),
            (
                "2026-11-29T10:00:01+11:00 h hyperi-agent[42]: batch sent",
                true,
            ),
            (
                "Nov 29 10:00:01 h sudo: eve : COMMAND=/bin/sh hyperi-agent[1]: x",
                false,
            ),
            (
                "Nov 29 10:00:01 h CRON[42]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
                false,
            ),
        ] {
            assert_eq!(own.is_match(line), dropped, "{line}");
        }
    }
}
