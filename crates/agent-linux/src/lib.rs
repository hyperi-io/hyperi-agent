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
pub mod host;
pub mod journald;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod notify;
pub mod services;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    CollectionSection, ConfigError, FileSection, FilterSection, JournaldSection, Level,
    SourceSection, StartSection,
};
use agent_core::discover::Service;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::source::Source;

use crate::journald::{JournaldConfig, JournaldSource};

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

/// The agent's own unit, so its logs never feed back into what it sends.
const OWN_UNIT: &str = "hyperi-agent.service";

/// cron's PAM session lines for root, one pair a job a minute on most hosts.
const CRON_ROOT_SESSION: &str =
    r"pam_unix\(cron:session\): session (opened|closed) for user root(\(uid=0\)|\s|$)";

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
            roles: BTreeSet::new(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        DefaultPaths {
            config: PathBuf::from("/etc/hyperi-agent/agent.yaml"),
            state: PathBuf::from("/var/lib/hyperi-agent"),
        }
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
    ) -> Result<Arc<dyn Source>, BuildError> {
        match section {
            SourceSection::Journald(journal) => {
                let config = JournaldConfig::from_section(journal, host, agent);
                Ok(Arc::new(JournaldSource::try_new(config)?))
            }
            _ => Err(UnsupportedSource::new(section).into()),
        }
    }

    fn services(&self, catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        let host: Arc<dyn services::Host> = Arc::new(services::FsHost);
        services::catalogue(catalogue, &host)
    }

    #[cfg(target_os = "linux")]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::LinuxNet)
    }

    #[cfg(target_os = "linux")]
    fn cpu_times(&self) -> Option<agent_core::platform::CpuTimes> {
        host::cpu_times()
    }

    #[cfg(target_os = "linux")]
    fn interface_drops(&self) -> Vec<agent_core::platform::InterfaceDrops> {
        host::interface_drops()
    }
}

/// The default sources at `level`: `auth` and `audit` at every level, then from `medium` the
/// rest of the system log and the package manager logs. `high` reads the journal down to info.
fn default_sources(layout: &Layout<'_>, level: Level, why: &str) -> Vec<Detected> {
    let journald = Path::new(layout.journald);
    let mut found = detect_auth(layout.auth, journald);
    let audit = Path::new(layout.audit).exists();
    if audit {
        found.push(Detected {
            section: SourceSection::File(FileSection::new("audit", vec![layout.audit.to_owned()])),
            reason: format!("{} exists", layout.audit),
        });
    }
    if level == Level::Low {
        return found;
    }
    let at = format!("collection level {level} ({why})");
    if journald.exists() {
        found.push(Detected {
            section: SourceSection::Journald(system_journal(level, audit)),
            reason: format!("{at}, and {} exists", journald.display()),
        });
    } else if let Some(path) = layout.syslog.iter().find(|p| Path::new(p).exists()) {
        let mut file = FileSection::new("system", vec![(*path).to_owned()]);
        file.exclude = vec![format!(
            r"\b{}\[\d+\]:",
            OWN_UNIT.trim_end_matches(".service")
        )];
        found.push(Detected {
            section: SourceSection::File(file),
            reason: format!("{at}, and {path} exists"),
        });
    }
    let packages: Vec<String> = layout
        .packages
        .iter()
        .filter(|p| Path::new(p).exists())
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

/// The whole journal at notice and above (`medium`) or info and above (`high`), less what the
/// other default sources or nobody needs: the auth facilities `auth` reads, kernel audit records
/// when auditd's log is read, and the agent's own lines.
fn system_journal(level: Level, audit_log: bool) -> JournaldSection {
    let lowest = if level == Level::High { 6 } else { 5 };
    let mut filters = vec![
        FilterSection::drop(format!(r#"event._SYSTEMD_UNIT == "{OWN_UNIT}""#)),
        // One rule a facility: an equality alone stays in scalo's cheapest filter tier.
        FilterSection::drop(r#"event.SYSLOG_FACILITY == "4""#),
        FilterSection::drop(r#"event.SYSLOG_FACILITY == "10""#),
    ];
    if audit_log {
        filters.push(FilterSection::drop(r#"event._TRANSPORT == "audit""#));
    }
    JournaldSection {
        name: "system".into(),
        matches: (0..=lowest).map(|p| format!("PRIORITY={p}")).collect(),
        units: Vec::new(),
        start: StartSection::default(),
        filters,
    }
}

/// The first of `candidates` that exists, as the `auth` source, else the journal's auth
/// facilities while `journald` exists. Rotated copies are left out: an open file is read to
/// its end after rotation, and `auth.log.2.gz` is not text. Either way cron's root sessions are
/// dropped.
fn detect_auth(candidates: &[&str], journald: &Path) -> Vec<Detected> {
    let file = candidates.iter().find(|p| Path::new(p).exists()).map(|p| {
        let mut file = FileSection::new("auth", vec![(*p).to_owned()]);
        file.exclude = vec![CRON_ROOT_SESSION.to_owned()];
        Detected {
            section: SourceSection::File(file),
            reason: format!("{p} exists"),
        }
    });
    file.or_else(|| {
        journald.exists().then(|| Detected {
            section: SourceSection::Journald(JournaldSection {
                name: "auth".into(),
                matches: AUTH_FACILITIES.iter().map(|m| (*m).to_owned()).collect(),
                units: Vec::new(),
                start: StartSection::default(),
                filters: vec![FilterSection::drop(
                    r#"event.SYSLOG_IDENTIFIER == "CRON" && event.MESSAGE.startsWith("pam_unix(cron:session): session ") && (event.MESSAGE.endsWith("for user root") || event.MESSAGE.contains("for user root("))"#,
                )],
            }),
            reason: format!(
                "no {} but {} exists",
                candidates.join(" or "),
                journald.display()
            ),
        })
    })
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_is_the_first_existing_log_by_exact_name() {
        let dir = std::env::temp_dir().join(format!("agent-linux-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (secure, other) = (dir.join("secure"), dir.join("other"));
        std::fs::write(&secure, "").unwrap();
        std::fs::write(&other, "").unwrap();
        let (secure, other) = (secure.display().to_string(), other.display().to_string());

        let found = detect_auth(&["/no/such/auth.log", &secure, &other], &dir);
        assert_eq!(found.len(), 1);
        let SourceSection::File(file) = &found[0].section else {
            panic!("a file beats the journal")
        };
        assert_eq!(file.paths, vec![secure], "no glob, no rotated copies");

        let none = ["/no/such/auth.log", "/no/such/secure"];
        let found = detect_auth(&none, &dir);
        assert_eq!(found.len(), 1);
        let SourceSection::Journald(journal) = &found[0].section else {
            panic!("no auth file, so the journal")
        };
        assert_eq!(journal.name, "auth");
        assert_eq!(
            journal.all_matches(),
            ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
        );

        assert!(detect_auth(&none, Path::new("/no/such/journal")).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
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
    fn each_level_picks_its_sources_from_what_the_host_has() {
        let dir = std::env::temp_dir().join(format!("agent-linux-defaults-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).display().to_string();
        for name in ["auth.log", "audit.log", "syslog", "dpkg.log", "journal"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        let (auth, syslog, audit) = (path("auth.log"), path("syslog"), path("audit.log"));
        let (dpkg, journal, absent) = (path("dpkg.log"), path("journal"), path("absent"));
        let notice: Vec<String> = (0..=5).map(|p| format!("PRIORITY={p}")).collect();
        let info: Vec<String> = (0..=6).map(|p| format!("PRIORITY={p}")).collect();
        let none: Vec<String> = Vec::new();
        // (audit log, syslog file, journal, level, sources picked, system journal matches)
        let cases = [
            (
                &audit,
                &syslog,
                &journal,
                Level::Low,
                vec!["auth", "audit"],
                &none,
            ),
            (&absent, &syslog, &journal, Level::Low, vec!["auth"], &none),
            (
                &audit,
                &syslog,
                &journal,
                Level::Medium,
                vec!["auth", "audit", "system", "packages"],
                &notice,
            ),
            (
                &audit,
                &syslog,
                &journal,
                Level::High,
                vec!["auth", "audit", "system", "packages"],
                &info,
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
        }
        std::fs::remove_dir_all(&dir).unwrap();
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
        let SourceSection::Journald(auth) = detect_auth(&[], Path::new("/")).remove(0).section
        else {
            panic!("no auth file, so the journal")
        };
        let (auth, system) = (journal(auth), journal(system_journal(Level::Medium, true)));
        let journal_only = journal(system_journal(Level::Medium, false));
        // (filter, event, kept)
        let cases = [
            (
                &auth,
                serde_json::json!({"SYSLOG_IDENTIFIER": "CRON", "MESSAGE": "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"}),
                false,
            ),
            (
                &auth,
                serde_json::json!({"SYSLOG_IDENTIFIER": "CRON", "MESSAGE": "pam_unix(cron:session): session closed for user root"}),
                false,
            ),
            (
                &auth,
                serde_json::json!({"SYSLOG_IDENTIFIER": "CRON", "MESSAGE": "pam_unix(cron:session): session opened for user alice(uid=1000) by root(uid=0)"}),
                true,
            ),
            (
                &auth,
                serde_json::json!({"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Accepted publickey for root from 10.0.0.1"}),
                true,
            ),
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
                serde_json::json!({"_TRANSPORT": "audit", "MESSAGE": "type=SYSCALL"}),
                false,
            ),
            (
                &journal_only,
                serde_json::json!({"_TRANSPORT": "audit", "MESSAGE": "type=SYSCALL"}),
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
        ];
        for (filter, event, kept) in cases {
            let mut r = record("system", event.clone());
            assert_eq!(filter.apply(&mut r), kept, "{event}");
        }

        let re = regex::Regex::new(CRON_ROOT_SESSION).unwrap();
        assert!(re.is_match("Nov 29 10:00:01 h CRON[42]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"));
        assert!(re.is_match(
            "Nov 29 10:00:01 h CRON[42]: pam_unix(cron:session): session closed for user root"
        ));
        assert!(!re.is_match("Nov 29 10:00:01 h CRON[42]: pam_unix(cron:session): session opened for user rootkit(uid=0)"));
        assert!(!re.is_match("Nov 29 10:00:01 h sshd[42]: pam_unix(sshd:session): session opened for user root(uid=0)"));
    }
}
