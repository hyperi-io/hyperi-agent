// Project:   hyperi-agent
// File:      crates/agent-windows/src/lib.rs
// Purpose:   Windows host facts, default paths and the Event Log source
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Windows host facts, default paths and the Event Log source.
//!
//! The parsing modules build on every OS so their tests run anywhere. The handles and the
//! reader are Windows-only, and `ffi` holds the Event Log's `unsafe` calls, as each of the other
//! Windows modules holds its own. The service catalogue reads the host through a trait, so only
//! its registry reader is Windows-only.

#![deny(unsafe_code)]

#[cfg(windows)]
pub mod acl;
pub mod audit;
pub mod event;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
mod ffi;
#[cfg(windows)]
pub mod file_identity;
#[doc(hidden)]
pub mod fuzz;
#[cfg(windows)]
pub mod host;
#[cfg(windows)]
pub mod lease;
#[cfg(windows)]
pub mod links;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod pdh;
#[cfg(windows)]
pub mod priority;
pub mod query;
#[cfg(any(windows, test))]
mod schannel;
#[cfg(windows)]
pub mod service;
pub mod services;
#[cfg(windows)]
mod site;
#[cfg(windows)]
pub mod tap_pipe;
#[cfg(windows)]
mod trusted_key;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    CollectionSection, ConfigError, FilterSection, Level, Overlay, SourceSection, StartSection,
    WindowsEventLogSection,
};
use agent_core::discover::Service;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, Role, UnsupportedSource, host_name,
};
use agent_core::record::{AgentInfo, Host};
use agent_core::rules::NoiseFilter;
use agent_core::secret::{Readers, file_text, read_trusted_file};
use agent_core::source::Source;

/// The Windows platform.
#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl Platform for WindowsPlatform {
    fn host(&self) -> HostFacts {
        HostFacts {
            id: machine_guid(),
            name: host_name(),
            fqdn: None,
            os: "windows".into(),
            roles: roles(),
        }
    }

    fn paths(&self) -> DefaultPaths {
        let base = std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        let root = base.join("HyperI").join("Agent");
        DefaultPaths {
            config: root.join("agent.yaml"),
            state: root.join("state"),
        }
    }

    fn detect_sources(&self, host: &HostFacts, collection: &CollectionSection) -> Vec<Detected> {
        let config = self.paths().config;
        let dir = config.parent().unwrap_or(&config);
        let overlays = collection.overlays(&host.roles);
        let filters = if collection.keep_credentials {
            Vec::new()
        } else {
            agent_core::filter::credential_masks()
        };
        default_event_log(
            dir,
            collection.current(),
            collection.why(),
            &overlays,
            filters,
        )
        .into_iter()
        .collect()
    }

    fn levels_change_selection(&self) -> bool {
        true
    }

    fn build_source(
        &self,
        section: &SourceSection,
        host: &Host,
        agent: &AgentInfo,
        noise: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        #[cfg(windows)]
        if let SourceSection::WindowsEventLog(eventlog) = section {
            let config = self.paths().config;
            let is_ours = is_shipped(eventlog, config.parent().unwrap_or(&config));
            let none = NoiseFilter::default();
            let noise = if is_ours { noise } else { &none };
            return eventlog::build(eventlog, host, agent, noise);
        }
        #[cfg(not(windows))]
        let _ = (host, agent, noise);
        Err(UnsupportedSource::new(section).into())
    }

    #[cfg_attr(
        not(windows),
        allow(clippy::unused_self, reason = "only Windows has services to find")
    )]
    fn services(&self, catalogue: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        #[cfg(windows)]
        {
            let machine: Arc<dyn services::Machine> = Arc::new(services::RegistryMachine);
            services::catalogue(catalogue, &machine)
        }
        #[cfg(not(windows))]
        {
            let _ = catalogue;
            Ok(Vec::new())
        }
    }

    #[cfg(windows)]
    fn audit(&self) -> Option<serde_json::Value> {
        Some(audit::heartbeat())
    }

    #[cfg(windows)]
    fn explain_audit(&self) -> Vec<String> {
        audit::explain()
    }

    #[cfg(windows)]
    fn net(&self) -> Arc<dyn agent_core::route::Net> {
        Arc::new(net::WindowsNet)
    }

    #[cfg(windows)]
    fn read_host(&self, extras: agent_core::host::Extras) -> agent_core::host::HostReading {
        host::read(extras)
    }

    #[cfg(windows)]
    fn read_disks(&self) -> (Vec<agent_core::host::Disk>, Vec<String>) {
        host::read_disks()
    }

    #[cfg(windows)]
    fn counters(
        &self,
        paths: &[String],
    ) -> Result<
        (
            Vec<Vec<agent_core::service_metrics::counters::CounterValue>>,
            Option<String>,
        ),
        String,
    > {
        pdh::counters(paths)
    }

    #[cfg(windows)]
    fn mounts(&self) -> Vec<agent_core::host::Mount> {
        host::mounts()
    }

    #[cfg(windows)]
    fn space(&self, path: &std::path::Path) -> std::io::Result<agent_core::host::Space> {
        host::space(path)
    }

    #[cfg(windows)]
    fn check_facts(
        &self,
        request: &agent_core::checks::facts::FactRequest<'_>,
    ) -> Vec<agent_core::checks::facts::Fact> {
        use agent_core::checks::facts::FactRequest;
        match *request {
            FactRequest::Tls { shared } => schannel::os_facts(&shared.os_targets),
            FactRequest::Site(checks) => site::site_facts(checks),
        }
    }

    #[cfg(windows)]
    fn check_admin_only(
        &self,
        path: &std::path::Path,
    ) -> Result<(), agent_core::secret::Untrusted> {
        acl::check_admin_only(path)
    }
}

/// Registry keys whose presence marks a role.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the registry")
)]
const ROLE_KEYS: [(Role, &str); 2] = [
    (Role::Iis, r"SOFTWARE\Microsoft\InetStp"),
    (
        Role::SqlServer,
        r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL",
    ),
];

/// The roles from what the registry holds. A domain controller's product type is `LanmanNT`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the registry")
)]
fn roles_from(has_key: impl Fn(&str) -> bool, product: &str) -> BTreeSet<Role> {
    let mut roles: BTreeSet<Role> = ROLE_KEYS
        .iter()
        .filter(|(_, path)| has_key(path))
        .map(|(role, _)| *role)
        .collect();
    if product.eq_ignore_ascii_case("LanmanNT") {
        roles.insert(Role::DomainController);
    }
    roles
}

#[cfg(windows)]
fn roles() -> BTreeSet<Role> {
    let hklm = windows_registry::LOCAL_MACHINE;
    let product = hklm
        .open(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
        .and_then(|key| key.get_string("ProductType"))
        .unwrap_or_default();
    roles_from(|path| hklm.open(path).is_ok(), &product)
}

#[cfg(not(windows))]
const fn roles() -> BTreeSet<Role> {
    BTreeSet::new()
}

/// The id Windows gives the install, which a rename keeps.
#[cfg(windows)]
fn machine_guid() -> Option<String> {
    windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Cryptography")
        .and_then(|key| key.get_string("MachineGuid"))
        .ok()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
}

#[cfg(not(windows))]
const fn machine_guid() -> Option<String> {
    None
}

/// A query list's text, read only when nobody but the agent and the administrators can change
/// it, as it decides which events are collected and which are suppressed.
pub(crate) fn read_query_list(path: &Path) -> Result<String, String> {
    let bytes = read_trusted_file(path, Readers::Anyone).map_err(|e| e.to_string())?;
    file_text(bytes).ok_or_else(|| {
        format!(
            "{}: not UTF-8, or UTF-16 with a byte order mark",
            path.display()
        )
    })
}

/// The query lists the MSI installs, by name.
const SHIPPED: [(&str, &str); 6] = [
    (
        "hyperi-wef-low.xml",
        include_str!("../assets/hyperi-wef-low.xml"),
    ),
    (
        "hyperi-wef-medium.xml",
        include_str!("../assets/hyperi-wef-medium.xml"),
    ),
    (
        "hyperi-wef-high.xml",
        include_str!("../assets/hyperi-wef-high.xml"),
    ),
    (
        "hyperi-wef-overlay-dc.xml",
        include_str!("../assets/hyperi-wef-overlay-dc.xml"),
    ),
    (
        "hyperi-wef-overlay-webserver.xml",
        include_str!("../assets/hyperi-wef-overlay-webserver.xml"),
    ),
    (
        "hyperi-wef-overlay-sql.xml",
        include_str!("../assets/hyperi-wef-overlay-sql.xml"),
    ),
];

/// Whether `section` reads the agent's own selection as shipped: the default one, or a list the
/// MSI installs in `dir` that the config names. A site's edit of either makes it the site's.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the Event Log")
)]
fn is_shipped(section: &WindowsEventLogSection, dir: &Path) -> bool {
    if section.query_list_text.is_some() {
        return section.query_list_is_shipped;
    }
    let Some(path) = &section.query_list else {
        return false;
    };
    shipped(path, dir)
        .is_some_and(|text| read_query_list(path).is_ok_and(|read| query::same(&read, text)))
}

/// The list the MSI installs at `path`, as shipped, where `path` names one in `dir`.
fn shipped(path: &Path, dir: &Path) -> Option<&'static str> {
    let parts = |path: &Path| -> Vec<OsString> {
        let parts = path.components();
        parts.map(|p| p.as_os_str().to_ascii_lowercase()).collect()
    };
    let named = parts(path);
    let found = SHIPPED
        .iter()
        .find(|(name, _)| parts(&dir.join(name)) == named);
    found.map(|(_, text)| *text)
}

/// One of the MSI's lists for the default selection.
struct Chosen {
    text: String,
    /// It selects what the shipped one does.
    is_shipped: bool,
}

/// The list at `path`, or the one shipped in its place where the file is gone or can't be used.
/// `None` where nothing is shipped there.
fn choose_list(path: &Path, dir: &Path) -> Option<Chosen> {
    let built_in = shipped(path, dir)?;
    let read = read_query_list(path).and_then(|text| {
        // On its own and as it is merged, so one that can't be leaves the rest of the selection.
        let whole = query::merge(&[&text]).and_then(|(xml, _)| query::from_query_list(&xml));
        whole
            .map_err(|e| e.to_string())
            .and_then(|channels| {
                // Only an edit can have an XPath the Event Log refuses.
                if !query::same(&text, built_in) {
                    refused_xpath(&channels)?;
                }
                Ok(text)
            })
            .map_err(|e| format!("{}: {e}", path.display()))
    });
    match read {
        Ok(text) => Some(Chosen {
            is_shipped: query::same(&text, built_in),
            text,
        }),
        Err(e) => {
            tracing::warn!(
                "the built-in Event Log list is read in place of one that can't be used: {e}"
            );
            Some(Chosen {
                text: built_in.to_owned(),
                is_shipped: true,
            })
        }
    }
}

/// Says which of `channels` has an `XPath` the Event Log refuses.
#[cfg(windows)]
fn refused_xpath(channels: &[query::ChannelQuery]) -> Result<(), String> {
    channels.iter().try_for_each(|q| match ffi::probe(&q.xml) {
        Err(code) if code.is_bad_query() => Err(eventlog::refused_by_the_log(q, code)),
        _ => Ok(()),
    })
}

/// Only Windows can say.
#[cfg(not(windows))]
#[expect(clippy::unnecessary_wraps, reason = "it stands in for the Windows one")]
const fn refused_xpath(_: &[query::ChannelQuery]) -> Result<(), String> {
    Ok(())
}

/// Channels every Windows host has. The default's other channels are optional, as a host may
/// lack the `AppLocker` log, Sysmon or a role's log.
const CORE_CHANNELS: [&str; 3] = ["Security", "System", "Application"];

/// What other hosts forward to this one, empty unless it is a Windows Event Collector. It is not
/// in the MSI's lists, which edge-integration-windows makes subscriptions from.
const FORWARDED_LIST: &str = r#"<QueryList><Query Id="0" Path="ForwardedEvents"><Select Path="ForwardedEvents">*</Select></Query></QueryList>"#;

/// The Event Log source over `level`'s selection plus each overlay's and the forwarded events,
/// merged from the files the MSI installs in `dir`. A file that is gone or can't be used gives
/// way to the list built in.
fn default_event_log(
    dir: &Path,
    level: Level,
    why: &str,
    overlays: &[(Overlay, &str)],
    filters: Vec<FilterSection>,
) -> Option<Detected> {
    let mut lists = vec![choose_list(
        &dir.join(format!("hyperi-wef-{level}.xml")),
        dir,
    )?];
    let mut on = Vec::new();
    for &(overlay, reason) in overlays {
        let path = dir.join(format!("hyperi-wef-overlay-{overlay}.xml"));
        lists.push(choose_list(&path, dir)?);
        on.push(format!("{overlay} ({reason})"));
    }
    let is_shipped = lists.iter().all(|list| list.is_shipped);
    let mut lists: Vec<&str> = lists.iter().map(|list| list.text.as_str()).collect();
    let merged = |lists: &[&str]| {
        let (xml, count) = query::merge(lists)?;
        Ok((query::from_query_list(&xml)?, xml, count))
    };
    let mut parsed: Result<_, query::QueryError> = merged(&lists);
    // A site's list that selects some of the channel decides what is read of it.
    if let Ok((channels, ..)) = &parsed
        && !channels
            .iter()
            .any(|q| q.channel.eq_ignore_ascii_case(event::FORWARDED))
    {
        lists.push(FORWARDED_LIST);
        parsed = merged(&lists);
    }
    let (channels, xml, count) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::warn!(dir = %dir.display(), "the default Event Log selection is unusable: {e}");
            return None;
        }
    };
    let overlays = if on.is_empty() {
        "none".to_owned()
    } else {
        on.join(", ")
    };
    tracing::info!(%level, why, %overlays, queries = count, "default Event Log selection");
    let optional = channels
        .into_iter()
        .map(|q| q.channel)
        .filter(|c| {
            !CORE_CHANNELS
                .iter()
                .any(|core| core.eq_ignore_ascii_case(c))
        })
        .collect();
    Some(Detected {
        section: SourceSection::WindowsEventLog(WindowsEventLogSection {
            name: "default".into(),
            channel: None,
            query: None,
            query_list: None,
            query_list_text: Some(xml),
            query_list_is_shipped: is_shipped,
            optional_channels: optional,
            start: StartSection::Now,
            filters,
        }),
        reason: format!(
            "level {level} ({why}), overlays {overlays}, {count} queries from {}",
            dir.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_host_id_is_the_machine_guid() {
        let id = WindowsPlatform.host().id.unwrap();
        assert_eq!(id.len(), 36, "{id}");
        assert_eq!(id.matches('-').count(), 4, "{id}");
    }

    /// Each has a default that gives nothing, which a platform that lost its own would fall to.
    #[cfg(windows)]
    #[test]
    fn the_platform_reads_the_hosts_metrics() {
        let host = WindowsPlatform.read_host(agent_core::host::Extras::default());
        assert!(host.cpus.is_some());
        let (disks, lacks) = WindowsPlatform.read_disks();
        assert!(!disks.is_empty() || !lacks.is_empty());
        let mounts = WindowsPlatform.mounts();
        assert!(
            mounts
                .iter()
                .any(|one| WindowsPlatform.space(&one.path).is_ok())
        );
        let memory = [r"\Memory\Available Bytes".to_owned()];
        let (values, lacks) = WindowsPlatform.counters(&memory).unwrap();
        assert_eq!((values[0].len(), lacks), (1, None));
    }

    #[test]
    fn roles_come_from_the_registry_keys_a_role_leaves() {
        let [(_, iis), (_, sql)] = ROLE_KEYS;
        // (keys present, product type, roles)
        let cases: [(&[&str], &str, &[Role]); 6] = [
            (&[], "ServerNT", &[]),
            (&[], "WinNT", &[]),
            (&[], "LanmanNT", &[Role::DomainController]),
            (&[], "", &[]),
            (&[iis], "LanmanNT", &[Role::Iis, Role::DomainController]),
            (&[iis, sql], "ServerNT", &[Role::Iis, Role::SqlServer]),
        ];
        for (keys, product, want) in cases {
            let got = roles_from(|path| keys.contains(&path), product);
            let want: BTreeSet<Role> = want.iter().copied().collect();
            assert_eq!(got, want, "{keys:?} {product}");
        }
    }

    #[test]
    fn a_shipped_list_is_known_however_its_path_is_written() {
        for (path, dir, wanted) in [
            ("/etc/agent/hyperi-wef-high.xml", "/etc/agent", true),
            ("/ETC/Agent/Hyperi-WEF-overlay-dc.XML", "/etc/agent/", true),
            ("/etc/agent/hyperi-wef-site.xml", "/etc/agent", false),
            ("/srv/hyperi-wef-high.xml", "/etc/agent", false),
            ("C:/A/B/hyperi-wef-low.xml", r"C:\a\b", cfg!(windows)),
        ] {
            let found = shipped(Path::new(path), Path::new(dir));
            assert_eq!(found.is_some(), wanted, "{path}");
        }
    }

    /// What was done to one of the MSI's files.
    #[derive(Clone, Copy)]
    enum Change {
        Broken,
        /// It parses alone, and its prefix has no meaning once it is merged.
        Prefixed,
        /// It parses, and the Event Log refuses its `XPath`.
        #[cfg(windows)]
        Refused,
        #[cfg(unix)]
        Untrusted,
        Missing,
        Edited,
        /// It selects some of the forwarded events.
        Forwarded,
        LineEndings,
    }

    /// Writes the MSI's lists in a new folder for `case`, with `changes` made.
    fn installed(case: &str, changes: &[(&str, Change)]) -> PathBuf {
        let case: String = case.split(' ').collect::<Vec<_>>().join("-");
        let dir = std::env::temp_dir().join(format!("agent-windows-{case}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in SHIPPED {
            let change = changes.iter().find(|(one, _)| *one == name);
            let site = r#"<Query Id="9000"><Select Path="System">*</Select></Query></QueryList>"#;
            let text = match change.map(|(_, change)| change) {
                Some(Change::Missing) => continue,
                Some(Change::Broken) => "<QueryList><Query".to_owned(),
                Some(Change::Prefixed) => {
                    r#"<QueryList xmlns:q="x"><q:Query Path="Security"><q:Select>*</q:Select></q:Query></QueryList>"#
                        .to_owned()
                }
                Some(Change::Edited) => text.replace("</QueryList>", site),
                Some(Change::Forwarded) => {
                    text.replace("</QueryList>", &site.replace("System", event::FORWARDED))
                }
                #[cfg(windows)]
                Some(Change::Refused) => text.replace(
                    "</QueryList>",
                    &site.replace('*', "*[System[(EventID=]]"),
                ),
                Some(Change::LineEndings) => {
                    text.replace("\r\n", "\n").replace('\n', "\r\n") + "<!-- ours -->"
                }
                _ => text.to_owned(),
            };
            std::fs::write(dir.join(name), text).unwrap();
            #[cfg(unix)]
            if let Some((_, Change::Untrusted)) = change {
                use std::os::unix::fs::PermissionsExt as _;
                let anyone = std::fs::Permissions::from_mode(0o666);
                std::fs::set_permissions(dir.join(name), anyone).unwrap();
            }
        }
        dir
    }

    struct Row {
        case: &'static str,
        level: Level,
        /// The `collection` section, as JSON.
        collection: &'static str,
        dc: bool,
        change: Option<(&'static str, Change)>,
        /// The query count, a part of the reason and whether it is as shipped, or no source.
        wanted: Option<(usize, &'static str, bool)>,
    }

    const fn row(
        case: &'static str,
        level: Level,
        collection: &'static str,
        dc: bool,
        change: Option<(&'static str, Change)>,
        wanted: Option<(usize, &'static str, bool)>,
    ) -> Row {
        Row {
            case,
            level,
            collection,
            dc,
            change,
            wanted,
        }
    }

    /// A config's section that names the list at `path`.
    fn listed(path: PathBuf) -> WindowsEventLogSection {
        WindowsEventLogSection {
            name: "x".into(),
            channel: None,
            query: None,
            query_list: Some(path),
            query_list_text: None,
            query_list_is_shipped: false,
            optional_channels: Vec::new(),
            start: StartSection::Now,
            filters: Vec::new(),
        }
    }

    #[test]
    fn the_default_selection_is_the_level_plus_the_overlays() {
        const LOW: &str = "hyperi-wef-low.xml";
        const DC: &str = "hyperi-wef-overlay-dc.xml";
        const ON_DC: &str = "dc (this host is a domain controller)";
        let rows = [
            row(
                "low alone",
                Level::Low,
                "{}",
                false,
                None,
                Some((33, "overlays none", true)),
            ),
            row(
                "medium alone",
                Level::Medium,
                "{}",
                false,
                None,
                Some((71, "overlays none", true)),
            ),
            row(
                "high alone",
                Level::High,
                "{}",
                false,
                None,
                Some((84, "overlays none", true)),
            ),
            row(
                "medium on a dc",
                Level::Medium,
                "{}",
                true,
                None,
                Some((82, "dc (this host is a domain controller)", true)),
            ),
            row(
                "low plus an added dc",
                Level::Low,
                r#"{"overlays":{"add":["dc"]}}"#,
                false,
                None,
                Some((44, "dc (added by collection.overlays.add)", true)),
            ),
            row(
                "high plus an added webserver",
                Level::High,
                r#"{"overlays":{"add":["webserver"]}}"#,
                false,
                None,
                Some((88, "webserver (added by collection.overlays.add)", true)),
            ),
            row(
                "medium plus an added sql",
                Level::Medium,
                r#"{"overlays":{"add":["sql"]}}"#,
                false,
                None,
                Some((73, "sql (added by collection.overlays.add)", true)),
            ),
            row(
                "a remove cancels the role",
                Level::Medium,
                r#"{"overlays":{"remove":["dc"]}}"#,
                true,
                None,
                Some((71, "overlays none", true)),
            ),
            row(
                "a broken overlay file",
                Level::Medium,
                "{}",
                true,
                Some((DC, Change::Broken)),
                Some((82, ON_DC, true)),
            ),
            row(
                "an overlay file with a prefix",
                Level::Medium,
                "{}",
                true,
                Some((DC, Change::Prefixed)),
                Some((82, ON_DC, true)),
            ),
            row(
                "a missing overlay file",
                Level::Medium,
                "{}",
                true,
                Some((DC, Change::Missing)),
                Some((82, ON_DC, true)),
            ),
            row(
                "an edited overlay file",
                Level::Medium,
                "{}",
                true,
                Some((DC, Change::Edited)),
                Some((83, ON_DC, false)),
            ),
            row(
                "a broken level file",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::Broken)),
                Some((33, "overlays none", true)),
            ),
            #[cfg(windows)]
            row(
                "a level file with an XPath Windows refuses",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::Refused)),
                Some((33, "overlays none", true)),
            ),
            row(
                "a missing level file",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::Missing)),
                Some((33, "overlays none", true)),
            ),
            row(
                "an edited level file",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::Edited)),
                Some((34, "overlays none", false)),
            ),
            row(
                "a level file with other line endings",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::LineEndings)),
                Some((33, "overlays none", true)),
            ),
            // The Windows binary alone sets the check there, and acl.rs tests it.
            #[cfg(unix)]
            row(
                "a level file anyone can change",
                Level::Low,
                "{}",
                false,
                Some((LOW, Change::Untrusted)),
                Some((33, "overlays none", true)),
            ),
        ];
        for r in rows {
            let case = r.case;
            let changes: Vec<_> = r.change.into_iter().collect();
            let dir = installed(case, &changes);
            let collection: CollectionSection = serde_json::from_str(r.collection).unwrap();
            let roles = if r.dc {
                [Role::DomainController].into()
            } else {
                BTreeSet::new()
            };
            let overlays = collection.overlays(&roles);
            let found = default_event_log(&dir, r.level, "test", &overlays, Vec::new());
            if let Some((name, change)) = r.change {
                let same = matches!(change, Change::LineEndings);
                assert_eq!(
                    is_shipped(&listed(dir.join(name)), &dir),
                    same,
                    "{case}: named"
                );
            } else {
                assert!(is_shipped(&listed(dir.join(LOW)), &dir), "{case}: named");
            }
            std::fs::remove_dir_all(&dir).unwrap();
            match (found, r.wanted) {
                (None, None) => {}
                (Some(found), Some((count, text, as_shipped))) => {
                    let reason = &found.reason;
                    assert!(
                        reason.contains(&format!("{count} queries")),
                        "{case}: {reason}"
                    );
                    assert!(reason.contains(text), "{case}: {reason}");
                    let SourceSection::WindowsEventLog(section) = &found.section else {
                        panic!("{case}: not an Event Log source")
                    };
                    assert_eq!(is_shipped(section, &dir), as_shipped, "{case}");
                    for core in CORE_CHANNELS {
                        assert!(
                            !section.optional_channels.iter().any(|c| c == core),
                            "{case}: {core}"
                        );
                    }
                    let optional = &section.optional_channels;
                    assert!(optional.iter().any(|c| c == event::FORWARDED), "{case}");
                }
                (found, _) => panic!("{case}: {:?}", found.map(|f| f.reason)),
            }
        }
    }

    #[test]
    fn an_edited_list_that_selects_forwarded_events_decides_which_are_read() {
        let change = ("hyperi-wef-low.xml", Change::Forwarded);
        let dir = installed("forwarded", &[change]);
        let found = default_event_log(&dir, Level::Low, "test", &[], Vec::new()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(found.reason.contains("33 queries"), "{}", found.reason);
    }

    #[test]
    fn a_host_with_no_list_files_reads_the_built_in_ones() {
        let empty =
            std::env::temp_dir().join(format!("agent-windows-empty-{}", std::process::id()));
        let found = default_event_log(&empty, Level::Medium, "test", &[], Vec::new());
        assert!(found.unwrap().reason.contains("71 queries"), "no files");
    }
}
