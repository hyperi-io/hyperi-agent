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
#[cfg(any(windows, test))]
mod defender;
pub mod event;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
mod ffi;
#[cfg(windows)]
pub mod file_identity;
#[doc(hidden)]
pub mod fuzz;
#[cfg(any(windows, test))]
mod held;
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
pub mod roles;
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

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    CollectionSection, ConfigError, FilterSection, Level, SourceSection, StartSection,
    WindowsEventLogSection,
};
use agent_core::discover::Service;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource, host_name,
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
            services: services_here(),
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
        let on = collection.in_force("windows", &host.services);
        let filters = if collection.keep_credentials {
            Vec::new()
        } else {
            agent_core::filter::credential_masks()
        };
        default_event_log(
            dir,
            collection.current(),
            collection.why(),
            &on,
            has_sysmon(),
            filters,
        )
        .into_iter()
        .collect()
    }

    fn profiles(&self) -> &'static [&'static str] {
        &LISTED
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
    fn explain_audit(&self, chosen: &[&SourceSection]) -> Vec<String> {
        audit::explain(chosen)
    }

    #[cfg(windows)]
    fn audit_gaps(&self, chosen: &[&SourceSection]) -> Vec<String> {
        let mut gaps = roles::gaps(&services::RegistryMachine, chosen);
        gaps.extend(held::gaps(chosen));
        gaps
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

/// Active Directory, which the product type tells.
const AD_DS: &str = "ad-ds";

/// The one profile here that is no service: a machine somebody writes software on.
const DEVELOPER: &str = "developer";

/// Each profile with an Event Log list of its own, by its name in `rules/profiles`.
const LISTED: [&str; 11] = [
    AD_DS,
    "ad-fs",
    DEVELOPER,
    "dns-server",
    "file-server",
    "iis",
    "mssql",
    "nps",
    "rd-gateway",
    "rras",
    "sshd",
];

/// A registry key under `HKEY_LOCAL_MACHINE` that shows a service is here.
struct Mark {
    service: &'static str,
    key: &'static str,
    /// The number that has to be there too, by its name, and what it may be.
    value: Option<(&'static str, &'static [u32])>,
}

const fn mark(service: &'static str, key: &'static str) -> Mark {
    Mark {
        service,
        key,
        value: None,
    }
}

#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the registry")
)]
const MARKS: [Mark; 7] = [
    mark("ad-fs", r"SYSTEM\CurrentControlSet\Services\adfssrv"),
    mark("dns-server", r"SYSTEM\CurrentControlSet\Services\DNS"),
    Mark {
        service: "file-server",
        key: r"SOFTWARE\Microsoft\ServerManager\ServicingStorage\ServerComponentCache\FS-FileServer",
        value: Some(("InstallState", &[1])),
    },
    mark("iis", r"SOFTWARE\Microsoft\InetStp"),
    mark(
        "mssql",
        r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL",
    ),
    mark("nps", r"SYSTEM\CurrentControlSet\Services\IAS"),
    // Every Windows has this service, turned off until it is set up.
    Mark {
        service: "rras",
        key: r"SYSTEM\CurrentControlSet\Services\RemoteAccess",
        value: Some(("Start", &[2, 3])),
    },
];

/// The services found by what the registry holds, each with how. A domain controller's product
/// type is `LanmanNT`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows reads the registry")
)]
fn services_from(
    has_key: impl Fn(&str) -> bool,
    number: impl Fn(&str, &str) -> Option<u32>,
    product: &str,
) -> BTreeMap<&'static str, &'static str> {
    let is_here = |mark: &&Mark| match mark.value {
        None => has_key(mark.key),
        Some((name, wanted)) => number(mark.key, name).is_some_and(|n| wanted.contains(&n)),
    };
    let marked = MARKS.iter().filter(is_here).map(|mark| mark.service);
    let mut found: BTreeMap<_, _> = marked.map(|id| (id, "found on this host")).collect();
    if product.eq_ignore_ascii_case("LanmanNT") {
        found.insert(AD_DS, "this host is a domain controller");
    }
    found
}

#[cfg(windows)]
fn services_here() -> BTreeMap<&'static str, &'static str> {
    let hklm = windows_registry::LOCAL_MACHINE;
    let product = hklm
        .open(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
        .and_then(|key| key.get_string("ProductType"))
        .unwrap_or_default();
    services_from(
        |path| hklm.open(path).is_ok(),
        |path, name| hklm.open(path).and_then(|key| key.get_u32(name)).ok(),
        &product,
    )
}

#[cfg(not(windows))]
const fn services_here() -> BTreeMap<&'static str, &'static str> {
    BTreeMap::new()
}

/// Whether the host has Sysmon's log, turned on.
#[cfg(windows)]
fn has_sysmon() -> bool {
    windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational")
        .is_ok_and(|key| key.get_u32("Enabled").unwrap_or(1) != 0)
}

#[cfg(not(windows))]
const fn has_sysmon() -> bool {
    false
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
const SHIPPED: [(&str, &str); 17] = [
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
        "hyperi-wef-no-sysmon-low.xml",
        include_str!("../assets/hyperi-wef-no-sysmon-low.xml"),
    ),
    (
        "hyperi-wef-no-sysmon-medium.xml",
        include_str!("../assets/hyperi-wef-no-sysmon-medium.xml"),
    ),
    (
        "hyperi-wef-no-sysmon-high.xml",
        include_str!("../assets/hyperi-wef-no-sysmon-high.xml"),
    ),
    (
        "hyperi-wef-ad-ds.xml",
        include_str!("../assets/hyperi-wef-ad-ds.xml"),
    ),
    (
        "hyperi-wef-ad-fs.xml",
        include_str!("../assets/hyperi-wef-ad-fs.xml"),
    ),
    (
        "hyperi-wef-developer.xml",
        include_str!("../assets/hyperi-wef-developer.xml"),
    ),
    (
        "hyperi-wef-dns-server.xml",
        include_str!("../assets/hyperi-wef-dns-server.xml"),
    ),
    (
        "hyperi-wef-file-server.xml",
        include_str!("../assets/hyperi-wef-file-server.xml"),
    ),
    (
        "hyperi-wef-iis.xml",
        include_str!("../assets/hyperi-wef-iis.xml"),
    ),
    (
        "hyperi-wef-mssql.xml",
        include_str!("../assets/hyperi-wef-mssql.xml"),
    ),
    (
        "hyperi-wef-nps.xml",
        include_str!("../assets/hyperi-wef-nps.xml"),
    ),
    (
        "hyperi-wef-rd-gateway.xml",
        include_str!("../assets/hyperi-wef-rd-gateway.xml"),
    ),
    (
        "hyperi-wef-rras.xml",
        include_str!("../assets/hyperi-wef-rras.xml"),
    ),
    (
        "hyperi-wef-sshd.xml",
        include_str!("../assets/hyperi-wef-sshd.xml"),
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
        // As shipped, so a query another list has too is seen to be the same one.
        Ok(text) if query::same(&text, built_in) => Some(Chosen {
            text: built_in.to_owned(),
            is_shipped: true,
        }),
        Ok(text) => Some(Chosen {
            text,
            is_shipped: false,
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

/// Says which of `channels` has an `XPath` the Event Log refuses, or is one nobody can read.
#[cfg(windows)]
fn refused_xpath(channels: &[query::ChannelQuery]) -> Result<(), String> {
    channels.iter().try_for_each(|q| match ffi::probe(&q.xml) {
        Err(code) if code.is_bad_query() => Err(eventlog::refused_by_the_log(q, code)),
        _ => eventlog::undelivered(&q.channel).map_or(Ok(()), Err),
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

/// The Event Log source over `level`'s selection, what stands in for Sysmon where the host has
/// none, the list of each service in `on` and the forwarded events, merged from the files the MSI
/// installs in `dir`. A file that is gone or can't be used gives way to the list built in.
fn default_event_log(
    dir: &Path,
    level: Level,
    why: &str,
    on: &BTreeMap<&'static str, String>,
    has_sysmon: bool,
    filters: Vec<FilterSection>,
) -> Option<Detected> {
    let choose = |name: &str| choose_list(&dir.join(format!("hyperi-wef-{name}.xml")), dir);
    let mut lists = vec![choose(&level.to_string())?];
    if !has_sysmon {
        lists.push(choose(&format!("no-sysmon-{level}"))?);
    }
    let mut services = Vec::new();
    for (id, reason) in on.iter().filter(|(id, _)| LISTED.contains(id)) {
        lists.push(choose(id)?);
        services.push(format!("{id} ({reason})"));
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
    let services = if services.is_empty() {
        "none".to_owned()
    } else {
        services.join(", ")
    };
    let sysmon = if has_sysmon { "with" } else { "without" };
    tracing::info!(%level, why, %services, has_sysmon, queries = count, "default Event Log selection");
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
            "level {level} ({why}), {sysmon} Sysmon, services {services}, {count} queries from {}",
            dir.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use agent_core::profiles;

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

    /// The keys present with the number each holds, the product type and the services.
    type Registry<'a> = (&'a [(&'a str, u32)], &'a str, &'a [&'a str]);

    #[test]
    fn a_service_is_found_by_what_it_leaves_in_the_registry() {
        let key = |id: &str| MARKS.iter().find(|m| m.service == id).unwrap().key;
        let (iis, sql, rras, files) = (key("iis"), key("mssql"), key("rras"), key("file-server"));
        let cases: [Registry<'_>; 9] = [
            (&[], "ServerNT", &[]),
            (&[], "WinNT", &[]),
            (&[], "LanmanNT", &["ad-ds"]),
            (&[], "", &[]),
            (&[(iis, 0)], "LanmanNT", &["ad-ds", "iis"]),
            (&[(iis, 0), (sql, 0)], "ServerNT", &["iis", "mssql"]),
            (&[(rras, 4), (files, 0)], "ServerNT", &[]),
            (
                &[(rras, 2), (files, 1)],
                "ServerNT",
                &["file-server", "rras"],
            ),
            (&[(rras, 3)], "ServerNT", &["rras"]),
        ];
        for (keys, product, want) in cases {
            let number = |path: &str| keys.iter().find(|(k, _)| *k == path).map(|(_, n)| *n);
            let got = services_from(|p| number(p).is_some(), |p, _| number(p), product);
            let got: Vec<&str> = got.into_keys().collect();
            assert_eq!(got, want, "{keys:?} {product}");
        }
    }

    /// A list nobody can turn on, or a service with none, would be missed without a word.
    #[test]
    fn each_listed_service_is_known_detected_and_shipped() {
        for id in LISTED {
            assert!(profiles::stands_for(id, "windows").contains(id), "{id}");
            let is_found = id == AD_DS || MARKS.iter().any(|m| m.service == id);
            let is_named = id == DEVELOPER || profiles::is_by_name_only(id);
            assert_ne!(is_found, is_named, "{id}");
            let name = format!("hyperi-wef-{id}.xml");
            assert!(SHIPPED.iter().any(|(one, _)| *one == name), "{id}");
        }
        assert_eq!(SHIPPED.len(), LISTED.len() + 6);
        let assets = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/assets")).unwrap();
        let paths = assets.map(|file| file.unwrap().path());
        let lists = paths.filter(|path| path.extension().is_some_and(|end| end == "xml"));
        let lists = lists.map(|path| path.file_name().unwrap().to_str().unwrap().to_owned());
        let lists: BTreeSet<String> = lists.collect();
        let shipped = SHIPPED.iter().map(|(name, _)| (*name).to_owned());
        assert_eq!(shipped.collect::<BTreeSet<_>>(), lists);
    }

    /// What each query of `section` selects.
    fn queries(section: &SourceSection) -> Vec<String> {
        let SourceSection::WindowsEventLog(section) = section else {
            panic!("not an Event Log source")
        };
        let text = section.query_list_text.as_deref().unwrap();
        let queries = text
            .split("</Query>")
            .filter_map(|q| q.find("<Select").map(|at| &q[at..]));
        queries.map(|q| q.trim_end().to_owned()).collect()
    }

    /// Profiles add up: in any order, whatever they share, each query is there once and none is
    /// lost.
    #[test]
    fn profiles_add_up_in_any_order_with_each_query_once() {
        let empty = std::env::temp_dir().join(format!("agent-windows-add-{}", std::process::id()));
        let picked = |names: &[&str], has_sysmon: bool| -> Vec<String> {
            let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
            let collection = CollectionSection::default().naming(&names, &[]);
            let on = collection.in_force("windows", &BTreeMap::new());
            let level = collection.current();
            let found = default_event_log(&empty, level, "test", &on, has_sysmon, Vec::new());
            queries(&found.unwrap().section)
        };
        let set = |queries: Vec<String>| -> BTreeSet<String> {
            let count = queries.len();
            let set: BTreeSet<String> = queries.into_iter().collect();
            assert_eq!(set.len(), count, "a query is there twice");
            set
        };
        let adds = |name: &&str| {
            let found = profiles::stands_for(name, "windows");
            profiles::level(name).is_some() || LISTED.iter().any(|id| found.contains(id))
        };
        let names: Vec<&str> = profiles::names().filter(adds).collect();
        assert!(names.len() > 15, "{names:?}");
        for has_sysmon in [true, false] {
            let alone: Vec<BTreeSet<String>> = names
                .iter()
                .map(|name| set(picked(&["low", name], has_sysmon)))
                .collect();
            for (i, one) in names.iter().enumerate() {
                for (j, two) in names.iter().enumerate().skip(i + 1) {
                    let both = set(picked(&["low", one, two], has_sysmon));
                    let wanted: BTreeSet<String> = alone[i].union(&alone[j]).cloned().collect();
                    assert_eq!(both, wanted, "{one} and {two}");
                    let turned = set(picked(&[two, one, "low"], has_sysmon));
                    assert_eq!(turned, wanted, "{two} and {one}");
                }
            }
            let every: BTreeSet<String> = alone.into_iter().flatten().collect();
            let mut order = names.clone();
            for _ in 0..names.len() {
                order.rotate_left(1);
                assert_eq!(set(picked(&order, has_sysmon)), every, "{order:?}");
            }
        }
    }

    #[test]
    fn a_shipped_list_is_known_however_its_path_is_written() {
        for (path, dir, wanted) in [
            ("/etc/agent/hyperi-wef-high.xml", "/etc/agent", true),
            ("/ETC/Agent/Hyperi-WEF-AD-ds.XML", "/etc/agent/", true),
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
        profiles: &'static [&'static str],
        leave_out: &'static [&'static str],
        dc: bool,
        change: Option<(&'static str, Change)>,
        /// The query count, a part of the reason and whether it is as shipped, or no source.
        wanted: Option<(usize, &'static str, bool)>,
    }

    const fn row(
        case: &'static str,
        level: Level,
        [profiles, leave_out]: [&'static [&'static str]; 2],
        dc: bool,
        change: Option<(&'static str, Change)>,
        wanted: Option<(usize, &'static str, bool)>,
    ) -> Row {
        Row {
            case,
            level,
            profiles,
            leave_out,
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
    fn the_default_selection_is_the_level_plus_the_services() {
        const LOW: &str = "hyperi-wef-low.xml";
        const DC: &str = "hyperi-wef-ad-ds.xml";
        const ON_DC: &str = "ad-ds (this host is a domain controller)";
        let rows = [
            row(
                "low alone",
                Level::Low,
                [&[], &[]],
                false,
                None,
                Some((43, "services none", true)),
            ),
            row(
                "medium alone",
                Level::Medium,
                [&[], &[]],
                false,
                None,
                Some((74, "services none", true)),
            ),
            row(
                "high alone",
                Level::High,
                [&[], &[]],
                false,
                None,
                Some((83, "with Sysmon, services none", true)),
            ),
            row(
                "medium on a dc",
                Level::Medium,
                [&[], &[]],
                true,
                None,
                Some((84, ON_DC, true)),
            ),
            row(
                "low plus an added dc",
                Level::Low,
                [&["ad-ds"], &[]],
                false,
                None,
                Some((53, "ad-ds (`ad-ds` in profiles)", true)),
            ),
            row(
                "high plus an added overlay",
                Level::High,
                [&["web"], &[]],
                false,
                None,
                Some((87, "iis (`web` in profiles)", true)),
            ),
            row(
                "medium plus an added service",
                Level::Medium,
                [&["mssql"], &[]],
                false,
                None,
                Some((76, "mssql (`mssql` in profiles)", true)),
            ),
            row(
                "a service left out",
                Level::Medium,
                [&[], &["directory"]],
                true,
                None,
                Some((74, "services none", true)),
            ),
            row(
                "a broken service file",
                Level::Medium,
                [&[], &[]],
                true,
                Some((DC, Change::Broken)),
                Some((84, ON_DC, true)),
            ),
            row(
                "a service file with a prefix",
                Level::Medium,
                [&[], &[]],
                true,
                Some((DC, Change::Prefixed)),
                Some((84, ON_DC, true)),
            ),
            row(
                "a missing service file",
                Level::Medium,
                [&[], &[]],
                true,
                Some((DC, Change::Missing)),
                Some((84, ON_DC, true)),
            ),
            row(
                "an edited service file",
                Level::Medium,
                [&[], &[]],
                true,
                Some((DC, Change::Edited)),
                Some((85, ON_DC, false)),
            ),
            row(
                "a broken level file",
                Level::Low,
                [&[], &[]],
                false,
                Some((LOW, Change::Broken)),
                Some((43, "services none", true)),
            ),
            #[cfg(windows)]
            row(
                "a level file with an XPath Windows refuses",
                Level::Low,
                [&[], &[]],
                false,
                Some((LOW, Change::Refused)),
                Some((43, "services none", true)),
            ),
            row(
                "a missing level file",
                Level::Low,
                [&[], &[]],
                false,
                Some((LOW, Change::Missing)),
                Some((43, "services none", true)),
            ),
            row(
                "an edited level file",
                Level::Low,
                [&[], &[]],
                false,
                Some((LOW, Change::Edited)),
                Some((44, "services none", false)),
            ),
            row(
                "a level file with other line endings, and a service with queries it has too",
                Level::Medium,
                [&["file-server"], &[]],
                false,
                Some(("hyperi-wef-medium.xml", Change::LineEndings)),
                Some((76, "file-server (`file-server` in profiles)", true)),
            ),
            // The Windows binary alone sets the check there, and acl.rs tests it.
            #[cfg(unix)]
            row(
                "a level file anyone can change",
                Level::Low,
                [&[], &[]],
                false,
                Some((LOW, Change::Untrusted)),
                Some((43, "services none", true)),
            ),
        ];
        for r in rows {
            let case = r.case;
            let changes: Vec<_> = r.change.into_iter().collect();
            let dir = installed(case, &changes);
            let names = |names: &[&str]| -> Vec<String> {
                names.iter().map(|&name| name.to_owned()).collect()
            };
            let collection =
                CollectionSection::default().naming(&names(r.profiles), &names(r.leave_out));
            let product = if r.dc { "LanmanNT" } else { "" };
            let on =
                collection.in_force("windows", &services_from(|_| false, |_, _| None, product));
            let found = default_event_log(&dir, r.level, "test", &on, true, Vec::new());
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
        let found = default_event_log(&dir, Level::Low, "test", &BTreeMap::new(), true, Vec::new())
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(found.reason.contains("43 queries"), "{}", found.reason);
    }

    #[test]
    fn a_host_with_no_list_files_reads_the_built_in_ones() {
        let empty =
            std::env::temp_dir().join(format!("agent-windows-empty-{}", std::process::id()));
        for (has_sysmon, wanted) in [(true, "with Sysmon"), (false, "without Sysmon")] {
            let on = BTreeMap::new();
            let found =
                default_event_log(&empty, Level::Medium, "test", &on, has_sysmon, Vec::new());
            let reason = found.unwrap().reason;
            let count = if has_sysmon {
                "74 queries"
            } else {
                "75 queries"
            };
            assert!(
                reason.contains(wanted) && reason.contains(count),
                "{reason}"
            );
        }
    }
}
