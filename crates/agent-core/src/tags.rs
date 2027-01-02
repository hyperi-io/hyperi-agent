// Project:   hyperi-agent
// File:      crates/agent-core/src/tags.rs
// Purpose:   The routing tags on each record, and the host detail a site can add to them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The routing tags on each record, written as `_tags.hyperi`.
//!
//! A receiver routes on `dataset`, which says what kind of log a record is. Every name but a
//! site's own is in `tags/datasets.json`. The reader names the dataset before any filter runs, as
//! a filter can take off the field it comes from.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, UdpSocket};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sysinfo::Networks;
use tokio::sync::watch;

use crate::record::{Intern, Interned};

/// The longest name, which is what an RFC 5424 MSGID holds.
pub const MAX_DATASET_LEN: usize = 32;

/// The prefix of the agent's own datasets, which no site may use.
const RESERVED: &str = "hyperi.";

/// How often the host detail is read again.
const DETAIL_EVERY: Duration = Duration::from_mins(10);

/// The most addresses of each family in the host detail, as a container host has hundreds.
const MAX_ADDRESSES: usize = 4;

/// What kind of log a record is, such as `linux.auth`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Dataset(String);

impl Dataset {
    /// The kept copy of `name`.
    #[must_use]
    pub fn named(name: &str) -> Interned<Self> {
        Interned::new(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Intern for Dataset {
    fn table() -> &'static Mutex<HashSet<&'static Self>> {
        static TABLE: LazyLock<Mutex<HashSet<&'static Dataset>>> = LazyLock::new(Mutex::default);
        &TABLE
    }
}

/// Whether a site can use `name` as a dataset.
///
/// # Errors
///
/// It is empty, too long, reserved, or holds a character a name can't.
pub fn check_site_dataset(name: &str) -> Result<(), String> {
    let fits = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b);
    if name.is_empty() || name.len() > MAX_DATASET_LEN || !name.bytes().all(fits) {
        return Err(format!(
            "`{name}` is not 1 to {MAX_DATASET_LEN} lower case letters, digits, `.`, `_` and `-`"
        ));
    }
    if name.starts_with(RESERVED) {
        return Err(format!(
            "`{name}` starts with `{RESERVED}`, which the agent keeps for its own records"
        ));
    }
    Ok(())
}

/// `tags/datasets.json`.
#[derive(Deserialize)]
struct Names {
    event_log: BTreeMap<String, Interned<Dataset>>,
    files: BTreeMap<String, Interned<Dataset>>,
    sources: SourceNames,
    services: BTreeMap<String, BTreeMap<String, Interned<Dataset>>>,
}

/// The datasets that don't depend on a channel, a path or a service.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceNames {
    /// An Event Log channel with no name of its own.
    pub event_log_other: Interned<Dataset>,
    /// A journal entry that is none of the others.
    pub journal: Interned<Dataset>,
    /// A journal entry of the kernel's audit system.
    pub journal_audit: Interned<Dataset>,
    /// A journal entry of the `auth` or `authpriv` facility.
    pub journal_auth: Interned<Dataset>,
    /// A journal entry of Sysmon for Linux.
    pub journal_sysmon: Interned<Dataset>,
    /// The macOS endpoint integration's spool.
    pub macos_audit: Interned<Dataset>,
    /// The macOS unified log.
    pub macos_log: Interned<Dataset>,
    /// The packages macOS has installed.
    pub macos_packages: Interned<Dataset>,
    /// A site's own file or service that names no dataset.
    pub custom_file: Interned<Dataset>,
    /// The agent's start record and heartbeats.
    pub agent_status: Interned<Dataset>,
    /// The agent's check records.
    pub agent_checks: Interned<Dataset>,
    /// The agent's daily count of files that hold tokens.
    pub agent_secrets: Interned<Dataset>,
    /// The agent's own log.
    pub agent_log: Interned<Dataset>,
}

#[expect(
    clippy::expect_used,
    reason = "the file is compiled in, and every test that reads a name parses it"
)]
static NAMES: LazyLock<Names> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../tags/datasets.json"))
        .expect("tags/datasets.json holds the names")
});

/// The datasets that don't depend on a channel, a path or a service.
#[must_use]
pub fn sources() -> &'static SourceNames {
    &NAMES.sources
}

/// The dataset of the Event Log channel `name`, in any case.
#[must_use]
pub fn channel(name: &str) -> Interned<Dataset> {
    let mut known = NAMES.event_log.iter();
    known
        .find(|(channel, _)| channel.eq_ignore_ascii_case(name))
        .map_or(NAMES.sources.event_log_other, |(_, dataset)| *dataset)
}

/// The dataset of a file source that names none: the one of its paths, when each is a file the
/// agent reads by default on `os` and all have the same.
#[must_use]
pub fn files(paths: &[String], os: &str) -> Interned<Dataset> {
    let named = |path| NAMES.files.get(path).filter(|dataset| is_of(dataset, os));
    let mut named = paths.iter().map(|path| named(path).copied());
    let first = named.next().flatten();
    first
        .filter(|_| named.all(|other| other == first))
        .unwrap_or(NAMES.sources.custom_file)
}

/// Whether `dataset` is for a file of `os`, whose name it starts with.
fn is_of(dataset: &Dataset, os: &str) -> bool {
    let rest = dataset.as_str().strip_prefix(os);
    rest.is_some_and(|rest| rest.starts_with('.'))
}

/// The files the agent reads by default on `os` that `pattern` takes in.
#[must_use]
pub fn default_files(pattern: &glob::Pattern, os: &str) -> Vec<&'static str> {
    // A `*` stays in one folder, as it does where the paths are read.
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    let known = NAMES.files.iter().filter(|(_, dataset)| is_of(dataset, os));
    let known = known.map(|(path, _)| path.as_str());
    known
        .filter(|path| pattern.matches_with(path, options))
        .collect()
}

/// The dataset of the log labelled `part` of the built-in service `id`.
#[must_use]
pub fn service(id: &str, part: &str) -> Option<Interned<Dataset>> {
    NAMES.services.get(id)?.get(part).copied()
}

/// [`service`], or the one of a site's own.
#[must_use]
pub fn service_or_custom(id: &str, part: &str) -> Interned<Dataset> {
    service(id, part).unwrap_or(NAMES.sources.custom_file)
}

/// The dataset of the journal entry `event`. `own` is the discovered service's, where the source
/// reads one service's journal.
#[must_use]
pub fn journal(event: &Value, own: Option<Interned<Dataset>>) -> Interned<Dataset> {
    let field = |name: &str| event.get(name).and_then(Value::as_str);
    let names = &NAMES.sources;
    if field("_TRANSPORT") == Some("audit") {
        names.journal_audit
    } else if matches!(field("SYSLOG_FACILITY"), Some("4" | "10")) {
        names.journal_auth
    } else if field("_SYSTEMD_UNIT") == Some("sysmon.service") {
        names.journal_sysmon
    } else {
        own.unwrap_or(names.journal)
    }
}

/// What a record says of itself for routing. With neither set, nothing is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tags {
    /// What kind of log it is.
    pub dataset: Option<Interned<Dataset>>,
    /// The machine the agent runs on, where the site asks for it.
    pub detail: Option<Interned<HostDetail>>,
}

impl From<Interned<Dataset>> for Tags {
    fn from(dataset: Interned<Dataset>) -> Self {
        Self {
            dataset: Some(dataset),
            detail: None,
        }
    }
}

impl Tags {
    /// Whether there is nothing to write.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.dataset.is_none() && self.detail.is_none()
    }
}

/// The tags as written, under `_tags`.
#[derive(Serialize, Deserialize)]
struct Written {
    hyperi: Hyperi,
}

#[derive(Serialize, Deserialize)]
struct Hyperi {
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    product: Option<&'static str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dataset: Option<Interned<Dataset>>,
    #[serde(flatten)]
    detail: Option<Interned<HostDetail>>,
}

impl Serialize for Tags {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let hyperi = Hyperi {
            product: self.dataset.map(|_| crate::product::NAME),
            dataset: self.dataset,
            detail: self.detail,
        };
        Written { hyperi }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Tags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Written { hyperi } = Written::deserialize(deserializer)?;
        let is_set = |detail: &Interned<HostDetail>| **detail != HostDetail::default();
        Ok(Self {
            dataset: hyperi.dataset,
            detail: hyperi.detail.filter(is_set),
        })
    }
}

/// Which tags a site sends, applied to each record the pipeline takes.
#[derive(Debug, Clone)]
pub struct Tagging {
    /// Send the product and the dataset.
    pub routing: bool,
    /// The host detail to send, from [`HostDetail::watch`].
    pub detail: Option<watch::Receiver<Interned<HostDetail>>>,
}

impl Default for Tagging {
    fn default() -> Self {
        Self {
            routing: true,
            detail: None,
        }
    }
}

impl Tagging {
    /// What is sent of `read`, the tags its reader gave a record.
    #[must_use]
    pub fn of(&self, read: Tags) -> Tags {
        Tags {
            dataset: read.dataset.filter(|_| self.routing),
            detail: self.detail.as_ref().map(|detail| *detail.borrow()),
        }
    }
}

/// The machine the agent runs on. A forwarded event has the collector's here, never its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostDetail {
    /// The OS version, such as `24.04`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// The processor architecture, such as `x86_64` or `aarch64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// The addresses of the interfaces the default routes use, theirs first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
    /// The MAC addresses of those interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mac: Vec<String>,
}

impl Intern for HostDetail {
    fn table() -> &'static Mutex<HashSet<&'static Self>> {
        static TABLE: LazyLock<Mutex<HashSet<&'static HostDetail>>> = LazyLock::new(Mutex::default);
        &TABLE
    }
}

impl HostDetail {
    /// This machine's, read now.
    #[must_use]
    pub fn read() -> Self {
        // Addresses kept for documentation, so neither is a real host's.
        let defaults = [
            route_address("0.0.0.0:0", "192.0.2.1:9"),
            route_address("[::]:0", "[2001:db8::1]:9"),
        ];
        let networks = Networks::new_with_refreshed_list()
            .inspect_err(|e| tracing::debug!(error = %e, "no interfaces for the host detail"));
        let interfaces: Vec<Interface> = networks
            .iter()
            .flat_map(|networks| networks.values())
            .map(|network| Interface {
                addresses: network.ip_networks().iter().map(|net| net.addr).collect(),
                mac: Some(network.mac_address())
                    .filter(|mac| !mac.is_unspecified())
                    .map(|mac| mac.to_string()),
            })
            .collect();
        let (ip, mac) = addresses(defaults, &interfaces);
        Self {
            os_version: crate::platform::os_version(),
            arch: Some(std::env::consts::ARCH.to_owned()),
            ip,
            mac,
        }
    }

    /// This machine's, read now and again every 10 minutes while a receiver is held.
    #[must_use]
    pub fn watch() -> watch::Receiver<Interned<Self>> {
        let (sender, receiver) = watch::channel(Interned::new(Self::read()));
        tokio::spawn(async move {
            let dropped = || tokio::time::timeout(DETAIL_EVERY, sender.closed());
            while dropped().await.is_err() {
                match tokio::task::spawn_blocking(Self::read).await {
                    Ok(now) => {
                        sender.send_replace(Interned::new(now));
                    }
                    Err(e) => tracing::warn!(error = %e, "the host detail was not read again"),
                }
            }
        });
        receiver
    }
}

/// One network interface.
struct Interface {
    addresses: Vec<IpAddr>,
    mac: Option<String>,
}

/// The address this host sends from to reach `to`, if it has a route. Connecting a UDP socket
/// sends nothing.
fn route_address(from: &str, to: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind(from).ok()?;
    socket.connect(to).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The addresses and MACs of the interfaces that hold one of `defaults`: those first, then the
/// others in order less link-local ones, up to [`MAX_ADDRESSES`] of each family.
fn addresses(
    defaults: [Option<IpAddr>; 2],
    interfaces: &[Interface],
) -> (Vec<String>, Vec<String>) {
    let defaults: Vec<IpAddr> = defaults.into_iter().flatten().collect();
    let used: Vec<&Interface> = interfaces
        .iter()
        .filter(|one| one.addresses.iter().any(|a| defaults.contains(a)))
        .collect();
    let mut others: Vec<IpAddr> = used
        .iter()
        .flat_map(|one| one.addresses.iter().copied())
        .filter(|address| !defaults.contains(address) && !is_link_local(*address))
        .collect();
    others.sort_unstable();
    others.dedup();
    let (mut v4, mut v6) = (0, 0);
    let ip: Vec<String> = defaults
        .into_iter()
        .chain(others)
        .filter(|address| {
            let count = if address.is_ipv4() { &mut v4 } else { &mut v6 };
            *count += 1;
            *count <= MAX_ADDRESSES
        })
        .map(|address| address.to_string())
        .collect();
    let mut mac: Vec<String> = used.iter().filter_map(|one| one.mac.clone()).collect();
    mac.sort_unstable();
    mac.dedup();
    (ip, mac)
}

const fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::catalogue::{Catalogue, Origin};
    use crate::record::{Record, tests_support};

    /// Every name in the file, with where it is.
    fn all() -> Vec<(String, String)> {
        fn walk(value: &Value, at: &str, out: &mut Vec<(String, String)>) {
            match value {
                Value::String(name) => out.push((at.to_owned(), name.clone())),
                Value::Object(inner) => {
                    for (key, value) in inner {
                        walk(value, &format!("{at}/{key}"), out);
                    }
                }
                _ => {}
            }
        }
        let file: Value =
            serde_json::from_str(include_str!("../../../tags/datasets.json")).unwrap();
        let mut found = Vec::new();
        walk(&file, "", &mut found);
        found
    }

    #[test]
    fn every_name_fits_a_syslog_msgid_and_only_the_agent_s_own_are_reserved() {
        for (at, name) in all() {
            let is_own = at.starts_with("/sources/agent_");
            assert_eq!(check_site_dataset(&name).is_err(), is_own, "{at}: {name}");
            assert!(name.len() <= MAX_DATASET_LEN, "{at}: {name}");
            assert_eq!(name.matches('.').count(), 1, "{at}: {name}");
        }
    }

    #[test]
    fn a_site_s_name_is_held_to_the_same_form() {
        let long = "a".repeat(MAX_DATASET_LEN);
        for good in ["acme.billing", "x", "a-b_c.9", &long] {
            assert_eq!(check_site_dataset(good), Ok(()), "{good}");
        }
        let over = format!("{long}a");
        for bad in [
            "",
            "Acme.x",
            "a b",
            "a\nb",
            "caf\u{e9}",
            "hyperi.log",
            &over,
        ] {
            assert!(check_site_dataset(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_log_a_built_in_definition_names_has_a_dataset() {
        let mut seen = HashSet::new();
        for entry in Catalogue::built_in().unwrap().entries() {
            assert!(matches!(entry.origin, Origin::BuiltIn(_)), "{}", entry.id);
            for log in &entry.definition.logs {
                let to_journal = log.rules.iter().any(|rule| rule.journal);
                let is_read = log.eventlog.is_none();
                let parts = is_read.then_some(log.part.as_str());
                for part in parts.into_iter().chain(to_journal.then_some("journal")) {
                    assert!(service(&entry.id, part).is_some(), "{} {part}", entry.id);
                    seen.insert((entry.id.clone(), part.to_owned()));
                }
            }
        }
        let handled = ["bind", "iis", "postgresql"];
        for (id, parts) in &NAMES.services {
            for part in parts.keys().filter(|_| !handled.contains(&id.as_str())) {
                let known = seen.contains(&(id.clone(), part.clone()));
                assert!(known, "{id} has no log {part}");
            }
        }
    }

    #[test]
    fn a_channel_matches_in_any_case_and_an_unlisted_one_is_other() {
        let cases = [
            ("Security", "windows.security"),
            ("security", "windows.security"),
            ("Microsoft-Windows-Sysmon/Operational", "windows.sysmon"),
            ("ForwardedEvents", "windows.forwardedevents"),
            ("HyperI-Compliance", "windows.hyperi_compliance"),
            ("Acme/Admin", "windows.other"),
            ("", "windows.other"),
        ];
        for (name, want) in cases {
            assert_eq!(channel(name).as_str(), want, "{name}");
        }
    }

    #[test]
    fn a_file_source_has_the_name_of_a_default_file_only_when_every_path_is_one() {
        let cases: [(&[&str], &str); 7] = [
            (&["/var/log/secure"], "linux.auth"),
            (&["/var/log/install.log"], "custom.file"),
            (&["/var/log/audit/audit.log"], "linux.auditd"),
            (&["/var/log/dpkg.log", "/var/log/yum.log"], "linux.packages"),
            (&["/var/log/secure", "/var/log/messages"], "custom.file"),
            (&["/var/log/*.log"], "custom.file"),
            (&["/srv/app.log", "/var/log/secure"], "custom.file"),
        ];
        for (paths, want) in cases {
            let paths: Vec<String> = paths.iter().map(|p| (*p).to_owned()).collect();
            assert_eq!(files(&paths, "linux").as_str(), want, "{paths:?}");
        }
        let pattern = glob::Pattern::new("/var/log/*.log").unwrap();
        assert!(default_files(&pattern, "linux").contains(&"/var/log/auth.log"));
        assert_eq!(default_files(&pattern, "macos"), ["/var/log/install.log"]);
        assert_eq!(default_files(&pattern, "windows"), [""; 0]);
        let secure = ["/var/log/secure".to_owned()];
        assert_eq!(files(&secure, "windows").as_str(), "custom.file");
    }

    #[test]
    fn a_journal_entry_is_named_by_transport_then_facility_then_unit() {
        let nginx = service("nginx", "journal");
        let audit = json!({"_TRANSPORT": "audit", "SYSLOG_FACILITY": "4"});
        let sysmon = |facility: &str| json!({"SYSLOG_FACILITY": facility, "_SYSTEMD_UNIT": "sysmon.service"});
        let cases = [
            (audit, nginx, "linux.auditd"),
            (sysmon("10"), None, "linux.auth"),
            (sysmon("3"), None, "linux.sysmon"),
            (json!({"SYSLOG_FACILITY": "4"}), nginx, "linux.auth"),
            (
                json!({"_SYSTEMD_UNIT": "nginx.service"}),
                nginx,
                "nginx.journal",
            ),
            (json!({"_TRANSPORT": "kernel"}), None, "linux.system"),
            (json!({}), None, "linux.system"),
        ];
        for (event, own, want) in cases {
            assert_eq!(journal(&event, own).as_str(), want, "{event}");
        }
    }

    #[test]
    fn each_setting_adds_its_own_tags_and_both_off_leave_none() {
        let host = json!({"os_version": "24.04", "arch": "x86_64", "ip": ["192.0.2.7"], "mac": ["02:00:00:00:00:01"]});
        let detail: HostDetail = serde_json::from_value(host.clone()).unwrap();
        let (_sender, watched) = watch::channel(Interned::new(detail));
        let routing = json!({"product": "hyperi-agent", "dataset": "linux.auth"});
        let mut both = routing.clone();
        let fields = both.as_object_mut().unwrap();
        fields.extend(host.as_object().unwrap().clone());
        let cases = [
            (true, false, Some(routing)),
            (true, true, Some(both)),
            (false, true, Some(host)),
            (false, false, None),
        ];
        for (routing, detailed, want) in cases {
            let tagging = Tagging {
                routing,
                detail: detailed.then(|| watched.clone()),
            };
            let mut record = tests_support::record("m").tagged(sources().journal_auth);
            record.tags = tagging.of(record.tags);
            let text = serde_json::to_string(&record).unwrap();
            let value: Value = serde_json::from_str(&text).unwrap();
            let written = value.get("_tags").map(|tags| tags["hyperi"].clone());
            assert_eq!(written, want, "{text}");
            let back: Record = serde_json::from_str(&text).unwrap();
            assert_eq!(back, record);
        }
    }

    #[test]
    fn the_default_routes_interfaces_give_the_addresses_and_no_others_do() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let one = |addresses: &str, mac: &str| Interface {
            addresses: addresses.split(' ').map(ip).collect(),
            mac: Some(mac.to_owned()),
        };
        let interfaces = [
            one("172.17.0.1", "02:42:00:00:00:01"),
            one(
                "10.0.0.9 10.0.0.8 10.0.0.7 10.0.0.6 10.0.0.5 169.254.1.1 fe80::1 2001:db8::5",
                "02:00:00:00:00:02",
            ),
        ];
        let (found, macs) = addresses([Some(ip("10.0.0.9")), None], &interfaces);
        let want = "10.0.0.9 10.0.0.5 10.0.0.6 10.0.0.7 2001:db8::5";
        assert_eq!(found.join(" "), want);
        assert_eq!(macs, ["02:00:00:00:00:02"]);
        assert_eq!(addresses([None, None], &interfaces), (vec![], vec![]));
    }

    #[test]
    fn this_machine_has_an_architecture_and_a_version() {
        let detail = HostDetail::read();
        assert_eq!(detail.arch.as_deref(), Some(std::env::consts::ARCH));
        assert_eq!(detail.os_version, crate::platform::os_version());
        assert!(detail.ip.len() <= 2 * MAX_ADDRESSES);
    }
}
