// Project:   hyperi-agent
// File:      crates/agent-core/src/config.rs
// Purpose:   The agent's config file: schema, parsing and validation
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's config file: schema, parsing and validation.
//!
//! The config file, at `--config` or the OS default, with Group Policy, managed preferences and
//! the environment over it. Nothing is read from the working directory. A key the schema does
//! not know is an error, because a misspelt key in a security agent's config is a source or a
//! destination silently left out.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use reqwest::{Certificate, Url};
use scalo::grippo::charset::Charset;
use scalo::grippo::regex::Regex;
use scalo::transport::UdpConfig;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::catalogue::Catalogue;
use crate::checks::{Plan, Shared};
use crate::file_sink::{NdjsonFile, Rotation};
use crate::file_tail::{
    DEFAULT_MAX_WAIT_MS, DateOrder, Encoding, FileTailConfig, Format, Identity, Links,
    MAX_NAMES_BYTES, Multiline, Start,
};
use crate::grpc_sink::GrpcSinkConfig;
use crate::http_sink::{
    Auth, Body, Endpoint, HttpSinkConfig, ProxySetting, TlsSettings, shown_url,
};
use crate::memory::MemoryGate;
use crate::otlp_sink::{HeaderFile, OtlpProtocol, OtlpSinkConfig, StoredCount};
use crate::pipeline::PipelineConfig;
use crate::profiles;
use crate::record::{AgentInfo, Host, Interned, Labels};
use crate::route::{self, ProofLevel, RoutesSection};
use crate::secret::{Readers, SecretFileError, file_text, read_secret_file, read_trusted_file};
use crate::service_metrics::{MOST_URL, loopback_pages};
use crate::spool::{SEGMENT_BYTES, SpoolConfig};
use crate::syslog_sink::SyslogSinkConfig;
use crate::tags::{self, Dataset, Tagging, check_site_dataset};
use crate::unit_journals::UnitJournals;

/// Fewest events a batch may hold.
const MIN_EVENTS: usize = 1;
/// Fewest bytes a batch may hold.
const MIN_BYTES: usize = 1;
/// Shortest delivery attempt, in milliseconds.
const MIN_ATTEMPT_TIMEOUT_MS: u64 = 1;
/// Shortest cap on the wait between attempts, in seconds.
const MIN_BACKOFF_MAX_SECS: u64 = 1;
/// Shortest wait between reads of a file, in milliseconds.
const MIN_POLL_MS: u64 = 10;
/// Shortest wait between metric samples, in seconds.
pub(crate) const MIN_METRICS_INTERVAL_SECS: u64 = 10;

/// Longest wait between metric samples, in seconds, as a counter can wrap twice in more.
const MAX_METRICS_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Shortest wait between two scans of the host's settings, in seconds.
const MIN_CHECKS_INTERVAL_SECS: u64 = 300;
/// Longest wait between two scans, in seconds, as every result is due once a day.
const MAX_CHECKS_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// How long a file that left the glob stays open with nothing new before it is let go.
const RELEASE_IDLE_MS: u64 = 30 * 1000;
/// How long a file in the glob stays open with nothing new before it is closed.
const CLOSE_IDLE_MS: u64 = 5 * 60 * 1000;

/// How many reads of a file `idle_ms` covers.
fn idle_polls(idle_ms: u64, poll_ms: u64) -> u32 {
    u32::try_from(idle_ms / poll_ms.max(MIN_POLL_MS))
        .unwrap_or(u32::MAX)
        .max(1)
}
/// Shortest wait between listings of a file source's paths, in milliseconds.
const MIN_SCAN_MS: u64 = 10;
/// Shortest line cut a file source may ask for, in bytes.
const MIN_LINE_BYTES: usize = 2;
/// Fewest lines a multiline record may hold.
const MIN_MULTILINE_LINES: usize = 1;
/// Most lines a multiline record may hold.
const MAX_MULTILINE_LINES: usize = 100_000;
/// Shortest wait for the next line of a multiline record, in milliseconds.
const MIN_MULTILINE_WAIT_MS: u64 = 10;
/// The syslog message an RFC 5424 receiver should take, which the agent's own start record fits.
const MIN_MESSAGE_BYTES: usize = 2048;

/// The largest message scalo's one-way UDP takes.
const MAX_UDP_MESSAGE_BYTES: usize = 64 << 20;

/// What a one-way UDP datagram holds beside its piece of a message, and its padding.
const UDP_PIECE_HEAD: usize = 47;

/// What Ethernet, IPv6 and UDP add to a datagram, which the rate counts.
const UDP_WIRE_BYTES: u64 = 86;

/// The repair packets each message has beside those the config sets, rounding included.
const UDP_SPARE_PACKETS: u64 = 4;

/// The longest the transport lets repair packets wait, which is twice what `burst_packets` take.
const MAX_UDP_REPAIR_SECS: u64 = 30;
/// Highest syslog facility.
const MAX_FACILITY: u8 = 23;
const MAX_CPU_CAP_PERCENT: u8 = 100;
/// Smallest spool, in MiB: four segments, one of them kept for records read and not yet freed.
const MIN_SPOOL_MB: u64 = 4 * (SEGMENT_BYTES >> 20);
/// Shortest wait between spool syncs, in milliseconds.
const MIN_SPOOL_SYNC_MS: u64 = 10;

/// The whole config file.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// How the agent names itself in records.
    #[serde(default)]
    pub agent: AgentSection,
    /// Cursors, the reject file, the spool, the instance id and, on Linux and macOS, the tap socket live here, an absolute path. Defaults to the platform's state directory, which keeps `last-good-config.yaml`, `last-good-policy.json` and the Windows `agent.log` whatever this says.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Batching and retry tuning.
    #[serde(default)]
    pub pipeline: PipelineSection,
    /// A queue on disk that holds batches while the sink fails, so the sources keep reading.
    #[serde(default)]
    pub spool: SpoolSection,
    /// The agent's own log.
    #[serde(default)]
    pub log: LogSection,
    /// What to read. Left out, the platform detects what this host has.
    #[serde(default)]
    pub sources: Option<Vec<SourceSection>>,
    /// Catalogue services to find and read, beside `sources`. Off unless named.
    #[serde(default)]
    pub discover: DiscoverSection,
    /// What this host collects, by name and in any order: a level (`low`, `medium` or `high`), overlays such as `web` and `dns`, and services such as `nginx`. Every name is in `docs/reference/profiles.md` in the hyperi-agent repo. They add up. The highest level counts, and with none named it starts at `medium`. With `sources` set, a level and a service's Event Log list do nothing. The Linux, Windows and macOS endpoint integrations take the same names.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Overlays and services to turn off, whether `profiles` names them or the agent found them. A name in both lists is left out. It takes no level.
    #[serde(default)]
    pub leave_out: Vec<String>,
    /// The load budget and the masks of the platform's default selection, when `sources` is left out.
    #[serde(default)]
    pub collection: CollectionSection,
    /// Secrets and personal data replaced in each record a source reads, before it is sent.
    #[serde(default)]
    pub scrub: ScrubSection,
    /// Labels each record with the MITRE ATT&CK techniques it is relevant to, under `threat`. A label is not a detection. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub attack_labels: bool,
    /// Rules that run on every source, joined after the source's own `filters`. Each kind of rule runs across both lists, so a `mask` here comes before a source's own `drop`. A `drop` removes a record before it is sent, `mask` rewrites part of a field, `keep` cuts a record to the fields it names, `scrub` sets how secrets are replaced, and `label` adds ATT&CK techniques when `attack_labels` is on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub filters: Vec<FilterSection>,
    /// Leaves out the events the agent's own Windows and macOS selections pick up that are known noise. The Event Log or macOS drops them, so they are never read. A source with a query, channel or predicate of the site's own isn't filtered.
    #[serde(default = "default_true")]
    pub noise_filter: bool,
    /// The ids of noise drops to leave out of `noise_filter`, so their events are collected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub noise_filter_except: Vec<String>,
    /// The live local view, `hyperi-agent tap`.
    #[serde(default)]
    pub tap: TapSection,
    /// What the agent measures about the host, its services and itself, and sends over OTLP, to `metrics.otlp` or over an OTLP sink's connection. Off until `enabled` is true or `otlp` is set.
    #[serde(default)]
    pub metrics: MetricsSection,
    /// Checks of this host's settings, sent as records. Off until `tls-check` in `profiles` or `site` turns one on.
    #[serde(default)]
    pub checks: ChecksSection,
    /// A daily count of the files on this host that hold tokens, on Linux and macOS. Off by default.
    #[serde(default)]
    pub secrets: SecretsSection,
    /// Retired, and refused at load: TLS 1.2 is a sink's `tls.exception`.
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub tls: Option<serde_json::Value>,
    /// Where to send it.
    pub sink: SinkSection,
    /// The service definitions, built in and the site's own, read when the file is loaded.
    #[serde(skip)]
    pub catalogue: Catalogue,
    /// What the config was read from, to start on it again.
    #[serde(skip)]
    pub origin: Origin,
    /// Settings that load but can't do what they say, each naming its key.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

/// What a config was read from, so the agent can keep a copy once it has started on it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Origin {
    /// The file's bytes as the trust check read them, or none with no file.
    pub file: Option<Vec<u8>>,
    /// The Group Policy or managed preferences layer. None where the OS has no such store, or
    /// it could not be read.
    pub policy: Option<serde_json::Value>,
}

/// The file can hold credentials, so only its size is shown.
impl fmt::Debug for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Origin")
            .field("file_bytes", &self.file.as_ref().map(Vec::len))
            .field("has_policy", &self.policy.is_some())
            .finish()
    }
}

/// How the agent names itself in records.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AgentSection {
    /// Stamped on every record. Defaults to the host's machine id, else its name.
    pub id: Option<String>,
    /// Stamped on every record as `tags`, such as a site or a role.
    pub tags: Vec<String>,
    /// Stamped on every record under `fields`.
    pub fields: BTreeMap<String, serde_json::Value>,
    /// Send `_tags.hyperi` with each record: `product`, and `dataset`, the kind of log it is, for a receiver to route on. It is also the syslog MSGID.
    pub routing_tags: bool,
    /// Add the OS version, the architecture, and the addresses and MACs of the interfaces the default routes use to `_tags.hyperi`. They are the machine's the agent runs on, for a forwarded event too.
    pub host_detail: bool,
}

impl Default for AgentSection {
    fn default() -> Self {
        Self {
            id: None,
            tags: Vec::new(),
            fields: BTreeMap::new(),
            routing_tags: true,
            host_detail: false,
        }
    }
}

/// The live local view, `hyperi-agent tap`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TapSection {
    /// Lets an administrator watch records live with `hyperi-agent tap`: root and the agent's own account through a socket in the state folder on Linux and macOS, SYSTEM, Administrators and the agent's account through a local named pipe on Windows. Off, the agent opens neither. A change takes effect at the next restart, not on a config reload.
    pub enabled: bool,
}

impl Default for TapSection {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// What the agent measures about the host and about itself, and sends over OTLP. It measures nothing until `enabled` is true or `otlp` names a collector, and `enabled: false` always turns it off.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsSection {
    /// Turns metrics on or off. Left out, metrics are on when `otlp` is set and off otherwise. True sends them to `otlp` when that is set, else over the OTLP log sink's connection, and true with neither is a config error. False turns them off even with `otlp` set, so a site can switch them off and keep the destination. An OTLP log sink alone sends none.
    pub enabled: Option<bool>,
    /// Seconds between samples of the host, its services and the agent's counts, and between pushes to the collector.
    #[schemars(range(min = MIN_METRICS_INTERVAL_SECS, max = MAX_METRICS_INTERVAL_SECS))]
    pub interval_secs: u64,
    /// The host's CPU, memory, disks, filesystems, network and processes.
    pub host: HostMetricsSection,
    /// The services on this host, such as nginx or IIS.
    pub services: ServiceMetricsSection,
    /// A collector to send metrics to over OTLP, whatever the sink is. Setting it turns metrics on, unless `enabled` is false. It takes the keys of `sink.type: otlp`, `filters` excepted. Left out, `enabled: true` sends metrics over the sink's connection when the sink is OTLP.
    pub otlp: Option<OtlpSection>,
}

impl MetricsSection {
    /// Whether the agent measures and sends metrics: `enabled` when it is set, else whether a
    /// collector is named in `otlp`.
    #[must_use]
    pub const fn is_on(&self) -> bool {
        match self.enabled {
            Some(on) => on,
            None => self.otlp.is_some(),
        }
    }
}

impl Default for MetricsSection {
    fn default() -> Self {
        Self {
            enabled: None,
            interval_secs: 60,
            host: HostMetricsSection::default(),
            services: ServiceMetricsSection::default(),
            otlp: None,
        }
    }
}

/// The most endpoints `metrics.services.scrape` may name.
const MOST_SCRAPED: usize = 20;

/// The most characters of an endpoint's name.
const MOST_NAME: usize = 64;

/// The services on this host, such as nginx or IIS.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceMetricsSection {
    /// Measures the services found on this host each interval: nginx and Apache on Linux from the status page their own config serves, IIS and SQL Server on Windows from their performance counters, and each endpoint in `scrape`. Off by default, and metrics have to be on. macOS has none, so true is a config error there. The agent never changes a service's config, and one that offers no figures is named once in the log.
    pub enabled: bool,
    /// Prometheus endpoints on this host to read, such as those of `haproxy`, etcd or an exporter. At most 20.
    #[schemars(length(max = MOST_SCRAPED))]
    pub scrape: Vec<ScrapeSection>,
}

/// A Prometheus endpoint on this host.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrapeSection {
    /// What its metrics' `service.name` is: lower case letters, digits and hyphens, at most 64. `host`, `agent` and `hyperi-agent` are taken.
    #[schemars(regex(pattern = r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$"), length(max = MOST_NAME))]
    pub name: String,
    /// The page, such as `http://127.0.0.1:8405/metrics`. Only `http://` on `localhost` or a loopback address is read. A user, a password or a `#` fragment is a config error, and so is a path and query over 2,000 characters. The log leaves both out.
    #[schemars(length(max = MOST_URL))]
    pub url: String,
}

/// The host's CPU, memory, disks, filesystems, network and processes.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HostMetricsSection {
    /// Measures the host each interval, with names and attributes from the OpenTelemetry system metric conventions. Off, the agent still counts its records.
    pub enabled: bool,
    /// Reports CPU time for each logical CPU on Linux and Windows, with its number, in place of the host's total. macOS sends the total alone. A host with many CPUs sends that many times the series.
    pub per_cpu: bool,
    /// Reports how long work waited for CPU, memory and I/O, and for interrupts where the kernel has it, from Linux's pressure stall figures. Other systems have none.
    pub pressure: bool,
    /// Which disks are reported.
    pub disks: DiskMetricsSection,
    /// Which filesystems are reported.
    pub filesystems: FilesystemMetricsSection,
    /// Which network interfaces are reported. One with no traffic since the host started never is.
    pub interfaces: InterfaceMetricsSection,
}

impl Default for HostMetricsSection {
    fn default() -> Self {
        Self {
            enabled: true,
            per_cpu: false,
            pressure: false,
            disks: DiskMetricsSection::default(),
            filesystems: FilesystemMetricsSection::default(),
            interfaces: InterfaceMetricsSection::default(),
        }
    }
}

/// Which disks are reported: those that pass both lists, the first 200 by name.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DiskMetricsSection {
    /// Disk name patterns to report, `*` standing for any run of characters and case ignored. Empty reports every whole disk the exclude list leaves. A logical volume, an encrypted volume, a RAID array or a disk image mounted on macOS or Windows is reported only when a pattern here names it, as the disks under it count the same work. A Linux loop device never is.
    pub include: Vec<String>,
    /// Disk name patterns to leave out.
    pub exclude: Vec<String>,
}

/// Filesystem types left out by default.
///
/// They are the kernel's, memory's or a container layer's, or a read-only image, which is always
/// full. A network or FUSE filesystem is another host's or a program's, and can stop answering.
pub const DEFAULT_EXCLUDED_FILESYSTEMS: &[&str] = &[
    "9p",
    "afpfs",
    "afs",
    "autofs",
    "beegfs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "ceph",
    "cgroup2",
    "cifs",
    "configfs",
    "debugfs",
    "devfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "erofs",
    "fuse",
    "fuse.*",
    "fusectl",
    "glusterfs",
    "gpfs",
    "hugetlbfs",
    "iso9660",
    "lustre",
    "macfuse",
    "mqueue",
    "nfs",
    "nfs4",
    "nfsd",
    "nsfs",
    "nullfs",
    "overlay",
    "proc",
    "pstore",
    "ramfs",
    "rpc_pipefs",
    "securityfs",
    "selinuxfs",
    "smb3",
    "smbfs",
    "squashfs",
    "sysfs",
    "tmpfs",
    "tracefs",
    "udf",
    "virtiofs",
    "webdav",
];

/// Mount points that come and go with each container, snap or removable disk, and the parts of
/// a Mac's system volume.
///
/// Their paths hold container ids, user names or volume names, so each would add a series. One
/// list serves every OS, and a pattern for another OS's folder matches nothing.
pub const DEFAULT_EXCLUDED_MOUNTPOINTS: &[&str] = &[
    "/var/lib/kubelet/*",
    "/var/lib/containerd/*",
    "/var/lib/containers/*",
    "/var/lib/docker/*",
    "/run/containers/*",
    "/snap/*",
    "/media/*",
    "/run/media/*",
    "/Volumes/*",
    "/System/Volumes/[!D]*",
    "/Library/Developer/CoreSimulator/*",
];

/// The loopback on Linux, macOS and Windows, and the interfaces Docker, Podman, libvirt and Kubernetes CNIs create and remove with each container or VM, which would otherwise add new series without bound. `anpi*`, `awdl*` and `llw*` are Apple's own links. `veth` takes a digit or hex after it, so Hyper-V's `vEthernet` stays in.
pub const DEFAULT_EXCLUDED_INTERFACES: &[&str] = &[
    "lo",
    "lo0",
    "Loopback*",
    "veth[0-9]*",
    "veth[0-9a-f][0-9a-f][0-9a-f]*",
    "docker*",
    "podman*",
    "vnet*",
    "virbr*",
    "br-*",
    "eni*",
    "cni*",
    "flannel*",
    "cali*",
    "cilium*",
    "lxc*",
    "anpi*",
    "awdl*",
    "llw*",
];

/// Which filesystems are reported: those that pass every list that is set.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemMetricsSection {
    /// Mount point patterns to report, `*` standing for any run of characters. Empty reports every mount point the other lists leave.
    pub include_mountpoints: Vec<String>,
    /// Mount point patterns to leave out. The default is mounts whose paths hold pod ids, user names or volume names: what Kubernetes, containerd, Docker and Podman mount for each container, snap mounts, removable media under `/media`, `/run/media` and `/Volumes`, and on a Mac the simulator images under `/Library/Developer/CoreSimulator` and the parts of the system volume other than its data. Setting it replaces that list.
    pub exclude_mountpoints: Vec<String>,
    /// Filesystem type patterns to report, such as `ext4`, `apfs` or `NTFS`, matched without regard to case. Empty reports every type the other lists leave.
    pub include_types: Vec<String>,
    /// Filesystem type patterns to leave out, matched without regard to case. The default is the kernel, memory and container filesystems, such as tmpfs, overlay, proc and sysfs, the network and FUSE ones, such as nfs, cifs and `fuse.*`, and read-only images, such as squashfs and iso9660. Setting it replaces that list.
    pub exclude_types: Vec<String>,
}

impl Default for FilesystemMetricsSection {
    fn default() -> Self {
        Self {
            include_mountpoints: Vec::new(),
            exclude_mountpoints: DEFAULT_EXCLUDED_MOUNTPOINTS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            include_types: Vec::new(),
            exclude_types: DEFAULT_EXCLUDED_FILESYSTEMS
                .iter()
                .map(|t| (*t).to_owned())
                .collect(),
        }
    }
}

/// Which network interfaces are reported: those that pass both lists and have had traffic since the host started.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InterfaceMetricsSection {
    /// Interface name patterns to report, `*` standing for any run of characters and case ignored. Empty reports every interface the exclude list leaves.
    pub include: Vec<String>,
    /// Interface name patterns to leave out. The default is the loopback on Linux, macOS and Windows, and the interfaces container runtimes and libvirt make: `veth` and hex digits, `docker*`, `podman*`, `vnet*`, `virbr*`, `br-*`, `eni*`, `cni*`, `flannel*`, `cali*`, `cilium*` and `lxc*`, and on a Mac `anpi*`, `awdl*` and `llw*`, which are Apple's own links. Setting it replaces that list.
    pub exclude: Vec<String>,
}

impl Default for InterfaceMetricsSection {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: DEFAULT_EXCLUDED_INTERFACES
                .iter()
                .map(|n| (*n).to_owned())
                .collect(),
        }
    }
}

/// Checks of this host's settings, sent as records. A check reads and compares. It runs nothing.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ChecksSection {
    /// Seconds between scans. Each sends a summary. A check's own record goes at start, once a day and when its result changes. From 300 to 86400.
    #[schemars(range(min = MIN_CHECKS_INTERVAL_SECS, max = MAX_CHECKS_INTERVAL_SECS))]
    pub interval_secs: u64,
    /// What `tls-check` in `profiles` compares the TLS settings of the OS and its services with.
    pub tls: TlsChecksSection,
    /// The site's own checks, each with an `id` that starts with `site.`, a `title`, what to `read` and what to `want`, as in `compliance/schema/checks.schema.json`. A mistake in one stops them all and is reported. The config still loads.
    #[schemars(with = "Vec<serde_json::Map<String, serde_json::Value>>")]
    pub site: serde_json::Value,
}

impl Default for ChecksSection {
    fn default() -> Self {
        Self {
            interval_secs: 3600,
            tls: TlsChecksSection::default(),
            site: serde_json::Value::Array(Vec::new()),
        }
    }
}

impl ChecksSection {
    /// Whether `site` has anything in it, a mistake included.
    #[must_use]
    pub fn has_site_checks(&self) -> bool {
        self.site.as_array().is_none_or(|checks| !checks.is_empty())
    }

    /// What stops a set that is on from being checked, naming its key.
    fn mistakes(&self) -> Vec<String> {
        if !self.tls.enabled && !self.has_site_checks() {
            return Vec::new();
        }
        let shared = match Shared::built_in() {
            Ok(shared) => shared,
            Err(why) => return vec![format!("checks: {why}")],
        };
        let tls = (self.tls.enabled)
            .then(|| Plan::tls(&shared, &self.tls.profile).err())
            .flatten()
            .map(|refusal| ("tls.profile", refusal));
        let site =
            (Plan::site(&shared, &self.site, String::new()).err()).map(|refusal| ("site", refusal));
        (tls.into_iter().chain(site))
            .map(|(key, refusal)| {
                format!("checks.{key}: nothing is checked, as {}", refusal.detail)
            })
            .collect()
    }
}

/// A daily count of the files on this host that hold tokens.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsSection {
    /// Once a day counts the files that hold a token in the homes on this host's disks: a tool's login file, a shell file or a project file such as `.env`. The record has counts by owner, sort of place and rule, and of the homes it skipped or didn't finish, by reason. No token, file name or path is sent. `hyperi-agent secrets list` looks again and prints the paths on the host itself.
    pub scan: bool,
    /// Folders of the site's own to look through beside the homes, such as `/projects`. Each is an absolute path with no `..` in it. `/` and system folders are rejected.
    pub folders: Vec<PathBuf>,
}

/// The TLS settings of the OS and its services, compared with a reporting profile.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TlsChecksSection {
    /// Whether `profiles` names `tls-check`.
    #[serde(skip)]
    pub enabled: bool,
    /// What `tls-check` in `profiles` compares TLS versions, cipher suites, key exchange groups, signature algorithms and certificate keys with: `cnsa2`, `cnsa2-strict` or a whole profile, as in `compliance/schema/profile.schema.json`. It never changes what the agent's own connections accept. A mistake in it stops the TLS checks and is reported. The config still loads.
    #[schemars(with = "ReportingProfileSchema")]
    pub profile: serde_json::Value,
    /// Also asks each running nginx, Apache and PostgreSQL on Linux what it accepts. A test that can't run changes no result. PostgreSQL logs a line for each connection that gets as far as TLS and one for each TLS version it rejects.
    pub live: bool,
}

impl Default for TlsChecksSection {
    fn default() -> Self {
        Self {
            enabled: false,
            profile: "cnsa2".into(),
            live: false,
        }
    }
}

/// The schema of `checks.tls.profile`, which the checks read themselves so that a mistake never stops the config.
#[derive(JsonSchema)]
#[serde(untagged)]
#[expect(dead_code, reason = "read only by schemars")]
enum ReportingProfileSchema {
    /// The name of a built-in profile.
    Named(String),
    /// A profile of the site's own.
    Whole(serde_json::Map<String, serde_json::Value>),
}

/// The agent's own log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LogSection {
    /// The least severe message the agent logs. In the environment `LOG_LEVEL`, or a `RUST_LOG`
    /// that names a level alone, overrides it. A reload applies a change at once, with no restart.
    pub level: LogLevel,
}

/// How severe a message must be to be logged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Failures only.
    Error,
    /// Failures and things that need attention.
    Warn,
    /// Also what the agent is doing.
    #[default]
    Info,
    /// Also the detail used to diagnose a fault.
    Debug,
    /// Everything, dependencies included.
    Trace,
}

impl LogLevel {
    /// The `tracing` filter that lets this level and every more severe one through.
    #[must_use]
    pub const fn filter(self) -> tracing::level_filters::LevelFilter {
        use tracing::level_filters::LevelFilter;
        match self {
            Self::Error => LevelFilter::ERROR,
            Self::Warn => LevelFilter::WARN,
            Self::Info => LevelFilter::INFO,
            Self::Debug => LevelFilter::DEBUG,
            Self::Trace => LevelFilter::TRACE,
        }
    }
}

/// Batching and retry tuning.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineSection {
    /// Records per batch, at most. At least 1.
    #[schemars(range(min = MIN_EVENTS))]
    pub max_events: usize,
    /// Bytes per batch, at most (estimated). At least 1.
    #[schemars(range(min = MIN_BYTES))]
    pub max_bytes: usize,
    /// Milliseconds a batch waits to fill.
    pub max_wait_ms: u64,
    /// Milliseconds one delivery attempt may take. At least 1.
    #[schemars(range(min = MIN_ATTEMPT_TIMEOUT_MS))]
    pub attempt_timeout_ms: u64,
    /// Longest wait between attempts, in seconds. At least 1.
    #[schemars(range(min = MIN_BACKOFF_MAX_SECS))]
    pub backoff_max_secs: u64,
    /// Seconds the sink may keep failing before the agent warns of it, and again each time that long passes while it still fails. The warning goes to the agent's log (on Windows the Application log too) and is sent as a record once the sink is back. 0 turns it off.
    pub sink_failing_secs: u64,
    /// Seconds between heartbeat records. 0 turns them off.
    pub heartbeat_secs: u64,
    /// Opt-in memory ceiling in MiB. Above it the agent stops reading until memory falls back. 0 turns it off.
    pub memory_limit_mb: u64,
    /// Percent of the host's total CPU the Windows service may use, at most, 0 to 100. 0 turns the cap off. Read at service start, so a change needs a restart. The Linux unit sets its own `CPUQuota`.
    #[schemars(range(max = MAX_CPU_CAP_PERCENT))]
    pub cpu_cap_percent: u8,
    /// Lets filter rules use regular expressions, iteration and time functions, which cost
    /// up to 50 microseconds a record against about 1 for a plain comparison.
    pub allow_complex_filters: bool,
}

impl Default for PipelineSection {
    fn default() -> Self {
        let d = PipelineConfig::default();
        Self {
            max_events: d.max_events,
            max_bytes: d.max_bytes,
            max_wait_ms: duration_ms(d.max_wait),
            attempt_timeout_ms: duration_ms(d.attempt_timeout),
            backoff_max_secs: d.backoff_max.as_secs(),
            sink_failing_secs: d.sink_failing_after.as_secs(),
            heartbeat_secs: 300,
            memory_limit_mb: 0,
            cpu_cap_percent: 25,
            allow_complex_filters: false,
        }
    }
}

/// A queue on disk that holds batches while the sink fails, so the sources keep reading. Off, a failing sink stops the sources, and a log rotated away meanwhile loses the lines not yet read.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SpoolSection {
    /// Turns the queue on. It lives in `spool` under `state_dir`, and a healthy sink never writes to it.
    pub enabled: bool,
    /// Most MiB the queue's files take on disk. At least 64.
    #[schemars(range(min = MIN_SPOOL_MB))]
    pub max_mb: u64,
    /// Milliseconds between syncs of the queue to disk. A queued batch's position in its log is stored once a sync covers it, so a power cut loses none of it. At least 10.
    #[schemars(range(min = MIN_SPOOL_SYNC_MS))]
    pub sync_interval_ms: u64,
    /// What a full queue does. `block` stops the sources until the sink takes some of it, and drops nothing.
    pub when_full: WhenFullSection,
}

impl Default for SpoolSection {
    fn default() -> Self {
        Self {
            enabled: false,
            max_mb: 1024,
            sync_interval_ms: 500,
            when_full: WhenFullSection::Block,
        }
    }
}

/// What a full spool does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WhenFullSection {
    /// The sources stop until the sink takes some of the queue. Nothing is dropped.
    #[default]
    Block,
}

/// One source.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceSection {
    /// Tail files.
    File(FileSection),
    /// Windows Event Log channels.
    WindowsEventLog(WindowsEventLogSection),
    /// The systemd journal.
    Journald(JournaldSection),
    /// One stream of the macOS endpoint integration's spool.
    HyperiAudit(HyperiAuditSection),
    /// The macOS unified log.
    UnifiedLog(UnifiedLogSection),
}

impl SourceSection {
    /// The configured name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::File(s) => &s.name,
            Self::WindowsEventLog(s) => &s.name,
            Self::Journald(s) => &s.name,
            Self::HyperiAudit(s) => &s.name,
            Self::UnifiedLog(s) => &s.name,
        }
    }

    /// Renames the source.
    pub fn set_name(&mut self, name: String) {
        match self {
            Self::File(s) => s.name = name,
            Self::WindowsEventLog(s) => s.name = name,
            Self::Journald(s) => s.name = name,
            Self::HyperiAudit(s) => s.name = name,
            Self::UnifiedLog(s) => s.name = name,
        }
    }

    /// The source's filter rules.
    #[must_use]
    pub fn filters(&self) -> &[FilterSection] {
        match self {
            Self::File(s) => &s.filters,
            Self::WindowsEventLog(s) => &s.filters,
            Self::Journald(s) => &s.filters,
            Self::HyperiAudit(s) => &s.filters,
            Self::UnifiedLog(s) => &s.filters,
        }
    }

    /// Replaces the source's filter rules.
    pub fn set_filters(&mut self, filters: Vec<FilterSection>) {
        match self {
            Self::File(s) => s.filters = filters,
            Self::WindowsEventLog(s) => s.filters = filters,
            Self::Journald(s) => s.filters = filters,
            Self::HyperiAudit(s) => s.filters = filters,
            Self::UnifiedLog(s) => s.filters = filters,
        }
    }

    /// Names the dataset of a file or journal source. The others read many kinds, and name each
    /// record's.
    pub fn set_dataset(&mut self, dataset: Interned<Dataset>) {
        match self {
            Self::File(s) => s.dataset = Some(dataset.as_str().to_owned()),
            Self::Journald(s) => s.dataset = Some(dataset),
            Self::WindowsEventLog(_) | Self::HyperiAudit(_) | Self::UnifiedLog(_) => {}
        }
    }

    /// Whether it is a journal whose dataset is known.
    pub(crate) const fn is_named_journal(&self) -> bool {
        matches!(self, Self::Journald(journal) if journal.dataset.is_some())
    }

    /// The `type` value, as written in the file.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::WindowsEventLog(_) => "windows_event_log",
            Self::Journald(_) => "journald",
            Self::HyperiAudit(_) => "hyperi_audit",
            Self::UnifiedLog(_) => "unified_log",
        }
    }

    /// The OS this type needs, where it needs one.
    #[must_use]
    pub const fn needs_os(&self) -> Option<&'static str> {
        match self {
            Self::File(_) => None,
            Self::WindowsEventLog(_) => Some("windows"),
            Self::Journald(_) => Some("linux"),
            Self::HyperiAudit(_) | Self::UnifiedLog(_) => Some("macos"),
        }
    }
}

/// Catalogue services to find and read.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoverSection {
    /// `none`, `all`, or a list of catalogue ids.
    pub services: ServiceSelection,
    /// The ids to leave out of discovery, whatever turns them on. `metrics.services` leaves them out too. A Windows service's Event Log list stays on: `leave_out` turns off both.
    pub exclude: Vec<String>,
    /// With `all` or a service from `profiles`: also read the container logs the service's definition names, such as Docker's containers or Traefik's pods. A service that `services` names is read whole either way. On Linux it also adds the container to auditd's records where the agent can tell which it was.
    pub containers: bool,
    /// Seconds between looks for services installed, changed or removed since the last. At least 10.
    #[schemars(range(min = 10))]
    pub rescan_secs: u64,
    /// Per service: the config file, log paths, filter rules or rule profile that replace what
    /// discovery or the definition gives.
    pub overrides: BTreeMap<String, ServiceOverride>,
    /// Service definition files, absolute paths or globs, read beside `services.d/*.yaml` in
    /// the config's folder. Each is held to the config's trust check.
    pub definitions: Vec<String>,
    /// The ids `profiles` turns on, beside `services`.
    #[serde(skip)]
    pub by_profile: BTreeSet<String>,
    /// The ids `leave_out` turns off, whatever turns them on.
    #[serde(skip)]
    pub left_out: BTreeSet<String>,
}

impl Default for DiscoverSection {
    fn default() -> Self {
        Self {
            services: ServiceSelection::default(),
            exclude: Vec::new(),
            containers: false,
            rescan_secs: 300,
            overrides: BTreeMap::new(),
            definitions: Vec::new(),
            by_profile: BTreeSet::new(),
            left_out: BTreeSet::new(),
        }
    }
}

impl DiscoverSection {
    /// Whether discovery looks for `id`.
    #[must_use]
    pub fn selects(&self, id: &str) -> bool {
        let is_named = match &self.services {
            ServiceSelection::Keyword(SelectionKeyword::None) => false,
            ServiceSelection::Keyword(SelectionKeyword::All) => true,
            ServiceSelection::List(ids) => ids.iter().any(|i| i == id),
        };
        let is_left_out = self.left_out.contains(id) || self.exclude.iter().any(|e| e == id);
        (is_named || self.by_profile.contains(id)) && !is_left_out
    }

    /// Whether `services` names `id` itself, as opposed to `all`.
    #[must_use]
    pub fn lists(&self, id: &str) -> bool {
        matches!(&self.services, ServiceSelection::List(ids) if ids.iter().any(|i| i == id))
    }

    /// Whether the logs `id` has inside containers and pods are read.
    #[must_use]
    pub fn reads_containers_of(&self, id: &str) -> bool {
        self.containers || self.lists(id)
    }

    /// Whether any service is selected.
    #[must_use]
    pub fn is_on(&self) -> bool {
        let is_named = match &self.services {
            ServiceSelection::Keyword(SelectionKeyword::None) => false,
            ServiceSelection::Keyword(SelectionKeyword::All) => true,
            ServiceSelection::List(ids) => ids.iter().any(|id| self.selects(id)),
        };
        is_named || self.by_profile.iter().any(|id| self.selects(id))
    }
}

/// The load budget and the credential masks of the platform's default selection.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CollectionSection {
    /// The config's `profiles`.
    #[serde(skip)]
    profiles: Vec<String>,
    /// The config's `leave_out`.
    #[serde(skip)]
    leave_out: Vec<String>,
    /// A load budget that steps the level down and back up on Linux and Windows while `profiles` names none. Off unless set.
    pub budget: BudgetSection,
    /// `true` turns off the default selection's own credential masks. On Windows they cover passwords and tokens in process command lines (Security 4688, Sysmon 1), PowerShell script blocks and pipeline output (4104, 4103) and Windows PowerShell's 400, 403, 600 and 800, in the event's fields and its message text alike. On a Mac without the macOS endpoint integration they cover the arguments of a denied `sudo` for a tool that takes a password. The masks run whatever `scrub.mode` says, and `scrub` goes on as it is set.
    pub keep_credentials: bool,
    /// The level the budget stepped to, which detection uses in place of the one it starts at.
    #[serde(skip)]
    stepped: Option<Level>,
}

/// The load budget of the default selection.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetSection {
    /// Events per second the default selection may send, over 5 minutes. Over it for 10 minutes, the level steps down one, never below `low`. It steps back up after an hour under half of it, never above `medium`. A level `profiles` names never steps, nor does one on macOS. The heartbeat reports the volume either way. At least 1. Left out, nothing steps.
    #[schemars(range(min = 1))]
    pub eps: Option<u64>,
}

impl CollectionSection {
    /// The section with the config's `profiles` and `leave_out`.
    #[must_use]
    pub fn naming(self, profiles: &[String], leave_out: &[String]) -> Self {
        Self {
            profiles: profiles.to_vec(),
            leave_out: leave_out.to_vec(),
            ..self
        }
    }

    /// This section with `level` in force, as the budget stepped it.
    #[must_use]
    pub fn at(&self, level: Level) -> Self {
        Self {
            stepped: Some(level),
            ..self.clone()
        }
    }

    /// The level detection collects at.
    #[must_use]
    pub fn current(&self) -> Level {
        let start = self.named_level().unwrap_or(Level::START);
        self.stepped.unwrap_or(start)
    }

    /// Why detection collects at [`Self::current`], for the logs and `validate --explain`.
    #[must_use]
    pub fn why(&self) -> &'static str {
        match (self.stepped, self.named_level()) {
            (Some(_), _) => "stepped by collection.budget",
            (None, None) => "profiles names no level",
            (None, Some(_)) => "named in profiles",
        }
    }

    /// The highest level `profiles` names.
    #[must_use]
    pub fn named_level(&self) -> Option<Level> {
        self.profiles
            .iter()
            .filter_map(|n| profiles::level(n))
            .max()
    }

    /// The services and overlays in force on `os`, each with why: the ones named, and the ones
    /// `detected`, less those left out.
    #[must_use]
    pub fn in_force(
        &self,
        os: &str,
        detected: &BTreeMap<&'static str, &'static str>,
    ) -> BTreeMap<&'static str, String> {
        let mut on: BTreeMap<&'static str, String> = detected
            .iter()
            .map(|(&id, &why)| (id, why.to_owned()))
            .collect();
        on.extend(self.named(os));
        let left_out = self.left_out(os);
        on.retain(|id, _| !left_out.contains(id));
        on
    }

    /// What `profiles` turns on under `os`, each with the name that did.
    fn named(&self, os: &str) -> impl Iterator<Item = (&'static str, String)> {
        // Sorted, so that of two names for one service the same one is told in any order.
        let names: BTreeSet<&String> = self.profiles.iter().collect();
        names.into_iter().flat_map(move |name| {
            let found = profiles::stands_for(name, os).into_iter();
            found.map(move |id| (id, format!("`{name}` in profiles")))
        })
    }

    /// The services and overlays `leave_out` turns off under `os`.
    fn left_out(&self, os: &str) -> BTreeSet<&'static str> {
        let names = self.leave_out.iter();
        names
            .flat_map(|name| profiles::stands_for(name, os))
            .collect()
    }

    /// The names in `profiles` the agent has nothing for under `os`, where the default selection
    /// has something for each of `selected`.
    #[must_use]
    pub fn idle(&self, os: &str, selected: &[&str]) -> Vec<&str> {
        let does_something = |id: &str| {
            id == profiles::TLS_CHECK
                || selected.contains(&id)
                || !profiles::catalogue(id, os).is_empty()
        };
        let names: BTreeSet<&str> = self.profiles.iter().map(String::as_str).collect();
        let idle = names.into_iter().filter(|name| {
            let mut found = profiles::stands_for(name, os).into_iter();
            profiles::level(name).is_none() && !found.any(does_something)
        });
        idle.collect()
    }

    /// The first name that can't be used, as its key and what is wrong with it.
    fn fault(&self) -> Option<(String, String)> {
        for (key, names) in [("profiles", &self.profiles), ("leave_out", &self.leave_out)] {
            for (i, name) in names.iter().enumerate() {
                let why = if !profiles::is_known(name) {
                    "is no level, overlay or service: docs/reference/profiles.md lists them"
                } else if key == "leave_out" && profiles::level(name).is_some() {
                    "is a level: take the higher one out of `profiles` instead"
                } else {
                    continue;
                };
                return Some((format!("{key}[{i}]"), format!("`{name}` {why}")));
            }
        }
        None
    }
}

/// A collection level. Each holds every rule of the level below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The fewest events.
    Low,
    /// The default.
    Medium,
    /// The most events.
    High,
}

impl Level {
    /// Where collection starts with no level named, and the highest the budget steps to.
    pub const START: Self = Self::Medium;

    /// The level below, if any.
    #[must_use]
    pub const fn lower(self) -> Option<Self> {
        match self {
            Self::Low => None,
            Self::Medium => Some(Self::Low),
            Self::High => Some(Self::Medium),
        }
    }

    /// The level above, if any.
    #[must_use]
    pub const fn higher(self) -> Option<Self> {
        match self {
            Self::Low => Some(Self::Medium),
            Self::Medium => Some(Self::High),
            Self::High => None,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Which catalogue services discovery looks for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(
    untagged,
    expecting = "`discover.services`: `none`, `all` or a list of service ids"
)]
pub enum ServiceSelection {
    /// `none` or `all`.
    Keyword(SelectionKeyword),
    /// These ids, where found.
    List(Vec<String>),
}

impl Default for ServiceSelection {
    fn default() -> Self {
        Self::Keyword(SelectionKeyword::None)
    }
}

/// `none` or `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelectionKeyword {
    /// No services.
    None,
    /// Every catalogue service on this host.
    All,
}

/// Fixed places for one service, used instead of what discovery reads.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceOverride {
    /// The service's config file, in place of the one its registration names. An absolute path.
    /// Every installed copy is read from it, unless `paths` is set, and a log two copies share is read once.
    pub config: Option<PathBuf>,
    /// Log globs, in place of the ones its config names.
    pub paths: Vec<String>,
    /// Filter rules for every source the service has, in place of its definition's. `[]`
    /// turns the definition's rules off.
    pub filters: Option<Vec<FilterSection>>,
    /// What kind of log it is, sent as `_tags.hyperi.dataset` for a receiver to route on. Up to 32
    /// lower case letters, digits, `.`, `_` and `-`, not starting `hyperi.`. Left out, each log
    /// has the name its definition gives it, and `paths` the one a file source of them has. An
    /// Event Log record has its channel's name whatever this says.
    pub dataset: Option<String>,
    /// The named set of filter rules the service's definition offers, in place of its default
    /// one. `filters` replaces it too, and wins.
    pub profile: Option<String>,
}

/// Where a stream with no stored cursor starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartSection {
    /// At its current end.
    #[default]
    Now,
    /// At its first event.
    Oldest,
}

/// A file source.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSection {
    /// Unique among sources.
    pub name: String,
    /// Glob patterns.
    pub paths: Vec<String>,
    /// Regular expressions. When any are given, only a line that matches one is kept.
    #[serde(default)]
    pub include: Vec<String>,
    /// Regular expressions. A line that matches any is dropped.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Where a file found at the first listing, with no stored position, starts. A file
    /// that appears later is read from its first byte.
    #[serde(default)]
    pub start: StartSection,
    /// Milliseconds between reads of the files already found. At least 10.
    #[serde(default = "default_poll_ms")]
    #[schemars(range(min = MIN_POLL_MS))]
    pub poll_ms: u64,
    /// Milliseconds between listings of `paths` for new files. At least 10 and `poll_ms`.
    #[serde(default = "default_scan_ms")]
    #[schemars(range(min = MIN_SCAN_MS))]
    pub scan_ms: u64,
    /// Longer lines are cut to this many bytes. At least 2.
    #[serde(default = "default_max_line_bytes")]
    #[schemars(range(min = MIN_LINE_BYTES))]
    pub max_line_bytes: usize,
    /// The most events this source sends in a second, from 1. Past it the source stops reading
    /// until the next is due, and none is dropped. Left out, there is no cap.
    #[serde(default)]
    pub max_events_per_sec: Option<NonZeroU32>,
    /// Read through symbolic links and junctions, and files with more than one hard link. Off, a
    /// link below the fixed part of a pattern, or as the file, is skipped. A link on the fixed
    /// part is followed only when root or the agent's account owns it, or on Windows SYSTEM,
    /// Administrators, `TrustedInstaller` or the agent's account, and a hard-linked file is
    /// skipped, so a user who can write a log directory cannot point the agent at a file only the
    /// service account can read.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// A file with no stored position, unmodified for this many seconds, is not read until it is
    /// written again. Under `start: now` one found so at the first listing is then read from
    /// where it ended, else from its first byte.
    #[serde(default)]
    pub ignore_older_secs: Option<u64>,
    /// The stored position of a file missing for this many seconds is dropped.
    #[serde(default = "default_clean_removed_secs")]
    pub clean_removed_secs: u64,
    /// How file contents are decoded.
    #[serde(default)]
    pub encoding: EncodingSection,
    /// How a file is told apart from others across renames.
    #[serde(default)]
    pub identity: IdentitySection,
    /// Joins lines into records, for stack traces and other entries that span lines. Left
    /// out, every line is a record.
    #[serde(default)]
    pub multiline: Option<MultilineSection>,
    /// How a record is split into fields. `plain` (the default) leaves the line as the
    /// message. `w3c` reads the `#Fields:` lines of IIS style logs. `csv` splits RFC 4180
    /// lines. Those two add `event.fields` and keep the line as `event.message`. `cri` and
    /// `docker-json` unwrap container logs, and join the pieces of a long line first.
    /// `windows-dns-debug` reads a Windows DNS Server debug log, one record per `PACKET`
    /// line. Its times are read in the time zone of the host the agent runs on.
    #[serde(default)]
    pub format: FormatSection,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run after `format` has split the fields.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
    /// What kind of log it is, sent as `_tags.hyperi.dataset` for a receiver to route on. Up to 32
    /// lower case letters, digits, `.`, `_` and `-`, not starting `hyperi.`. Left out, it is
    /// `custom.file`, or the name of a log the agent reads by default when `paths` is that file.
    #[serde(default)]
    pub dataset: Option<String>,
    /// Accounts one of which must own each file, set by discovery when a config the service's
    /// own account owns names the files. Never read from a file.
    #[serde(skip)]
    pub owners: Vec<String>,
}

/// Lines joined into one record. A line matching `start` begins a record, and the lines after
/// it that do not match join it.
///
/// A record is cut to the source's `max_line_bytes`, with `truncated` set. One held in memory
/// keeps the stored position at its first line, so a restart sends it whole.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MultilineSection {
    /// A regular expression. A line that matches begins a record.
    pub start: String,
    /// Most lines in one record, from 1 to 100000. The record is sent at that many and the
    /// next line begins another.
    #[serde(default = "default_multiline_lines")]
    #[schemars(range(min = MIN_MULTILINE_LINES, max = MAX_MULTILINE_LINES))]
    pub max_lines: usize,
    /// Milliseconds with no further line after which the record is sent. At least 10.
    #[serde(default = "default_multiline_wait_ms")]
    #[schemars(range(min = MIN_MULTILINE_WAIT_MS))]
    pub max_wait_ms: u64,
}

/// How a file's records are split into fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormatSection {
    /// No fields: the line is the message.
    #[default]
    Plain,
    /// W3C extended log format: `#Fields:` names the fields, wherever one appears, and the
    /// other `#` lines are skipped. A `-` value is empty.
    W3c,
    /// RFC 4180 lines.
    Csv(CsvSection),
    /// Kubernetes CRI log lines, from containerd and CRI-O: the text is `event.message`, `time`
    /// and `stream` are fields, and a file under `pods/<namespace>_<pod>_<uid>/<container>/`
    /// adds `namespace`, `pod`, `pod_uid`, `container` and `restart`.
    Cri,
    /// Docker json-file lines: `log` is `event.message`, and `time` and `stream` are fields. A
    /// file under `containers/<id>/` adds `container_id`, and its `config.v2.json` the
    /// `container` and `image`.
    #[serde(rename = "docker-json")]
    DockerJson,
    /// Windows DNS Server debug log (`dns.log`): each `PACKET` line is a record, with ECS
    /// fields under `event` (`dns.question.name`, `dns.question.type`, `dns.response_code`,
    /// `dns.type`, `dns.id`, `dns.op_code`, `dns.header_flags`, `dns.thread_id`,
    /// `dns.packet_id`, `network.transport`, `network.direction`) and the remote peer as
    /// `source.ip` on a received packet or `destination.ip` on a sent one. The record's time
    /// is the line's, host-local. A line that is not a `PACKET` line is dropped, and one that
    /// is but does not parse keeps its message with `event.parse_error`.
    #[serde(rename = "windows-dns-debug")]
    WindowsDnsDebug(DnsDebugSection),
}

impl FormatSection {
    /// Whether a container runtime writes it, for its containers.
    #[must_use]
    pub const fn is_container(&self) -> bool {
        matches!(self, Self::Cri | Self::DockerJson)
    }
}

/// Windows DNS Server debug log settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsDebugSection {
    /// The order of day, month and year in the date the server writes, which is the short date
    /// format of the host (`sShortDate`). Read it wrong and a day of 12 or less is read as the
    /// other of month and day, with no error. A day over 12 in the month place is an error.
    #[serde(default)]
    pub date_order: DateOrderSection,
}

/// The order of day, month and year in a date.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DateOrderSection {
    /// Month, day, year: `4/11/2026` is 11 April.
    #[default]
    Mdy,
    /// Day, month, year: `11/04/2026` and `11.04.2026` are 11 April.
    Dmy,
    /// Year, month, day: `2026-04-11` is 11 April.
    Ymd,
}

/// CSV settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CsvSection {
    /// The first line of each file holds the field names. With `false`, `columns` names them.
    #[serde(default = "default_true")]
    pub header: bool,
    /// The field names, in place of a header line. Needed when `header` is `false`, and not
    /// allowed when it is `true`.
    #[serde(default)]
    pub columns: Vec<String>,
}

/// File text encodings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EncodingSection {
    /// From the byte order mark, else UTF-16 when a NUL sits beside nearly every character, else UTF-8.
    #[default]
    Auto,
    /// UTF-8.
    #[serde(rename = "utf-8")]
    Utf8,
    /// UTF-16, little-endian.
    #[serde(rename = "utf-16le")]
    Utf16Le,
    /// UTF-16, big-endian.
    #[serde(rename = "utf-16be")]
    Utf16Be,
    /// Thai.
    #[serde(rename = "windows-874")]
    Windows874,
    /// Central European.
    #[serde(rename = "windows-1250")]
    Windows1250,
    /// Cyrillic.
    #[serde(rename = "windows-1251")]
    Windows1251,
    /// Western European. It reads ISO-8859-1 files too, though that name isn't accepted.
    #[serde(rename = "windows-1252")]
    Windows1252,
    /// Greek.
    #[serde(rename = "windows-1253")]
    Windows1253,
    /// Turkish.
    #[serde(rename = "windows-1254")]
    Windows1254,
    /// Hebrew.
    #[serde(rename = "windows-1255")]
    Windows1255,
    /// Arabic.
    #[serde(rename = "windows-1256")]
    Windows1256,
    /// Baltic.
    #[serde(rename = "windows-1257")]
    Windows1257,
    /// Vietnamese.
    #[serde(rename = "windows-1258")]
    Windows1258,
    /// Japanese, Windows code page 932.
    #[serde(rename = "shift_jis")]
    ShiftJis,
    /// Japanese, EUC.
    #[serde(rename = "euc-jp")]
    EucJp,
    /// Korean, Windows code page 949.
    #[serde(rename = "euc-kr")]
    EucKr,
    /// Simplified Chinese, Windows code page 936.
    #[serde(rename = "gbk")]
    Gbk,
    /// Simplified Chinese, GB 18030.
    #[serde(rename = "gb18030")]
    Gb18030,
    /// Traditional Chinese, Windows code page 950.
    #[serde(rename = "big5")]
    Big5,
    /// Russian, KOI8-R.
    #[serde(rename = "koi8-r")]
    Koi8R,
}

impl EncodingSection {
    /// The WHATWG Encoding Standard label of a code page, `None` for the Unicode encodings.
    const fn code_page(self) -> Option<&'static str> {
        Some(match self {
            Self::Auto | Self::Utf8 | Self::Utf16Le | Self::Utf16Be => return None,
            Self::Windows874 => "windows-874",
            Self::Windows1250 => "windows-1250",
            Self::Windows1251 => "windows-1251",
            Self::Windows1252 => "windows-1252",
            Self::Windows1253 => "windows-1253",
            Self::Windows1254 => "windows-1254",
            Self::Windows1255 => "windows-1255",
            Self::Windows1256 => "windows-1256",
            Self::Windows1257 => "windows-1257",
            Self::Windows1258 => "windows-1258",
            Self::ShiftJis => "shift_jis",
            Self::EucJp => "euc-jp",
            Self::EucKr => "euc-kr",
            Self::Gbk => "gbk",
            Self::Gb18030 => "gb18030",
            Self::Big5 => "big5",
            Self::Koi8R => "koi8-r",
        })
    }
}

/// File identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySection {
    /// `fingerprint` on Windows and network file systems, `native` elsewhere.
    #[default]
    Auto,
    /// Device and inode, or volume and file index.
    Native,
    /// A hash of the first 1024 bytes.
    Fingerprint,
}

/// One filter rule, in [CEL](https://cel.dev/overview/cel-overview), read against the record as it stands where the rule runs, such as
/// `event.level == "debug"` or `source.name == "dns" && event.dns.question.type == "PTR"`.
///
/// Label rules read the record as its source emits it. Mask rules run next, in order, each on the
/// record the one before left. Then drop rules run in order, and the first that matches drops the record. Keep and scrub rules each read a record
/// that is sent as it was before any keep rule cut it. The first scrub rule that matches says how
/// it is scrubbed. A rule that fails on a record lets it through unchanged.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend(
    "if" = is_a_label_rule(),
    "then" = serde_json::json!({
        "properties": {
            "techniques": {"minItems": 1},
            "field": {"type": "null"},
            "pattern": {"type": "null"},
            "replace": {"type": "null"},
            "mode": {"type": "null"},
            "fields": {"maxItems": 0}
        },
        "required": ["techniques"]
    }),
    "else" = serde_json::json!({"properties": {"techniques": {"maxItems": 0}}})
))]
pub struct FilterSection {
    /// The CEL expression. The [CEL language definition](https://github.com/cel-expr/cel-spec/blob/master/doc/langdef.md)
    /// lists its operators and functions.
    pub expression: String,
    /// What a match does.
    #[serde(default)]
    pub action: FilterActionSection,
    /// With `mask`: the field to rewrite, a dotted path under `event`, such as
    /// `event.event_data.CommandLine`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// With `mask`: a regular expression, each match of which in the field is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// With `mask`: what replaces each match, with `$1` for a group. `***` when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
    /// With `keep`: the fields the record keeps, dotted paths under `event`. Any other field
    /// under `event` is removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// With `scrub`: `enforce`, the default, `observe` or `off`, in place of `scrub.mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ScrubModeSection>,
    /// With `label`: technique ids, such as `T1548` or `T1053.003`. One that MITRE replaced is
    /// sent as its replacement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16), inner(regex(pattern = r"^T[0-9]{4}(\.[0-9]{3})?$")))]
    pub techniques: Vec<String>,
    /// With `mask`: also mask the passwords `net use` and `net user` take, with the scrub's
    /// rules for them. Only the Windows credential masks set it.
    #[serde(skip)]
    pub net_passwords: bool,
}

/// What a `label` rule is, for the schema.
fn is_a_label_rule() -> serde_json::Value {
    serde_json::json!({"properties": {"action": {"const": "label"}}, "required": ["action"]})
}

/// A list no sink takes, for the schema.
pub(crate) fn holds_a_label_rule() -> serde_json::Value {
    serde_json::json!({"contains": is_a_label_rule()})
}

impl FilterSection {
    /// A drop rule.
    #[must_use]
    pub fn drop(expression: impl Into<String>) -> Self {
        Self {
            expression: expression.into(),
            action: FilterActionSection::Drop,
            field: None,
            pattern: None,
            replace: None,
            fields: Vec::new(),
            mode: None,
            techniques: Vec::new(),
            net_passwords: false,
        }
    }
}

/// What a matching filter rule does.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FilterActionSection {
    /// The record is not sent, and its position is stored as if it had been.
    #[default]
    Drop,
    /// Each match of `pattern` in `field` is replaced, and the record goes on.
    Mask,
    /// The record keeps only `fields` under `event`, and goes on.
    Keep,
    /// The record is scrubbed in `mode`, and goes on.
    Scrub,
    /// The record gets the ATT&CK `techniques` under `threat`, and goes on. On a source or the
    /// top-level `filters`, never on a sink, and only with `attack_labels` on.
    Label,
}

/// Field paths the shipped `scrub.except_fields` leaves alone: the logon ids, GUIDs and SIDs
/// of Windows events, and Sysmon's process GUIDs and file hashes.
pub const DEFAULT_SCRUB_EXCEPTIONS: &[&str] = &[
    "event.system.user_id",
    "event.system.provider_guid",
    "event.system.activity_id",
    "event.system.related_activity_id",
    "event.event_data.SubjectUserSid",
    "event.event_data.TargetUserSid",
    "event.event_data.SubjectLogonId",
    "event.event_data.TargetLogonId",
    "event.event_data.TargetLinkedLogonId",
    "event.event_data.LogonId",
    "event.event_data.LogonGuid",
    "event.event_data.TargetLogonGuid",
    "event.event_data.ProcessGuid",
    "event.event_data.ParentProcessGuid",
    "event.event_data.SourceProcessGuid",
    "event.event_data.TargetProcessGuid",
    "event.event_data.SourceProcessGUID",
    "event.event_data.TargetProcessGUID",
    "event.event_data.Hashes",
    "event.event_data.Hash",
    "event.event_data.ElevatedToken",
    "event.event_data.PasswordProperties",
    "event.event_data.TerminalSessionId",
    "event.user_data.EventXML.SessionID",
];

/// Secrets and personal data replaced in each record a source reads, by grippo's scrubber.
///
/// It runs at each source, after the source's filter rules, unless one of its `scrub` rules
/// matches the record and says otherwise.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ScrubSection {
    /// What a scrub does to a record no `scrub` rule matches.
    pub mode: ScrubModeSection,
    /// Finds credentials: by gitleaks' rules and grippo's own, under a field name such as `db_password` or `x-api-key`, and after a credential key in free text such as `password=` or `Authorization:`.
    pub secrets: bool,
    /// Finds personal data, each confirmed by its own check: card numbers, IBANs, email addresses, and Australian ABN, ACN, TFN and Medicare numbers.
    pub pii: bool,
    /// What replaces what is found.
    pub redaction: RedactionSection,
    /// With `redaction: hash`: an absolute path to a file holding the key, at least 16 bytes, read at load under the trust check, so every host given the file writes the same token for the same value. Left out, each install generates its own key into `scrub-hash-key` under `state_dir`.
    pub hash_key_file: Option<PathBuf>,
    /// Field paths never scrubbed, dotted under `event`, exact or ending `.*` for every field below. What would have been found there is still counted. The default is the Windows logon ids, GUIDs and SIDs, Sysmon's process GUIDs and hashes, and the session numbers and flags whose names sound secret, such as `ElevatedToken`. Setting it replaces that list.
    pub except_fields: Vec<String>,
    /// Values a scrub leaves alone, each counted as allowlisted. An entry with no `rules` covers every secret rule and personal data check.
    pub allow_values: Vec<AllowValuesSection>,
    /// Rules never run, by id: a gitleaks or grippo rule such as `generic-api-key`, a personal data check such as `email` or `credit-card`, or `credential-field` for credential field names and the credential pairs in free text.
    pub exclude_rules: Vec<String>,
    /// The key `hash_key_file` holds, read at load.
    #[serde(skip)]
    pub(crate) hash_key: Option<crate::scrub::Key>,
}

impl Default for ScrubSection {
    fn default() -> Self {
        Self {
            mode: ScrubModeSection::Enforce,
            secrets: true,
            pii: true,
            redaction: RedactionSection::Mask,
            hash_key_file: None,
            except_fields: DEFAULT_SCRUB_EXCEPTIONS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            allow_values: Vec::new(),
            exclude_rules: Vec::new(),
            hash_key: None,
        }
    }
}

/// What a scrub does.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ScrubModeSection {
    /// What is found is replaced with a token.
    #[default]
    Enforce,
    /// What is found is counted, and the record is sent as it is.
    Observe,
    /// Nothing is looked for.
    Off,
}

/// What replaces a secret or piece of personal data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedactionSection {
    /// `[<RULE>_REDACTED]`, such as `[EMAIL_REDACTED]`.
    #[default]
    Mask,
    /// `[<RULE>_<32 hex>]`, from a keyed HMAC-SHA384 of the value, so one value gives one token wherever the key is the same.
    Hash,
}

/// Values left alone: those a regex matches or a stopword is in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AllowValuesSection {
    /// Regular expressions in RE2 syntax, as gitleaks writes them, tested against the value a rule or check found.
    pub regexes: Vec<String>,
    /// Words that leave a value alone when it holds one, in any case.
    pub stopwords: Vec<String>,
    /// The gitleaks and grippo rules and personal data checks these apply to, by id. Empty applies them to all of them.
    pub rules: Vec<String>,
}

/// A Windows Event Log source. Parsed on every OS so a config is checked the same way
/// everywhere, built only on Windows.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowsEventLogSection {
    /// Unique among sources.
    pub name: String,
    /// One channel, with `query` as its `XPath` filter. Give this or `query_list`, never both.
    pub channel: Option<String>,
    /// `XPath` filter for `channel`. It does nothing with `query_list`.
    pub query: Option<String>,
    /// A WEF-format `QueryList` file, in place of `channel`. An absolute path.
    pub query_list: Option<PathBuf>,
    /// A `QueryList` the platform built, used in place of `query_list`. Never read from a file.
    #[serde(skip)]
    pub query_list_text: Option<String>,
    /// `query_list_text` selects what the shipped lists do, so the shared noise drops run on it.
    #[serde(skip)]
    pub query_list_is_shipped: bool,
    /// Channels a host may lack without it being an error.
    #[serde(default)]
    pub optional_channels: Vec<String>,
    /// Where a new channel starts.
    #[serde(default)]
    pub start: StartSection,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record. `query` is cheaper where `XPath` can say it.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
}

/// A systemd journal source, read through `journalctl`. Parsed on every OS so a config is
/// checked the same way everywhere, built only on Linux.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JournaldSection {
    /// Unique among sources.
    pub name: String,
    /// Journal field matches, each `FIELD=value` such as `_SYSTEMD_UNIT=sshd.service`. An
    /// entry is read when it fits any of them. With no `matches` and no `units`, the whole
    /// journal is read.
    #[serde(default)]
    pub matches: Vec<String>,
    /// Unit names, a shorthand for `_SYSTEMD_UNIT=<unit>` matches. A name with no `.` is a
    /// service: `sshd` is `sshd.service`.
    #[serde(default)]
    pub units: Vec<String>,
    /// Where the journal is read from when no position is stored.
    #[serde(default)]
    pub start: StartSection,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
    /// Read only while nothing writes this file, in its place. Only the Linux default sets it.
    #[serde(skip)]
    pub in_place_of: Option<PathBuf>,
    /// The journald sources this one replaces, by name. With no position of its own it goes on
    /// from the earliest of theirs. Only the Linux default sets it.
    #[serde(skip)]
    pub takes_over: Vec<String>,
    /// The discovered service whose journal this is, by its dataset. Never read from a file.
    #[serde(skip)]
    pub dataset: Option<Interned<Dataset>>,
    /// The discovered services whose journals it reads too. Only the Linux default of the whole
    /// journal has it.
    #[serde(skip)]
    pub unit_journals: Option<UnitJournals>,
}

impl JournaldSection {
    /// `units`, each with its suffix.
    #[must_use]
    pub fn unit_names(&self) -> Vec<String> {
        let full = |unit: &String| {
            if unit.contains('.') {
                unit.clone()
            } else {
                format!("{unit}.service")
            }
        };
        self.units.iter().map(full).collect()
    }

    /// Every `FIELD=value` match: `matches` as written, then `units` expanded.
    #[must_use]
    pub fn all_matches(&self) -> Vec<String> {
        let units = self.unit_names().into_iter();
        let units = units.map(|unit| format!("_SYSTEMD_UNIT={unit}"));
        self.matches.iter().cloned().chain(units).collect()
    }
}

/// One stream of the macOS endpoint integration's spool under `/var/db/hyperi-audit`.
///
/// Read where the integration's forwarder leaves it, with the forwarder told how far the agent
/// has stored. Parsed on every OS so a config is checked the same way everywhere, built only on
/// macOS.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HyperiAuditSection {
    /// Unique among sources.
    pub name: String,
    /// `audit` for the Endpoint Security events the integration's rules match, `syslog` for the unified log records its predicate picks. Each stream is read by one source.
    pub stream: HyperiAuditStream,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
}

/// A stream of the macOS endpoint integration's spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HyperiAuditStream {
    /// Endpoint Security events the integration's rules match, each keyed by its rule, such as `T1548.003_sudo`.
    Audit,
    /// The unified log records its predicate picks.
    Syslog,
}

impl HyperiAuditStream {
    /// The stream's name in the spool's folder and cursor file names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Syslog => "syslog",
        }
    }
}

/// The macOS unified log at the default level and above, read through `log stream`, and after a restart through `log show` from the last record sent.
///
/// Parsed on every OS so a config is checked the same way everywhere, built only on macOS.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnifiedLogSection {
    /// Unique among sources.
    pub name: String,
    /// A `log` predicate picking the records read. Left out, the agent's own at `medium`, whatever level `profiles` names: sign-ins, account changes, screen locks, system extensions, Gatekeeper's and `XProtect`'s findings, broken code signatures and any sudo, password or privacy request that was turned down.
    #[serde(default)]
    pub predicate: Option<String>,
    /// The level the agent's own predicate is for, [`Level::START`] where none is set.
    #[serde(skip)]
    pub level: Option<Level>,
    /// Where the log is read from when no position is stored.
    #[serde(default)]
    pub start: StartSection,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
}

/// The sink.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkSection {
    /// HTTPS intake.
    Http(HttpSection),
    /// Syslog over TLS or TCP.
    Syslog(SyslogSection),
    /// gRPC, Vector's `PushEvents` protocol, over TLS to an `https://` address or plain to a
    /// loopback receiver.
    Grpc(GrpcSection),
    /// OTLP logs to an OpenTelemetry collector, over gRPC or HTTP/protobuf, over TLS to an
    /// `https://` address or plain to a loopback collector.
    Otlp(OtlpSection),
    /// One-way UDP, for a network with no path back such as a data diode.
    Udp(UdpSection),
    /// NDJSON file.
    File(FileSinkSection),
    /// Ordered routes to one destination, each used while its proof holds: an internal
    /// collector on the corporate network, an external one elsewhere, and a hold when neither
    /// is proven.
    Routes(RoutesSection),
}

impl SinkSection {
    /// The `type` value, as written in the file.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Syslog(_) => "syslog",
            Self::Grpc(_) => "grpc",
            Self::Otlp(_) => "otlp",
            Self::Udp(_) => "udp",
            Self::File(_) => "file",
            Self::Routes(_) => "routes",
        }
    }

    /// The rules every record passes before it is sent.
    #[must_use]
    pub fn filters(&self) -> &[FilterSection] {
        match self {
            Self::Http(s) => &s.filters,
            Self::Syslog(s) => &s.filters,
            Self::Grpc(s) => &s.filters,
            Self::Otlp(s) => &s.filters,
            Self::Udp(s) => &s.filters,
            Self::File(s) => &s.filters,
            Self::Routes(s) => &s.filters,
        }
    }
}

/// A gRPC receiver that speaks Vector's protocol, such as dfe-receiver.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct GrpcSection {
    /// An `https://` URL, or `http://` to a loopback host and port.
    pub url: String,
    /// How long a dial may take. At least 100.
    #[serde(default = "default_grpc_connect_ms")]
    #[schemars(range(min = 100))]
    pub connect_timeout_ms: u64,
    /// Trust and identity, for an `https://` URL.
    #[serde(default)]
    pub tls: TlsSection,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

const fn default_grpc_connect_ms() -> u64 {
    10_000
}

impl GrpcSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> GrpcSinkConfig {
        GrpcSinkConfig {
            url: self.url.clone(),
            connect_timeout: Duration::from_millis(self.connect_timeout_ms),
            tls: self.tls.to_settings(),
        }
    }
}

/// How an OTLP collector is reached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OtlpProtocolSection {
    /// OTLP over gRPC: `LogsService/Export` for logs, `MetricsService/Export` for metrics.
    #[default]
    Grpc,
    /// OTLP over HTTP: `POST /v1/logs` and `POST /v1/metrics`, with a protobuf body.
    Http,
}

/// An OpenTelemetry collector, which takes OTLP over gRPC or HTTP/protobuf: the sink's logs, and the agent's metrics on the same connection unless `metrics.otlp` names another collector.
#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct OtlpSection {
    /// The collector's base URL: `https://`, or `http://` to a loopback host. With `protocol:
    /// http`, `/v1/logs` and `/v1/metrics` are added to it, and a URL that ends in one of them
    /// is read as the base.
    pub endpoint: String,
    /// `grpc` or `http`.
    #[serde(default)]
    pub protocol: OtlpProtocolSection,
    /// Sent on every request, as gRPC metadata or HTTP headers. Group Policy and managed
    /// preferences reject header values, so set them in the config file.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Headers whose value is in a file, such as a token a secret store renews. The file is looked
    /// at again at the first send 30 seconds after the last look, and at once when the collector
    /// turns the old value down. A name that is in `headers` too is a config error.
    #[serde(default)]
    pub header_files: BTreeMap<String, HeaderFileSection>,
    /// The request header that says how many records or data points were sent, and the answer's
    /// header that says how many were stored. A request counts as delivered only when both hold
    /// the same number. Until then log records are kept and sent again, and a failed push of
    /// metrics is dropped. Set it only for a receiver that answers with the count: with any other,
    /// delivery stops at the first batch.
    #[serde(default)]
    pub stored_count: Option<StoredCountSection>,
    /// Compress requests with gzip. Off by default, because a collector that doesn't take gzip
    /// refuses every request.
    #[serde(default)]
    pub gzip: bool,
    /// How long one export may take, connect and TLS handshake included. At least 100.
    #[serde(default = "default_otlp_timeout_ms")]
    #[schemars(range(min = 100))]
    pub timeout_ms: u64,
    /// Trust and identity, for an `https://` endpoint.
    #[serde(default)]
    pub tls: TlsSection,
    /// `none`, `system`, or a proxy URL.
    #[serde(default = "default_proxy")]
    pub proxy: String,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

/// A header value that is in a file.
#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct HeaderFileSection {
    /// An absolute path to the file, which can't be a link and which only the agent and
    /// administrators may read or change. White space around its content is left out.
    pub path: PathBuf,
    /// Text put before the content, such as `"Bearer "`.
    #[serde(default)]
    pub prefix: String,
}

impl fmt::Debug for HeaderFileSection {
    /// The prefix can hold part of a credential, so it's left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderFileSection")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The headers that carry a count of records.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct StoredCountSection {
    /// The request header that says how many records it has.
    pub sent_header: String,
    /// The answer's header that says how many records are stored.
    pub stored_header: String,
}

impl fmt::Debug for OtlpSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|name| (name.as_str(), "<redacted>"))
            .collect();
        let proxy = match self.proxy.as_str() {
            "none" | "system" => self.proxy.clone(),
            url => shown_url(url),
        };
        f.debug_struct("OtlpSection")
            .field("endpoint", &shown_url(&self.endpoint))
            .field("protocol", &self.protocol)
            .field("headers", &headers)
            .field("header_files", &self.header_files)
            .field("stored_count", &self.stored_count)
            .field("gzip", &self.gzip)
            .field("timeout_ms", &self.timeout_ms)
            .field("tls", &self.tls)
            .field("proxy", &proxy)
            .field("filters", &self.filters)
            .finish()
    }
}

const fn default_otlp_timeout_ms() -> u64 {
    10_000
}

impl OtlpSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> OtlpSinkConfig {
        OtlpSinkConfig {
            endpoint: self.endpoint.clone(),
            protocol: match self.protocol {
                OtlpProtocolSection::Grpc => OtlpProtocol::Grpc,
                OtlpProtocolSection::Http => OtlpProtocol::Http,
            },
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            header_files: (self.header_files.iter())
                .map(|(name, file)| {
                    let file = HeaderFile {
                        path: file.path.clone(),
                        prefix: file.prefix.clone(),
                    };
                    (name.clone(), file)
                })
                .collect(),
            stored_count: self.stored_count.as_ref().map(|count| {
                StoredCount::new(count.sent_header.clone(), count.stored_header.clone())
            }),
            gzip: self.gzip,
            timeout: Duration::from_millis(self.timeout_ms),
            tls: self.tls.to_settings(),
            proxy: match self.proxy.trim() {
                "none" => ProxySetting::None,
                "system" => ProxySetting::System,
                url => ProxySetting::Url(url.to_owned()),
            },
        }
    }
}

/// A syslog receiver: RFC 5424 messages, octet-counted (RFC 6587). Syslog has no
/// acknowledgement, so a receiver that fails after a write loses that batch.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct SyslogSection {
    /// `host:port`.
    pub address: String,
    /// `tls` or `tcp`.
    #[serde(default)]
    pub transport: SyslogTransport,
    /// Send plain `tcp` to an address other than this machine's. Off by default.
    #[serde(default)]
    pub allow_insecure_transport: bool,
    /// Trust and identity, for `tls`.
    #[serde(default)]
    pub tls: TlsSection,
    /// Syslog facility, 0 to 23. Defaults to 16, local0.
    #[serde(default = "default_facility")]
    #[schemars(range(max = MAX_FACILITY))]
    pub facility: u8,
    /// A longer message is rejected rather than cut. At least 2048.
    #[serde(default = "default_max_message_bytes")]
    #[schemars(range(min = MIN_MESSAGE_BYTES))]
    pub max_message_bytes: usize,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

/// How syslog travels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    /// TLS, the same trust rules as the HTTPS sink.
    #[default]
    Tls,
    /// Plain TCP.
    Tcp,
}

impl SyslogSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> SyslogSinkConfig {
        SyslogSinkConfig {
            address: self.address.clone(),
            tls: (self.transport == SyslogTransport::Tls).then(|| self.tls.to_settings()),
            facility: self.facility,
            app_name: "hyperi-agent".into(),
            max_message_bytes: self.max_message_bytes,
        }
    }
}

/// One-way UDP to a receiver that can't answer. Nothing is confirmed, signed or encrypted, so what
/// the link loses beyond its repair packets is gone.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct UdpSection {
    /// `host:port`.
    pub address: String,
    /// `none`, which accepts that records can be lost.
    pub delivery: UdpDelivery,
    /// Send to an address other than loopback, for a network that protects the traffic.
    #[serde(default)]
    pub allow_insecure_transport: bool,
    /// The name records arrive under, up to 255 bytes. Defaults to the host name.
    #[serde(default)]
    pub sender: Option<String>,
    /// Bytes sent a second, repair packets and packet headers included. The default is 10 Mbit/s. Past what the link or the receiver takes, packets are lost. A rate too low to send the largest batch within `pipeline.attempt_timeout_ms` is a config error.
    #[serde(default = "default_udp_rate")]
    #[schemars(range(min = 1))]
    pub rate_bytes_per_sec: u64,
    /// Largest datagram. It must fit the path, as none is fragmented.
    #[serde(default = "default_udp_datagram")]
    #[schemars(range(min = 576, max = 8972))]
    pub datagram_bytes: usize,
    /// Most bytes sent as one message, which arrives whole or not at all. The receiver's limit must be at least this. A longer record is rejected rather than cut. One that takes more packets than a message can have is a config error.
    #[serde(default = "default_udp_message")]
    #[schemars(range(min = MIN_MESSAGE_BYTES, max = MAX_UDP_MESSAGE_BYTES))]
    pub max_message_bytes: usize,
    /// Repair packets for each 100 data packets, on top of those for `burst_packets` and 3 spare.
    #[serde(default = "default_udp_repair")]
    #[schemars(range(max = 100))]
    pub repair_percent: u8,
    /// The packets in a row one gap in the link can take, each covered by one more repair packet. More than 15 seconds of them at `rate_bytes_per_sec` is a config error.
    #[serde(default = "default_udp_burst")]
    pub burst_packets: u16,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

/// What one-way UDP promises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UdpDelivery {
    /// No record is confirmed, and one can be lost.
    None,
}

impl UdpSection {
    /// The sink settings, for an agent on `host`.
    #[must_use]
    pub fn to_sink_config(&self, host: &str) -> UdpConfig {
        UdpConfig {
            address: self.address.clone(),
            sender: Some(self.sender.clone().unwrap_or_else(|| host.to_owned())),
            datagram_bytes: self.datagram_bytes,
            max_message_bytes: self.max_message_bytes,
            rate_bytes_per_sec: self.rate_bytes_per_sec,
            repair_percent: self.repair_percent,
            burst_packets: self.burst_packets,
            ..UdpConfig::default()
        }
    }
}

impl TlsSection {
    /// The settings a sink takes.
    #[must_use]
    pub fn to_settings(&self) -> TlsSettings {
        TlsSettings {
            extra_ca: self.extra_ca.clone(),
            exclusive: self.exclusive,
            client_identity: self.client_identity.clone(),
            profile: self.profile,
            exception: self.exception.clone(),
        }
    }

    const fn is_default(&self) -> bool {
        self.extra_ca.is_empty()
            && !self.exclusive
            && self.client_identity.is_none()
            && self.exception.is_none()
    }
}

/// An HTTPS intake.
#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct HttpSection {
    /// Tried in order.
    pub endpoints: Vec<EndpointSection>,
    /// Body layout.
    #[serde(default)]
    pub body: BodySection,
    /// Compress request bodies.
    #[serde(default = "default_true")]
    pub gzip: bool,
    /// Statuses that mean stored, each 200 to 599.
    #[serde(default = "default_delivered_status")]
    #[schemars(length(min = 1), inner(range(min = 200, max = 599)))]
    pub delivered_status: Vec<u16>,
    /// Sent on every request.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Trust and identity.
    #[serde(default)]
    pub tls: TlsSection,
    /// `none`, `system`, or a proxy URL.
    #[serde(default = "default_proxy")]
    pub proxy: String,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

impl fmt::Debug for HttpSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|name| (name.as_str(), "<redacted>"))
            .collect();
        let proxy = match self.proxy.as_str() {
            "none" | "system" => self.proxy.clone(),
            url => shown_url(url),
        };
        f.debug_struct("HttpSection")
            .field("endpoints", &self.endpoints)
            .field("body", &self.body)
            .field("gzip", &self.gzip)
            .field("delivered_status", &self.delivered_status)
            .field("headers", &headers)
            .field("tls", &self.tls)
            .field("proxy", &proxy)
            .field("filters", &self.filters)
            .finish()
    }
}

/// One intake address.
#[derive(Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointSection {
    /// Full URL. Plain `http://` is accepted for a loopback address only.
    pub url: String,
    /// Credentials.
    #[serde(default)]
    pub auth: AuthSection,
}

impl fmt::Debug for EndpointSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointSection")
            .field("url", &shown_url(&self.url))
            .field("auth", &self.auth)
            .finish()
    }
}

/// Credentials.
#[derive(Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthSection {
    /// None.
    #[default]
    None,
    /// HTTP basic.
    Basic {
        /// User name.
        user: String,
        /// Password. Give this or `password_file`.
        #[serde(default)]
        password: Option<String>,
        /// An absolute path to a file holding the password, read at load under the trust check.
        #[serde(default)]
        password_file: Option<PathBuf>,
    },
    /// Bearer token.
    Bearer {
        /// The token. Give this or `token_file`.
        #[serde(default)]
        token: Option<String>,
        /// An absolute path to a file holding the token, read at load under the trust check.
        #[serde(default)]
        token_file: Option<PathBuf>,
    },
}

impl AuthSection {
    /// Reads a credential named by file into the field beside it, and refuses an empty one.
    /// The error is the key below `auth` where one applies, and the message.
    fn resolve(&mut self) -> Result<(), (&'static str, String)> {
        let (value, file, names, field) = match self {
            Self::None => return Ok(()),
            Self::Basic {
                user,
                password,
                password_file,
            } => {
                if user.is_empty() {
                    return Err(("user", "`user` is empty".into()));
                }
                (
                    password,
                    password_file,
                    "`password` and `password_file`",
                    "password",
                )
            }
            Self::Bearer { token, token_file } => {
                (token, token_file, "`token` and `token_file`", "token")
            }
        };
        let from_file = file.is_some();
        match (value.is_some(), file.take()) {
            (true, None) => {}
            (false, Some(path)) => {
                let secret = read_secret_file(&path).map_err(|e| ("", e.to_string()))?;
                *value = Some(secret);
            }
            _ => return Err(("", format!("give exactly one of {names}"))),
        }
        if value.as_deref().is_none_or(str::is_empty) {
            let message = if from_file {
                format!("`{field}_file` holds no {field}")
            } else {
                format!("`{field}` is empty")
            };
            return Err((field, message));
        }
        Ok(())
    }
}

impl fmt::Debug for AuthSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Basic { .. } => "Basic(<redacted>)",
            Self::Bearer { .. } => "Bearer(<redacted>)",
        })
    }
}

/// Body layout.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BodySection {
    /// `{"events":[...]}`
    #[default]
    Events,
    /// `[...]`
    Array,
    /// One record per line.
    Ndjson,
}

/// Trust and identity.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    /// Absolute paths of PEM files with roots added to the OS's. Each holds a certificate.
    #[serde(default)]
    pub extra_ca: Vec<PathBuf>,
    /// Trust only `extra_ca`, which then needs at least one file.
    #[serde(default)]
    pub exclusive: bool,
    /// Absolute path of a PEM file with a client certificate chain and key.
    pub client_identity: Option<PathBuf>,
    /// The TLS profile: `cnsa2`, `cnsa2-strict` or `public-web`. See <https://github.com/hyperi-io/scalo-rs/blob/main/docs/tls-profiles.md>.
    #[serde(default)]
    pub profile: TlsProfile,
    /// What this sink adds to `cnsa2` or `public-web` for a receiver that can't meet it, such as TLS 1.2 for a receiver with no TLS 1.3. Logged with its reason when the sink first builds the connection.
    #[schemars(with = "Option<TlsExceptionForms>")]
    pub exception: Option<scalo::tls::TlsException>,
}

/// A TLS profile, by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TlsProfile {
    /// TLS 1.3 on AES-256-GCM, ML-KEM-1024 then `SecP384r1MLKEM1024` then P-384 key exchange, and ECDSA P-384 or ML-DSA-87 certificates.
    #[default]
    Cnsa2,
    /// TLS 1.3 on AES-256-GCM, ML-KEM-1024 key exchange and ML-DSA-87 certificates alone. Takes no exception.
    Cnsa2Strict,
    /// `cnsa2`, then TLS 1.2, AES-128-GCM, X25519MLKEM768, X25519 and P-256 key exchange, and the RSA and ECDSA certificates public CAs issue: for a receiver on a public site.
    PublicWeb,
}

impl TlsProfile {
    const NAMES: [&str; 3] = ["cnsa2", "cnsa2-strict", "public-web"];

    /// scalo's profile of this name.
    #[must_use]
    pub const fn to_scalo(self) -> scalo::tls::CryptoProfile {
        match self {
            Self::Cnsa2 => scalo::tls::CryptoProfile::Cnsa2,
            Self::Cnsa2Strict => scalo::tls::CryptoProfile::Cnsa2Strict,
            Self::PublicWeb => scalo::tls::CryptoProfile::PublicWeb,
        }
    }
}

impl<'de> Deserialize<'de> for TlsProfile {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "cnsa2" => Ok(Self::Cnsa2),
            "cnsa2-strict" => Ok(Self::Cnsa2Strict),
            "public-web" => Ok(Self::PublicWeb),
            "standard" | "strong" | "commercial" | "prod" | "devtest" | "highsec" => {
                Err(serde::de::Error::custom(format!(
                    "TLS profile `{name}` is retired: use `cnsa2`, the default, and give a receiver that can't meet it a `tls.exception`"
                )))
            }
            _ => Err(serde::de::Error::unknown_variant(&name, &Self::NAMES)),
        }
    }
}

/// A named widening of the TLS profile for one sink. Each axis adds names after the profile's own.
#[derive(JsonSchema)]
#[schemars(deny_unknown_fields)]
#[expect(dead_code, reason = "read only by schemars")]
struct TlsExceptionSchema {
    /// Labels the sink's handshakes in `tls_client_handshakes_total`: letters, digits, `.`, `_` and `-`, at most 63.
    name: String,
    /// Why the receiver can't meet the profile, logged when the sink first builds the connection.
    reason: String,
    /// Published lists to add: `mozilla-modern`, `mozilla-intermediate` or `iana-recommended`.
    extends: Option<Names>,
    /// TLS versions, or `tls12`, which adds TLS 1.2 and its ECDHE AES-256-GCM suites.
    versions: Option<Names>,
    /// Cipher suites, by IANA name.
    ciphers: Option<Names>,
    /// Key exchange groups, such as `x25519` or `secp256r1`.
    groups: Option<Names>,
    /// Signature schemes, or `public_pki` for a public CA's RSA or ECDSA chain.
    signatures: Option<Names>,
}

/// The name of a built-in exception, `public-rest`, or an exception of the site's.
#[derive(JsonSchema)]
#[serde(untagged)]
#[expect(dead_code, reason = "read only by schemars")]
enum TlsExceptionForms {
    BuiltIn(BuiltInException),
    Own(Box<TlsExceptionSchema>),
}

/// The built-in TLS exceptions, by name.
#[derive(JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "read only by schemars")]
enum BuiltInException {
    /// X25519 key exchange and the certificates public CAs issue.
    PublicRest,
}

/// One name, a comma-separated list, or a list.
#[derive(JsonSchema)]
#[serde(untagged)]
#[expect(dead_code, reason = "read only by schemars")]
enum Names {
    One(String),
    Many(Vec<String>),
}

/// An NDJSON file sink.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct FileSinkSection {
    /// Live file, an absolute path.
    pub path: PathBuf,
    /// Rotate past this size.
    #[serde(default = "default_rotate_bytes")]
    pub max_bytes: u64,
    /// Rotated files kept.
    #[serde(default = "default_keep")]
    pub keep: u32,
    /// Filter rules, each dropping, masking, scrubbing or keeping a matching record, run before it is sent, whichever source read it.
    #[serde(default)]
    #[schemars(extend("not" = holds_a_label_rule()))]
    pub filters: Vec<FilterSection>,
}

/// A config that cannot be used, and where.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file is not valid YAML or does not fit the schema.
    #[error("{0}")]
    Parse(ParseError),
    /// The file failed the trust check, or could not be read.
    #[error(transparent)]
    Untrusted(#[from] SecretFileError),
    /// Keys the schema does not have.
    #[error("{file}: unknown keys: {}", keys.iter().map(|key| shown_key(key)).collect::<Vec<_>>().join(", "))]
    UnknownKeys {
        /// The file.
        file: String,
        /// Each key's path.
        keys: Vec<String>,
    },
    /// A value that parses but cannot work.
    #[error("{file}: {}{message}", if key.is_empty() { String::new() } else { format!("{key}: ") })]
    Invalid {
        /// The file.
        file: String,
        /// The key's path.
        key: String,
        /// What is wrong.
        message: String,
    },
}

/// Why a config's YAML did not parse or fit the schema. It holds no value from the file, as the
/// value refused may be a credential.
#[derive(Debug, thiserror::Error)]
#[error("{file}: {message}")]
pub struct ParseError {
    /// The file.
    pub file: String,
    /// 1-based line, when known.
    pub line: Option<u64>,
    message: String,
}

impl From<scalo::yaml::YamlError> for ConfigError {
    fn from(error: scalo::yaml::YamlError) -> Self {
        let message = without_value(error.message());
        Self::Parse(ParseError {
            file: error.origin,
            line: error.line,
            message,
        })
    }
}

/// A YAML error's message rebuilt without the value it refused: `invalid type: string "x",
/// expected a map at line 3` names the kind of value found, what was expected and where.
fn without_value(message: &str) -> String {
    /// The kinds serde names, each followed by the value in quotes or by nothing.
    const KINDS: [&str; 10] = [
        "boolean",
        "integer",
        "floating point",
        "character",
        "string",
        "byte array",
        "unit value",
        "Option value",
        "sequence",
        "map",
    ];
    for what in ["invalid type", "invalid value"] {
        let Some(rest) = message
            .strip_prefix(what)
            .and_then(|m| m.strip_prefix(": "))
        else {
            continue;
        };
        // The value can hold any text, so the last `, expected ` is the parser's own.
        let (found, expected) = rest.rsplit_once(", expected ").unwrap_or((rest, ""));
        let kind = found.split(['`', '"']).next().unwrap_or_default().trim();
        let kind = KINDS
            .into_iter()
            .find(|k| *k == kind)
            .unwrap_or("another type");
        return if expected.is_empty() {
            format!("{what}: found {kind}")
        } else {
            format!("{what}: found {kind}, expected {expected}")
        };
    }
    if let Some(rest) = message.strip_prefix("unknown field `")
        && let Some((key, rest)) = rest.split_once("`, expected")
    {
        return format!("unknown field `{}`, expected{rest}", shown_key(key));
    }
    message.to_owned()
}

/// A key as an error may show it. `token:abc` with no space after the colon reads as one key,
/// so what follows a colon is left out.
fn shown_key(key: &str) -> String {
    key.split_once(':')
        .map_or_else(|| key.to_owned(), |(name, _)| format!("{name}:..."))
}

/// scalo's cascade error as the config's own, with no value in it.
fn cascade_error(file: &str, error: scalo::config::ConfigError) -> ConfigError {
    match error {
        scalo::config::ConfigError::Yaml(yaml) => yaml.into(),
        other => ConfigError::Invalid {
            file: file.to_owned(),
            key: String::new(),
            message: other.to_string(),
        },
    }
}

/// Builds the errors of one file's checks.
pub(crate) struct Checker<'a> {
    pub(crate) file: &'a str,
}

impl Checker<'_> {
    pub(crate) fn invalid(
        &self,
        key: impl Into<String>,
        message: impl Into<String>,
    ) -> ConfigError {
        ConfigError::Invalid {
            file: self.file.to_owned(),
            key: key.into(),
            message: message.into(),
        }
    }

    /// Refuses a rule that does not compile, naming it as `<key>[<n>]`.
    pub(crate) fn filters(
        &self,
        key: &str,
        rules: &[FilterSection],
        allow_complex: bool,
    ) -> Result<(), ConfigError> {
        crate::filter::RecordFilter::check(rules, allow_complex)
            .map_err(|(i, why)| self.invalid(format!("{key}[{i}]"), why))
    }

    /// The host of `address`, which is `host:port`.
    fn host_of<'a>(&self, key: &str, address: &'a str) -> Result<&'a str, ConfigError> {
        address
            .rsplit_once(':')
            .filter(|(host, port)| {
                // A URL can hold a password, and an address is shown.
                let is_url = host.contains(['/', '\\', '@']);
                !host.is_empty() && !is_url && port.parse::<u16>().is_ok()
            })
            .map(|(host, _)| host)
            .ok_or_else(|| self.invalid(key, format!("`{}` is not host:port", shown_url(address))))
    }

    fn absolute(&self, key: &str, path: &Path) -> Result<(), ConfigError> {
        if is_absolute(path) {
            return Ok(());
        }
        Err(self.invalid(
            key,
            format!(
                "`{}` is relative: nothing resolves a path against the working directory",
                path.display()
            ),
        ))
    }

    /// Refuses a named proxy at `key` for an `http://` address, which is always this host.
    fn direct(&self, key: &str, proxy: &str, address: &str) -> Result<(), ConfigError> {
        let is_named = !matches!(proxy.trim(), "" | "none" | "system");
        if !is_named || is_https(address) {
            return Ok(());
        }
        // The value can hold a password, so it is not shown.
        Err(self.invalid(
            format!("{key}.proxy"),
            "the proxy would get what goes to an http:// address in clear, credentials too: give `system`, which reaches this host directly, or `none`",
        ))
    }

    fn at_least(&self, key: &str, value: u64, min: u64) -> Result<(), ConfigError> {
        if value >= min {
            return Ok(());
        }
        Err(self.invalid(key, format!("{value} is below the minimum, {min}")))
    }

    /// Trust and identity files: present, absolute, and holding what they should.
    fn tls(&self, key: &str, tls: &TlsSection) -> Result<(), ConfigError> {
        if tls.exclusive && tls.extra_ca.is_empty() {
            return Err(self.invalid(
                format!("{key}.exclusive"),
                "trusts nothing without at least one `extra_ca` file",
            ));
        }
        self.ca_files(&format!("{key}.extra_ca"), &tls.extra_ca)?;
        if let Some(identity) = &tls.client_identity {
            self.absolute(&format!("{key}.client_identity"), identity)?;
        }
        if let Some(exception) = &tls.exception {
            scalo::tls::ProfileSettings::new(
                tls.profile.to_scalo(),
                scalo::tls::KeyShare::default(),
            )
            .with_exception(exception)
            .map_err(|e| self.invalid(format!("{key}.exception"), e.to_string()))?;
        }
        Ok(())
    }

    /// CA files: absolute, passing the trust check, and holding a PEM certificate.
    pub(crate) fn ca_files(&self, key: &str, paths: &[PathBuf]) -> Result<(), ConfigError> {
        for (j, path) in paths.iter().enumerate() {
            let key = format!("{key}[{j}]");
            self.absolute(&key, path)?;
            let pem = read_trusted_file(path, Readers::Anyone)
                .map_err(|e| self.invalid(&key, e.to_string()))?;
            match Certificate::from_pem_bundle(&pem) {
                Ok(found) if !found.is_empty() => {}
                Ok(_) => {
                    return Err(self.invalid(
                        &key,
                        format!("`{}` holds no PEM certificate", path.display()),
                    ));
                }
                Err(e) => {
                    return Err(
                        self.invalid(&key, format!("`{}` is not valid PEM: {e}", path.display()))
                    );
                }
            }
        }
        Ok(())
    }
}

/// Absolute on any OS, so a config checks the same wherever it is read: a leading `/`, a UNC
/// `\\`, or a drive letter.
pub(crate) fn is_absolute(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let Some(text) = path.to_str() else {
        return false;
    };
    let mut chars = text.chars();
    let drive = matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(letter), Some(':'), Some('/' | '\\')) if letter.is_ascii_alphabetic()
    );
    drive || text.starts_with('/') || text.starts_with("\\\\")
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Whether the URL's host is this machine: `localhost`, or a loopback address.
fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(is_loopback_host)
}

/// Whether `host`, a name or an IP address, bracketed or not, is this machine.
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// The prefix of environment variables that override the config file.
pub const ENV_PREFIX: &str = "HYPERI_AGENT";

/// [`ENV_PREFIX`] as scalo takes it: it adds one `_`, so only `HYPERI_AGENT__` names a setting.
const CASCADE_PREFIX: &str = "HYPERI_AGENT_";

/// The prefix a config file is read with: [`CASCADE_PREFIX`], or [`ENV_PREFIX`] where a
/// variable has the one `_` form, which scalo then reads beside the documented one.
fn file_prefix() -> &'static str {
    if one_underscore_variables().is_empty() {
        CASCADE_PREFIX
    } else {
        ENV_PREFIX
    }
}

/// Where an administrator's pushed settings live.
///
/// Group Policy writes `HKLM\SOFTWARE\Policies\HyperI\Agent`, and macOS managed preferences use
/// `io.hyperi.agent`. They override the config file, and the environment overrides them.
#[must_use]
pub fn managed_source() -> scalo::config::ManagedSource {
    scalo::config::ManagedSource {
        windows_key: r"HyperI\Agent".into(),
        macos_domain: "io.hyperi.agent".into(),
    }
}

/// Where a config key's value came from, when it isn't the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// Group Policy on Windows, managed preferences on macOS.
    Policy,
    /// A `HYPERI_AGENT__<SECTION>__<KEY>` variable, or over a file one with a single `_` there.
    Environment,
}

impl fmt::Display for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Policy if cfg!(target_os = "macos") => "managed preferences (io.hyperi.agent)",
            Self::Policy => r"Group Policy (HKLM\SOFTWARE\Policies\HyperI\Agent)",
            Self::Environment => "the environment",
        })
    }
}

/// scalo merges the nested `HYPERI_AGENT__SECTION__KEY` form itself, and over a file the form with
/// one `_` after the prefix.
impl scalo::config::flat_env::ApplyFlatEnv for AgentConfig {
    fn apply_flat_env(&mut self, _prefix: &str) {}
}

impl scalo::config::flat_env::Normalize for AgentConfig {}

/// Adds the TLS settings of `sink`, or of each route's.
fn tls_sections<'a>(sink: &'a SinkSection, found: &mut Vec<&'a TlsSection>) {
    found.push(match sink {
        SinkSection::Http(s) => &s.tls,
        SinkSection::Syslog(s) => &s.tls,
        SinkSection::Grpc(s) => &s.tls,
        SinkSection::Otlp(s) => &s.tls,
        SinkSection::Udp(_) | SinkSection::File(_) => return,
        SinkSection::Routes(r) => {
            return r.routes.iter().for_each(|r| tls_sections(&r.sink, found));
        }
    });
}

impl AgentConfig {
    /// Reads and checks the config file at `path`, then applies the managed settings of
    /// [`managed_source`] and `HYPERI_AGENT__<SECTION>__<KEY>` environment overrides through
    /// scalo's config cascade.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] naming the file, and the line or key where it can.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_as(path, path)
    }

    /// [`AgentConfig::load`] of the file `read` standing in for the config at `path`, so the
    /// site's `services.d` is the one beside `path`, as for a kept copy of the config.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] naming `read`, and the line or key where it can.
    pub fn load_as(read: &Path, path: &Path) -> Result<Self, ConfigError> {
        let file = read.display().to_string();
        let bytes = match read_trusted_file(read, Readers::Anyone) {
            Ok(bytes) => bytes,
            Err(missing) if !read.exists() => {
                let Some(mut config) = Self::from_policy(path)? else {
                    return Err(missing.into());
                };
                if read.try_exists().is_err() {
                    config.warnings.push(format!(
                        "{missing}: policy and the environment are the whole config"
                    ));
                }
                return Ok(config);
            }
            Err(e) => return Err(e.into()),
        };
        let (text, strict, sink_type) = Self::read_strictly(bytes.clone(), &file)?;
        let mut config = Self::finish(&text, &file, path, &managed_source(), sink_type.as_ref())?;
        // A set policy or environment key drops the section on the way through the cascade.
        if strict.tls.is_some() {
            config.warnings.push(format!("tls: {RETIRED_TLS}"));
        }
        config.origin = Origin {
            file: Some(bytes),
            policy: policy_layer(),
        };
        Ok(config)
    }

    /// The config kept in `copy` under the policy layer kept in `policy`, as the agent last
    /// started on them, standing in for the config at `path`. The policy now in force is not
    /// read. With no `copy`, the kept policy is the whole config.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] naming the kept file, and the line or key where it can.
    pub fn load_kept(copy: &Path, policy: &Path, path: &Path) -> Result<Self, ConfigError> {
        let file = policy.display().to_string();
        let invalid = |message: String| ConfigError::Invalid {
            file: file.clone(),
            key: String::new(),
            message,
        };
        let mut layer: serde_json::Value =
            serde_json::from_slice(&read_trusted_file(policy, Readers::Anyone)?)
                .map_err(|_| invalid("not JSON".into()))?;
        // The agent started on this policy with a warning for each section it does not have.
        if let Some(set) = layer.as_object_mut() {
            let schema = serde_json::to_value(schemars::schema_for!(Self)).unwrap_or_default();
            set.retain(|key, _| schema["properties"].get(key).is_some());
        }
        let mut whole = if copy.try_exists().unwrap_or(true) {
            let bytes = read_trusted_file(copy, Readers::Anyone)?;
            let (_, config, _) = Self::read_strictly(bytes, &copy.display().to_string())?;
            serde_json::to_value(&config).map_err(|_| invalid("the copy can't be merged".into()))?
        } else {
            serde_json::json!({})
        };
        overlay(&mut whole, layer);
        let sink_type = whole.get("sink").and_then(|sink| sink.get("type")).cloned();
        let text = scalo::yaml::to_string(&whole)?;
        Self::finish(
            &text,
            &file,
            path,
            &scalo::config::ManagedSource::default(),
            sink_type.as_ref(),
        )
    }

    /// The text of a config file, the config it holds alone, and its sink's type, refusing any
    /// key the schema does not know, which the cascade only logs.
    fn read_strictly(
        bytes: Vec<u8>,
        file: &str,
    ) -> Result<(String, Self, Option<serde_json::Value>), ConfigError> {
        let text = file_text(bytes).ok_or_else(|| ConfigError::Invalid {
            file: file.to_owned(),
            key: String::new(),
            message: "not UTF-8, or UTF-16 with a byte order mark".into(),
        })?;
        let loaded =
            scalo::yaml::from_str_reporting::<Self>(&text, file, scalo::yaml::Profile::Config)?;
        // serde_ignored writes the step into an `Option` as `?`, which no key's name has.
        let mut unknown: Vec<String> = loaded
            .unknown_keys
            .into_iter()
            .map(|key| key.replace(".?", ""))
            .collect();
        let raw = scalo::yaml::from_str_reporting::<serde_json::Value>(
            &text,
            file,
            scalo::yaml::Profile::Config,
        )
        .ok();
        let file_sink = raw.as_ref().and_then(|raw| raw.value.get("sink"));
        if let Some(sink) = file_sink {
            unknown.extend(unknown_sink_keys(sink, "sink"));
        }
        let sink_type = file_sink.and_then(|sink| sink.get("type")).cloned();
        if !unknown.is_empty() {
            return Err(ConfigError::UnknownKeys {
                file: file.to_owned(),
                keys: unknown,
            });
        }
        Ok((text, loaded.value, sink_type))
    }

    /// `text` with the `managed` settings and the environment over it, checked and with its
    /// secrets read.
    fn finish(
        text: &str,
        file: &str,
        path: &Path,
        managed: &scalo::config::ManagedSource,
        sink_type: Option<&serde_json::Value>,
    ) -> Result<Self, ConfigError> {
        let invalid = |e| cascade_error(file, e);
        // scalo's `get_app_env` reads the global cascade, which the first call sets up and the
        // typed read below would build with no default environment. A reload keeps the first.
        let _ = scalo::config::setup(policy_options(Some(managed.clone())));
        // The text the trust check read, so the file is never reopened by path.
        let mut config =
            scalo::config::load_typed_managed_text::<Self>(text, file, file_prefix(), managed)
                .map_err(invalid)?;
        let keys = unknown_override_keys(file, CASCADE_PREFIX, managed, sink_type)?;
        if !keys.is_empty() {
            return Err(ConfigError::UnknownKeys {
                file: file.to_owned(),
                keys,
            });
        }
        config.check_whole(file, path)?;
        if file_prefix() == ENV_PREFIX {
            let keys = unknown_override_keys(file, ENV_PREFIX, managed, sink_type)?;
            config.warnings.extend(keys.into_iter().map(|key| {
                format!("{key}: set in the environment and ignored, as there is no such key")
            }));
        }
        Ok(config)
    }

    /// Reads the catalogue and the secrets the config names, and checks what parsing cannot.
    fn check_whole(&mut self, file: &str, path: &Path) -> Result<(), ConfigError> {
        self.apply_profiles(std::env::consts::OS);
        self.catalogue = Catalogue::load(path, &self.discover.definitions)?;
        self.validate(file)?;
        self.warnings = self.find_warnings();
        self.resolve_secrets(file)
    }

    /// Turns on and off what `profiles` names outside the default selection: discovered services
    /// and the TLS check.
    fn apply_profiles(&mut self, os: &str) {
        let collection = std::mem::take(&mut self.collection);
        self.collection = collection.naming(&self.profiles, &self.leave_out);
        let definitions = |id: &&'static str| profiles::catalogue(id, os).iter().cloned();
        let on = self.collection.in_force(os, &BTreeMap::new());
        let left_out = self.collection.left_out(os);
        self.discover.by_profile = on.keys().flat_map(definitions).collect();
        self.discover.left_out = left_out.iter().flat_map(definitions).collect();
        self.checks.tls.enabled = on.contains_key(profiles::TLS_CHECK);
    }

    /// With no config file, the config from policy and the environment alone, or `None` when
    /// they set no sink. Nothing from the working directory, a home folder or `.env` is read.
    fn from_policy(path: &Path) -> Result<Option<Self>, ConfigError> {
        let file = path.display().to_string();
        let invalid = |e| cascade_error(&file, e);
        let cascade =
            scalo::config::Config::new(policy_options(Some(managed_source()))).map_err(invalid)?;
        // scalo's own readers take the global cascade, which a load from a file sets up. A
        // reload keeps the first one.
        let _ = setup_policy_cascade();
        let Some(sink) = section::<serde_json::Value>(&cascade, "sink", &file)? else {
            return Ok(None);
        };
        let mut keys = unknown_sink_keys(&sink, "sink");
        if let Some(metrics) = section::<serde_json::Value>(&cascade, "metrics", &file)? {
            keys.extend(unknown_metrics_otlp_keys(&metrics));
        }
        if !keys.is_empty() {
            return Err(ConfigError::UnknownKeys { file, keys });
        }
        // The cascade also holds scalo's own settings, so each of the agent's sections is read
        // alone, as scalo reads it: a number for a text field stays the text that was set.
        let mut config = Self {
            agent: section(&cascade, "agent", &file)?.unwrap_or_default(),
            state_dir: section(&cascade, "state_dir", &file)?,
            pipeline: section(&cascade, "pipeline", &file)?.unwrap_or_default(),
            spool: section(&cascade, "spool", &file)?.unwrap_or_default(),
            log: section(&cascade, "log", &file)?.unwrap_or_default(),
            sources: section(&cascade, "sources", &file)?,
            discover: section(&cascade, "discover", &file)?.unwrap_or_default(),
            profiles: section(&cascade, "profiles", &file)?.unwrap_or_default(),
            leave_out: section(&cascade, "leave_out", &file)?.unwrap_or_default(),
            collection: section(&cascade, "collection", &file)?.unwrap_or_default(),
            scrub: section(&cascade, "scrub", &file)?.unwrap_or_default(),
            attack_labels: section(&cascade, "attack_labels", &file)?.unwrap_or_default(),
            filters: section(&cascade, "filters", &file)?.unwrap_or_default(),
            noise_filter: section(&cascade, "noise_filter", &file)?.unwrap_or_else(default_true),
            noise_filter_except: section(&cascade, "noise_filter_except", &file)?
                .unwrap_or_default(),
            tap: section(&cascade, "tap", &file)?.unwrap_or_default(),
            metrics: section(&cascade, "metrics", &file)?.unwrap_or_default(),
            checks: section(&cascade, "checks", &file)?.unwrap_or_default(),
            secrets: section(&cascade, "secrets", &file)?.unwrap_or_default(),
            tls: None,
            sink: cascade.unmarshal_key("sink").map_err(invalid)?,
            catalogue: Catalogue::default(),
            origin: Origin::default(),
            warnings: Vec::new(),
        };
        config.check_whole(&file, path)?;
        config.warnings.extend(unknown_sections(&cascade));
        config.origin.policy = policy_layer();
        Ok(Some(config))
    }

    /// The keys whose value doesn't come from the file at `path`, and where it does come from.
    /// A key set both by policy and in the environment is the environment's. Values are left out.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the config doesn't load.
    pub fn key_sources(path: &Path) -> Result<Vec<(String, KeySource)>, ConfigError> {
        let file = path.display().to_string();
        // As the load has it: a file that can't be looked into isn't there.
        let has_file = path.exists();
        // The raw cascades, with and without policy, so a default is in both and never differs.
        let invalid = |e| cascade_error(&file, e);
        let cascade = |managed: Option<scalo::config::ManagedSource>| {
            let built = if has_file {
                scalo::config::load_typed_cascade::<Self>(
                    Some(&file),
                    file_prefix(),
                    managed.as_ref(),
                )
                .map_err(invalid)?
                .cascade
            } else {
                scalo::config::Config::new(policy_options(managed)).map_err(invalid)?
            };
            built.unmarshal::<serde_json::Value>().map_err(invalid)
        };
        let (with, without) = (cascade(Some(managed_source()))?, cascade(None)?);
        let env_prefix = format!("{ENV_PREFIX}__");
        let short_forms = if has_file {
            one_underscore_variables()
        } else {
            Vec::new()
        };
        let mut sources: BTreeMap<String, KeySource> = std::env::vars_os()
            .filter_map(|(name, value)| {
                let name = name.into_string().ok()?;
                let key = after_prefix(&name, &env_prefix).or_else(|| {
                    let short = short_forms.contains(&name);
                    after_prefix(&name, CASCADE_PREFIX).filter(|_| short)
                })?;
                is_taken(&value).then(|| {
                    (
                        key.split("__")
                            .map(str::to_lowercase)
                            .collect::<Vec<_>>()
                            .join("."),
                        KeySource::Environment,
                    )
                })
            })
            .collect();
        let (mut with_leaves, mut without_leaves) = (BTreeMap::new(), BTreeMap::new());
        leaves("", &with, &mut with_leaves);
        leaves("", &without, &mut without_leaves);
        for (key, value) in &with_leaves {
            if without_leaves.get(key) != Some(value) {
                sources.entry(key.clone()).or_insert(KeySource::Policy);
            }
        }
        for key in without_leaves
            .keys()
            .filter(|key| !with_leaves.contains_key(*key))
        {
            sources.entry(key.clone()).or_insert(KeySource::Policy);
        }
        Ok(sources.into_iter().collect())
    }

    /// Checks what parsing cannot.
    pub(crate) fn validate(&self, file: &str) -> Result<(), ConfigError> {
        let check = Checker { file };
        if let Some(dir) = &self.state_dir {
            check.absolute("state_dir", dir)?;
        }
        self.validate_pipeline(&check)?;
        check.at_least("spool.max_mb", self.spool.max_mb, MIN_SPOOL_MB)?;
        check.at_least(
            "spool.sync_interval_ms",
            self.spool.sync_interval_ms,
            MIN_SPOOL_SYNC_MS,
        )?;
        self.validate_sources(&check)?;
        self.validate_discover(&check)?;
        self.validate_metrics(&check)?;
        check.at_least(
            "checks.interval_secs",
            self.checks.interval_secs,
            MIN_CHECKS_INTERVAL_SECS,
        )?;
        let secs = self.checks.interval_secs;
        if secs > MAX_CHECKS_INTERVAL_SECS {
            let why = format!("{secs} is above the maximum, {MAX_CHECKS_INTERVAL_SECS}");
            return Err(check.invalid("checks.interval_secs", why));
        }
        for (i, folder) in self.secrets.folders.iter().enumerate() {
            let key = format!("secrets.folders[{i}]");
            check.absolute(&key, folder)?;
            let mut parts = folder.components();
            if parts.any(|part| part == std::path::Component::ParentDir) {
                let why = format!("`{}` has a `..` in it", folder.display());
                return Err(check.invalid(&key, why));
            }
            if crate::secret_files::is_system(folder) {
                let why = format!("`{}` is `/` or a system folder", folder.display());
                return Err(check.invalid(&key, why));
            }
        }
        if self.tls.is_some() {
            return Err(check.invalid("tls", RETIRED_TLS));
        }
        if let Some(eps) = self.collection.budget.eps {
            check.at_least("collection.budget.eps", eps, 1)?;
        }
        if let Some((key, why)) = self.collection.fault() {
            return Err(check.invalid(key, why));
        }
        check.filters(
            "filters",
            &self.filters,
            self.pipeline.allow_complex_filters,
        )?;
        check.filters(
            "sink.filters",
            self.sink.filters(),
            self.pipeline.allow_complex_filters,
        )?;
        if let Some(i) =
            (self.sink.filters().iter()).position(|rule| rule.action == FilterActionSection::Label)
        {
            return Err(check.invalid(
                format!("sink.filters[{i}].action"),
                crate::filter::LABEL_ON_SINK,
            ));
        }
        if let Some(i) = self.sink.filters().iter().position(|rule| {
            rule.action == FilterActionSection::Scrub && rule.mode == Some(ScrubModeSection::Off)
        }) {
            return Err(check.invalid(
                format!("sink.filters[{i}].mode"),
                "`off` here undoes nothing: each source scrubbed its records before the sink sees them. Give the source a scrub rule, or set scrub.mode",
            ));
        }
        self.validate_scrub(&check)?;
        Self::validate_sink(&check, "sink", &self.sink)?;
        self.validate_udp_rate(&check)
    }

    /// The settings that load but can't do what they say. Refusing one would stop the agent over a
    /// setting it can run without.
    fn find_warnings(&self) -> Vec<String> {
        let mut found = Vec::new();
        let listed = self.sources.iter().flatten().enumerate();
        let files = listed.filter_map(|(i, source)| match source {
            SourceSection::File(file) => Some((format!("sources[{i}].paths"), &file.paths)),
            _ => None,
        });
        let overridden = self
            .discover
            .overrides
            .iter()
            .map(|(id, fixed)| (format!("discover.overrides.{id}.paths"), &fixed.paths));
        for (key, paths) in files.chain(overridden) {
            for (j, path) in paths.iter().enumerate() {
                if !is_absolute(Path::new(path)) {
                    found.push(format!(
                        "{key}[{j}]: `{path}` is relative, so it is looked for under the agent's working directory: give an absolute path"
                    ));
                } else if let SinkSection::File(sink) = &self.sink
                    && reads_back(path, sink)
                {
                    found.push(format!(
                        "{key}[{j}]: `{path}` matches the file sink's own files, so each record written is read and sent again: move sink.path out of it"
                    ));
                }
            }
        }
        // The default files are Linux's.
        if cfg!(target_os = "linux") {
            let listed = self.sources.iter().flatten().enumerate();
            let files = listed.filter_map(|(i, source)| match source {
                SourceSection::File(file) if file.dataset.is_none() => {
                    Some((format!("sources[{i}]"), &file.paths))
                }
                _ => None,
            });
            let overrides = self.discover.overrides.iter();
            let unnamed = overrides.filter(|(_, fixed)| fixed.dataset.is_none());
            let overridden =
                unnamed.map(|(id, fixed)| (format!("discover.overrides.{id}"), &fixed.paths));
            for (key, paths) in files.chain(overridden) {
                found.extend(hidden_dataset(paths).map(|hidden| {
                    format!(
                        "{key}.paths: {hidden} goes out as `custom.file` with the rest: give it a source of its own, or set `dataset`"
                    )
                }));
            }
        }
        for (id, fixed) in &self.discover.overrides {
            if !fixed.paths.is_empty() && fixed.profile.is_some() {
                found.push(format!(
                    "discover.overrides.{id}.profile: it does nothing beside `paths`: give `filters` in its place"
                ));
            }
        }
        found.extend(self.state_dir.as_deref().and_then(no_folder).map(|file| {
            format!(
                "state_dir: no folder can be made there, as {} is not one, so a start or a reload rejects this config",
                file.display()
            )
        }));
        if let Some(otlp) = &self.metrics.otlp {
            found.extend(proxy_warning("metrics.otlp", &otlp.proxy));
            found.extend(profile_warning(
                "metrics.otlp",
                &otlp.tls,
                is_https(&otlp.endpoint),
            ));
        }
        let services = &self.metrics.services;
        if !services.enabled && !services.scrape.is_empty() {
            found.push(
                "metrics.services.scrape: no endpoint is read without metrics.services.enabled"
                    .to_owned(),
            );
        }
        if services.enabled && !self.metrics.is_on() {
            found.push(
                "metrics.services.enabled: no service is measured, as metrics are off: set metrics.enabled to true"
                    .to_owned(),
            );
        }
        self.sink_warnings("sink", &self.sink, &mut found);
        found.extend(self.checks.mistakes());
        found.extend(
            (crate::scrub::empty_allow_values(&self.scrub).iter())
                .map(|key| format!("scrub.{key}: an empty string is ignored: remove it")),
        );
        self.label_warnings(&mut found);
        found.extend(
            (crate::rules::unknown_exceptions(&self.noise_filter_except).iter()).map(|id| {
                format!("noise_filter_except: `{id}` is not a noise drop of this version")
            }),
        );
        found.extend(one_underscore_variables().iter().map(|name| {
            let key = after_prefix(name, CASCADE_PREFIX).unwrap_or(name);
            format!("{name}: write it {ENV_PREFIX}__{key}, as one `_` is read only over a file")
        }));
        found
    }

    /// Label rules that do nothing, and techniques that label nothing.
    fn label_warnings(&self, found: &mut Vec<String>) {
        let sources = (self.sources.iter().flatten().enumerate())
            .map(|(i, source)| (format!("sources[{i}].filters"), source.filters()));
        let overridden = (self.discover.overrides.iter()).filter_map(|(id, fixed)| {
            let filters = fixed.filters.as_deref()?;
            Some((format!("discover.overrides.{id}.filters"), filters))
        });
        let everywhere = std::iter::once(("filters".to_owned(), self.filters.as_slice()));
        let defined = self.catalogue.entries().iter().flat_map(|entry| {
            let logs = entry.definition.logs.iter().enumerate();
            logs.flat_map(move |(i, log)| {
                let key = format!("service definition {}: logs[{i}]", entry.id);
                let profiles = (log.profiles.iter())
                    .map(|(name, rules)| (format!("{key}.profiles.{name}"), rules.as_slice()))
                    .collect::<Vec<_>>();
                std::iter::once((format!("{key}.filters"), log.filters.as_slice())).chain(profiles)
            })
        });
        for (key, rules) in (everywhere.chain(sources).chain(overridden)).chain(defined) {
            let label = |rule: &FilterSection| rule.action == FilterActionSection::Label;
            if !self.attack_labels
                && let Some(i) = rules.iter().position(label)
            {
                found.push(format!(
                    "{key}[{i}]: `label` does nothing until `attack_labels` is true"
                ));
            }
            found.extend(crate::attack::withdrawn(rules).into_iter().map(|(i, id)| {
                format!("{key}[{i}].techniques: MITRE retired {id} and named no replacement, so it labels nothing")
            }));
        }
    }

    fn sink_warnings(&self, key: &str, sink: &SinkSection, found: &mut Vec<String>) {
        match sink {
            SinkSection::Http(http) => {
                found.extend(proxy_warning(key, &http.proxy));
                let has_tls = http.endpoints.iter().any(|one| is_https(&one.url));
                found.extend(profile_warning(key, &http.tls, has_tls));
            }
            SinkSection::Otlp(otlp) => {
                let has_tls = is_https(&otlp.endpoint);
                found.extend(proxy_warning(key, &otlp.proxy));
                found.extend(profile_warning(key, &otlp.tls, has_tls));
            }
            SinkSection::Grpc(grpc) => {
                found.extend(profile_warning(key, &grpc.tls, is_https(&grpc.url)));
            }
            SinkSection::Syslog(syslog) => {
                let has_tls = syslog.transport != SyslogTransport::Tcp;
                found.extend(profile_warning(key, &syslog.tls, has_tls));
            }
            SinkSection::Routes(routes) => {
                for (i, route) in routes.routes.iter().enumerate() {
                    // A beacon's certificate is not the sink's, so its CA may not be either.
                    if !route.pin.is_empty()
                        && route.beacon.is_none()
                        && trusts_the_host(&route.sink)
                    {
                        found.push(format!(
                            "{key}.routes[{i}].pin: only the proof is held to it, and the sink takes a certificate from any CA this host trusts: set `tls.exclusive` on the sink, with the same files in `tls.extra_ca`"
                        ));
                    }
                    let key = format!("{key}.routes[{i}].sink");
                    if route.proof != ProofLevel::Static
                        && let SinkSection::Http(http) = &route.sink
                    {
                        found.extend(port_warning(&key, &http.endpoints));
                    }
                    let (_, refused) = crate::filter::RecordFilter::usable(
                        route.sink.filters(),
                        self.pipeline.allow_complex_filters,
                    );
                    found.extend(refused.into_iter().map(|(j, why)| {
                        format!("{key}.filters[{j}]: the rule is left out, as it can't run: {why}")
                    }));
                    self.sink_warnings(&key, &route.sink, found);
                }
            }
            SinkSection::Udp(_) | SinkSection::File(_) => {}
        }
    }

    fn validate_scrub(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let s = &self.scrub;
        if let Some(file) = &s.hash_key_file {
            check.absolute("scrub.hash_key_file", file)?;
            if s.redaction != RedactionSection::Hash {
                return Err(check.invalid(
                    "scrub.hash_key_file",
                    "goes with `redaction: hash`: masked tokens take no key",
                ));
            }
        }
        crate::scrub::check(s).map_err(|(key, why)| check.invalid(format!("scrub.{key}"), why))
    }

    fn validate_pipeline(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let p = &self.pipeline;
        check.at_least("pipeline.max_events", wide(p.max_events), wide(MIN_EVENTS))?;
        check.at_least("pipeline.max_bytes", wide(p.max_bytes), wide(MIN_BYTES))?;
        check.at_least(
            "pipeline.attempt_timeout_ms",
            p.attempt_timeout_ms,
            MIN_ATTEMPT_TIMEOUT_MS,
        )?;
        check.at_least(
            "pipeline.backoff_max_secs",
            p.backoff_max_secs,
            MIN_BACKOFF_MAX_SECS,
        )?;
        if p.cpu_cap_percent > MAX_CPU_CAP_PERCENT {
            return Err(check.invalid(
                "pipeline.cpu_cap_percent",
                format!(
                    "{} is not a percentage: 0 to {MAX_CPU_CAP_PERCENT}",
                    p.cpu_cap_percent
                ),
            ));
        }
        Ok(())
    }

    fn validate_sources(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let sources = self.sources.as_deref().unwrap_or_default();
        if self.sources.is_some() && sources.is_empty() {
            return Err(check.invalid(
                "sources",
                "an empty list collects nothing: leave `sources` out to detect them",
            ));
        }
        let mut names = HashSet::new();
        let mut spool_streams = HashSet::new();
        for (i, source) in sources.iter().enumerate() {
            let key = format!("sources[{i}]");
            check.filters(
                &format!("{key}.filters"),
                source.filters(),
                self.pipeline.allow_complex_filters,
            )?;
            let name = source.name();
            if name.is_empty() || !names.insert(name) {
                return Err(check.invalid(
                    format!("{key}.name"),
                    format!("`{name}` is empty or used twice"),
                ));
            }
            if name.contains(':') {
                return Err(check.invalid(
                    format!("{key}.name"),
                    format!("`{name}` has a `:`, which would let it take another source's cursors"),
                ));
            }
            match source {
                SourceSection::File(f) => Self::validate_file_source(check, &key, f)?,
                SourceSection::WindowsEventLog(w) => {
                    if w.channel.is_some() == w.query_list.is_some() {
                        return Err(
                            check.invalid(key, "give exactly one of `channel` and `query_list`")
                        );
                    }
                    if let Some(list) = &w.query_list {
                        check.absolute(&format!("{key}.query_list"), list)?;
                    }
                }
                SourceSection::Journald(j) => Self::validate_journald_source(check, &key, j)?,
                SourceSection::HyperiAudit(h) => {
                    if !spool_streams.insert(h.stream) {
                        return Err(check.invalid(
                            format!("{key}.stream"),
                            format!(
                                "`{}` is read by another source: both would send its records and write its cursor file",
                                h.stream.as_str()
                            ),
                        ));
                    }
                }
                SourceSection::UnifiedLog(u) => {
                    if u.predicate.as_deref().is_some_and(|p| p.trim().is_empty()) {
                        return Err(check.invalid(
                            format!("{key}.predicate"),
                            "an empty predicate reads the whole unified log: leave it out for the default",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_journald_source(
        check: &Checker<'_>,
        key: &str,
        j: &JournaldSection,
    ) -> Result<(), ConfigError> {
        for (i, entry) in j.matches.iter().enumerate() {
            let field_ok = |field: &str| {
                !field.starts_with(|c: char| c.is_ascii_digit())
                    && !field.is_empty()
                    && field
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            };
            if !entry
                .split_once('=')
                .is_some_and(|(field, _)| field_ok(field))
            {
                return Err(check.invalid(
                    format!("{key}.matches[{i}]"),
                    format!(
                        "`{entry}` is not `FIELD=value`, with the field in capitals, digits and `_`"
                    ),
                ));
            }
        }
        for (i, unit) in j.units.iter().enumerate() {
            let unit_ok = !unit.is_empty()
                && unit
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ":-_.\\@".contains(c));
            if !unit_ok {
                return Err(check.invalid(
                    format!("{key}.units[{i}]"),
                    format!("`{unit}` is not a unit name: letters, digits and `:-_.\\@` only"),
                ));
            }
        }
        Ok(())
    }

    fn validate_file_source(
        check: &Checker<'_>,
        key: &str,
        f: &FileSection,
    ) -> Result<(), ConfigError> {
        if f.paths.is_empty() {
            return Err(check.invalid(format!("{key}.paths"), "at least one path is needed"));
        }
        for (name, patterns) in [("include", &f.include), ("exclude", &f.exclude)] {
            for (j, pattern) in patterns.iter().enumerate() {
                Regex::new(pattern)
                    .map_err(|e| check.invalid(format!("{key}.{name}[{j}]"), e.to_string()))?;
            }
        }
        for (j, pattern) in f.paths.iter().enumerate() {
            glob::Pattern::new(pattern)
                .map_err(|e| check.invalid(format!("{key}.paths[{j}]"), e.to_string()))?;
        }
        check.at_least(&format!("{key}.poll_ms"), f.poll_ms, MIN_POLL_MS)?;
        check.at_least(&format!("{key}.scan_ms"), f.scan_ms, MIN_SCAN_MS)?;
        if f.scan_ms < f.poll_ms {
            return Err(check.invalid(
                format!("{key}.scan_ms"),
                format!("{} is below `poll_ms`, {}", f.scan_ms, f.poll_ms),
            ));
        }
        check.at_least(
            &format!("{key}.max_line_bytes"),
            wide(f.max_line_bytes),
            wide(MIN_LINE_BYTES),
        )?;
        if let Some(dataset) = &f.dataset {
            check_site_dataset(dataset).map_err(|m| check.invalid(format!("{key}.dataset"), m))?;
        }
        if let Some(m) = &f.multiline {
            Self::validate_multiline(check, &format!("{key}.multiline"), m)?;
        }
        if let FormatSection::Csv(csv) = &f.format {
            Self::validate_csv(check, &format!("{key}.format.csv"), csv)?;
        }
        Ok(())
    }

    pub(crate) fn validate_multiline(
        check: &Checker<'_>,
        key: &str,
        m: &MultilineSection,
    ) -> Result<(), ConfigError> {
        Regex::new(&m.start).map_err(|e| check.invalid(format!("{key}.start"), e.to_string()))?;
        check.at_least(
            &format!("{key}.max_lines"),
            wide(m.max_lines),
            wide(MIN_MULTILINE_LINES),
        )?;
        if m.max_lines > MAX_MULTILINE_LINES {
            return Err(check.invalid(
                format!("{key}.max_lines"),
                format!(
                    "{} is above the maximum, {MAX_MULTILINE_LINES}",
                    m.max_lines
                ),
            ));
        }
        check.at_least(
            &format!("{key}.max_wait_ms"),
            m.max_wait_ms,
            MIN_MULTILINE_WAIT_MS,
        )
    }

    pub(crate) fn validate_csv(
        check: &Checker<'_>,
        key: &str,
        csv: &CsvSection,
    ) -> Result<(), ConfigError> {
        if csv.header && !csv.columns.is_empty() {
            return Err(check.invalid(
                format!("{key}.columns"),
                "the header line names the fields: set `header: false` to name them here",
            ));
        }
        if !csv.header && csv.columns.is_empty() {
            return Err(check.invalid(
                format!("{key}.columns"),
                "needed when `header` is false: nothing else names the fields",
            ));
        }
        if csv.columns.iter().any(String::is_empty) {
            return Err(check.invalid(format!("{key}.columns"), "a column name is empty"));
        }
        let size: usize = csv.columns.iter().map(|c| c.len() + 2).sum();
        if size > MAX_NAMES_BYTES {
            return Err(check.invalid(
                format!("{key}.columns"),
                format!("{size} bytes of names is above the maximum, {MAX_NAMES_BYTES}"),
            ));
        }
        Ok(())
    }

    fn validate_discover(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let d = &self.discover;
        let known = |id: &str| self.catalogue.entry(id).is_some();
        let listed = match &d.services {
            ServiceSelection::List(ids) => ids.as_slice(),
            ServiceSelection::Keyword(_) => &[],
        };
        for (key, ids) in [
            ("discover.services", listed),
            ("discover.exclude", &d.exclude),
        ] {
            if let Some(id) = ids.iter().find(|id| !known(id)) {
                return Err(check.invalid(key, format!("`{id}` is not in the service catalogue")));
            }
        }
        for (id, fixed) in &d.overrides {
            if !known(id) {
                return Err(check.invalid(
                    format!("discover.overrides.{id}"),
                    format!("`{id}` is not in the service catalogue"),
                ));
            }
            if let Some(filters) = &fixed.filters {
                check.filters(
                    &format!("discover.overrides.{id}.filters"),
                    filters,
                    self.pipeline.allow_complex_filters,
                )?;
            }
            if let Some(profile) = &fixed.profile
                && let Some(entry) = self.catalogue.entry(id)
            {
                let names = entry.definition.profile_names();
                if !names.contains(&profile.as_str()) {
                    let known = if names.is_empty() {
                        "it has none".to_owned()
                    } else {
                        format!("it has {}", names.join(", "))
                    };
                    return Err(check.invalid(
                        format!("discover.overrides.{id}.profile"),
                        format!("`{profile}` is not a profile of `{id}`: {known}"),
                    ));
                }
            }
            if let Some(dataset) = &fixed.dataset {
                check_site_dataset(dataset)
                    .map_err(|m| check.invalid(format!("discover.overrides.{id}.dataset"), m))?;
            }
            if let Some(config) = &fixed.config {
                check.absolute(&format!("discover.overrides.{id}.config"), config)?;
            }
            for (j, pattern) in fixed.paths.iter().enumerate() {
                glob::Pattern::new(pattern).map_err(|e| {
                    check.invalid(format!("discover.overrides.{id}.paths[{j}]"), e.to_string())
                })?;
            }
        }
        if d.is_on() && d.rescan_secs < 10 {
            return Err(check.invalid("discover.rescan_secs", "rescan at most every 10 seconds"));
        }
        Ok(())
    }

    fn validate_metrics(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let m = &self.metrics;
        check.at_least(
            "metrics.interval_secs",
            m.interval_secs,
            MIN_METRICS_INTERVAL_SECS,
        )?;
        if m.interval_secs > MAX_METRICS_INTERVAL_SECS {
            let secs = m.interval_secs;
            let why = format!("{secs} is above the maximum, {MAX_METRICS_INTERVAL_SECS}");
            return Err(check.invalid("metrics.interval_secs", why));
        }
        if let Some(otlp) = &m.otlp {
            Self::validate_otlp(check, "metrics.otlp", otlp)?;
            if !otlp.filters.is_empty() {
                return Err(check.invalid(
                    "metrics.otlp.filters",
                    "filter rules apply to records, and metrics are not records",
                ));
            }
        }
        if m.enabled == Some(true) && m.otlp.is_none() && !matches!(self.sink, SinkSection::Otlp(_))
        {
            return Err(check.invalid(
                "metrics.enabled",
                "metrics have nowhere to go: set metrics.otlp to a collector, or make the sink an OTLP sink with sink.type: otlp",
            ));
        }
        Self::validate_services(check, &m.services)?;
        let (filesystems, interfaces) = (&m.host.filesystems, &m.host.interfaces);
        for (key, patterns) in [
            ("metrics.host.disks.include", &m.host.disks.include),
            ("metrics.host.disks.exclude", &m.host.disks.exclude),
            (
                "metrics.host.filesystems.include_mountpoints",
                &filesystems.include_mountpoints,
            ),
            (
                "metrics.host.filesystems.exclude_mountpoints",
                &filesystems.exclude_mountpoints,
            ),
            (
                "metrics.host.filesystems.include_types",
                &filesystems.include_types,
            ),
            (
                "metrics.host.filesystems.exclude_types",
                &filesystems.exclude_types,
            ),
            ("metrics.host.interfaces.include", &interfaces.include),
            ("metrics.host.interfaces.exclude", &interfaces.exclude),
        ] {
            for (j, pattern) in patterns.iter().enumerate() {
                glob::Pattern::new(pattern)
                    .map_err(|e| check.invalid(format!("{key}[{j}]"), e.to_string()))?;
            }
        }
        Ok(())
    }

    fn validate_services(
        check: &Checker<'_>,
        services: &ServiceMetricsSection,
    ) -> Result<(), ConfigError> {
        if services.enabled && cfg!(target_os = "macos") {
            return Err(check.invalid(
                "metrics.services.enabled",
                "the agent reads no service's metrics on macOS",
            ));
        }
        if services.scrape.len() > MOST_SCRAPED {
            return Err(check.invalid(
                "metrics.services.scrape",
                format!("at most {MOST_SCRAPED} endpoints"),
            ));
        }
        let mut names = HashSet::new();
        for (n, one) in services.scrape.iter().enumerate() {
            let key = |leaf| format!("metrics.services.scrape[{n}].{leaf}");
            let name = one.name.as_str();
            let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
            if name.is_empty()
                || !name.chars().all(fits)
                || name.starts_with('-')
                || name.ends_with('-')
            {
                let why = "lower case letters, digits and hyphens, with no hyphen first or last";
                return Err(check.invalid(key("name"), why));
            }
            if matches!(name, "host" | "agent" | crate::otlp_sink::SERVICE_NAME) {
                return Err(check.invalid(key("name"), format!("`{name}` is the agent's own")));
            }
            if !names.insert(name) {
                return Err(check.invalid(key("name"), format!("`{name}` is there twice")));
            }
            if name.len() > MOST_NAME {
                let why = format!("at most {MOST_NAME} characters");
                return Err(check.invalid(key("name"), why));
            }
            let fields = BTreeSet::from([("name".to_owned(), name.to_owned())]);
            if !crate::scrub::secret_fields(fields).is_empty() {
                let why = "it is a credential, and every figure is sent with it";
                return Err(check.invalid(key("name"), why));
            }
            let pages = loopback_pages(&one.url).map_err(|why| check.invalid(key("url"), why))?;
            // As it is asked for, where a letter can take 12 characters.
            if pages.iter().any(|page| page.path.len() > MOST_URL) {
                let why = format!("at most {MOST_URL} characters");
                return Err(check.invalid(key("url"), why));
            }
        }
        Ok(())
    }

    fn validate_sink(
        check: &Checker<'_>,
        key: &str,
        sink: &SinkSection,
    ) -> Result<(), ConfigError> {
        match sink {
            SinkSection::Http(h) => Self::validate_http(check, key, h),
            SinkSection::Syslog(s) => Self::validate_syslog(check, key, s),
            SinkSection::Grpc(g) => Self::validate_grpc(check, key, g),
            SinkSection::Otlp(o) => Self::validate_otlp(check, key, o),
            SinkSection::Udp(u) => Self::validate_udp(check, key, u),
            SinkSection::File(f) => check.absolute(&format!("{key}.path"), &f.path),
            SinkSection::Routes(r) => route::validate(check, key, r, &|key, sink| {
                Self::validate_sink(check, key, sink)
            }),
        }
    }

    fn validate_http(check: &Checker<'_>, sink: &str, h: &HttpSection) -> Result<(), ConfigError> {
        if h.endpoints.is_empty() {
            return Err(check.invalid(
                format!("{sink}.endpoints"),
                "at least one endpoint is needed",
            ));
        }
        for (i, e) in h.endpoints.iter().enumerate() {
            let key = format!("{sink}.endpoints[{i}].url");
            let shown = shown_url(&e.url);
            match Url::parse(&e.url) {
                Ok(url) if url.scheme() == "https" => {}
                Ok(url) if url.scheme() == "http" && is_loopback(&url) => {}
                Ok(url) if url.scheme() == "http" => {
                    return Err(check.invalid(
                        key,
                        format!("`{shown}` sends the credentials in clear: use https, or a loopback address"),
                    ));
                }
                // What doesn't parse can't be split from its credentials, so it isn't shown.
                _ => return Err(check.invalid(key, "not an http(s) URL")),
            }
            check.direct(sink, &h.proxy, &e.url)?;
            let url_credentials = Url::parse(&e.url)
                .is_ok_and(|url| !url.username().is_empty() || url.password().is_some());
            if url_credentials && !matches!(e.auth, AuthSection::None) {
                return Err(check.invalid(
                    key,
                    format!("`{shown}` has credentials in its URL and an `auth` as well: use one"),
                ));
            }
            let file = match &e.auth {
                AuthSection::Basic {
                    password_file: Some(file),
                    ..
                } => Some(("password_file", file)),
                AuthSection::Bearer {
                    token_file: Some(file),
                    ..
                } => Some(("token_file", file)),
                _ => None,
            };
            if let Some((name, file)) = file {
                check.absolute(&format!("{sink}.endpoints[{i}].auth.{name}"), file)?;
            }
        }
        if h.delivered_status.is_empty() {
            return Err(check.invalid(
                format!("{sink}.delivered_status"),
                "an empty list never counts a delivery",
            ));
        }
        if let Some(code) = h
            .delivered_status
            .iter()
            .find(|c| !(200..=599).contains(*c))
        {
            return Err(check.invalid(
                format!("{sink}.delivered_status"),
                format!("{code} is not an HTTP status: 200 to 599"),
            ));
        }
        check.tls(&format!("{sink}.tls"), &h.tls)
    }

    fn validate_grpc(check: &Checker<'_>, sink: &str, g: &GrpcSection) -> Result<(), ConfigError> {
        let shown = shown_url(&g.url);
        match Url::parse(&g.url) {
            Ok(url) if url.scheme() == "https" && url.host_str().is_some() => {
                check.tls(&format!("{sink}.tls"), &g.tls)?;
            }
            Ok(url) if url.scheme() == "http" && is_loopback(&url) && names_port(&url, &g.url) => {
                if !g.tls.is_default() {
                    return Err(
                        check.invalid(format!("{sink}.tls"), "applies only to an https:// URL")
                    );
                }
            }
            Ok(url) if url.scheme() == "http" => {
                return Err(check.invalid(
                    format!("{sink}.url"),
                    format!("`{shown}`: plain http:// is for a loopback address with a port. Use https://"),
                ));
            }
            _ => {
                return Err(check.invalid(format!("{sink}.url"), "not an http or https URL"));
            }
        }
        if g.connect_timeout_ms < 100 {
            return Err(check.invalid(format!("{sink}.connect_timeout_ms"), "at least 100"));
        }
        Ok(())
    }

    fn validate_otlp(check: &Checker<'_>, sink: &str, o: &OtlpSection) -> Result<(), ConfigError> {
        let shown = shown_url(&o.endpoint);
        match Url::parse(&o.endpoint) {
            Ok(url) if url.scheme() == "https" && url.host_str().is_some() => {
                check.tls(&format!("{sink}.tls"), &o.tls)?;
            }
            Ok(url) if url.scheme() == "http" && is_loopback(&url) => {
                if !o.tls.is_default() {
                    return Err(check.invalid(
                        format!("{sink}.tls"),
                        "applies only to an https:// endpoint",
                    ));
                }
            }
            Ok(url) if url.scheme() == "http" => {
                return Err(check.invalid(
                    format!("{sink}.endpoint"),
                    format!("`{shown}`: plain http:// is for a loopback address. Use https://"),
                ));
            }
            _ => {
                return Err(check.invalid(format!("{sink}.endpoint"), "not an http or https URL"));
            }
        }
        check.direct(sink, &o.proxy, &o.endpoint)?;
        let mut names = HashSet::new();
        for (name, file) in &o.header_files {
            let key = format!("{sink}.header_files.{name}");
            check.absolute(&format!("{key}.path"), &file.path)?;
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(check.invalid(key, "is there twice, as header names ignore case"));
            }
            if o.headers.keys().any(|one| one.eq_ignore_ascii_case(name)) {
                return Err(check.invalid(key, "is in `headers` as well: use one"));
            }
        }
        if o.timeout_ms < 100 {
            return Err(check.invalid(format!("{sink}.timeout_ms"), "at least 100"));
        }
        Ok(())
    }

    fn validate_syslog(
        check: &Checker<'_>,
        sink: &str,
        s: &SyslogSection,
    ) -> Result<(), ConfigError> {
        let host = check.host_of(&format!("{sink}.address"), &s.address)?;
        if s.transport == SyslogTransport::Tcp
            && !s.allow_insecure_transport
            && !is_loopback_host(host)
        {
            return Err(check.invalid(
                format!("{sink}.transport"),
                format!(
                    "`{}`: plain TCP is for a loopback address. Use `transport: tls`, or set `allow_insecure_transport: true` for a network that protects the traffic",
                    s.address
                ),
            ));
        }
        if s.facility > MAX_FACILITY {
            return Err(check.invalid(
                format!("{sink}.facility"),
                format!("{} is not a facility: 0 to {MAX_FACILITY}", s.facility),
            ));
        }
        if s.max_message_bytes < MIN_MESSAGE_BYTES {
            return Err(check.invalid(
                format!("{sink}.max_message_bytes"),
                format!("at least {MIN_MESSAGE_BYTES}, so that the agent's own records fit"),
            ));
        }
        if s.transport == SyslogTransport::Tcp && !s.tls.is_default() {
            return Err(check.invalid(format!("{sink}.tls"), "TLS settings need `transport: tls`"));
        }
        check.tls(&format!("{sink}.tls"), &s.tls)
    }

    fn validate_udp(check: &Checker<'_>, sink: &str, u: &UdpSection) -> Result<(), ConfigError> {
        let host = check.host_of(&format!("{sink}.address"), &u.address)?;
        if !u.allow_insecure_transport && !is_loopback_host(host) {
            return Err(check.invalid(
                format!("{sink}.allow_insecure_transport"),
                format!(
                    "`{}`: UDP is neither signed nor encrypted. Set it to true for a network that protects the traffic",
                    u.address
                ),
            ));
        }
        check.at_least(
            &format!("{sink}.max_message_bytes"),
            wide(u.max_message_bytes),
            wide(MIN_MESSAGE_BYTES),
        )
    }

    /// What every record carries from the config.
    fn labels(&self) -> Labels {
        Labels {
            tags: self.agent.tags.clone(),
            fields: self.agent.fields.clone(),
        }
    }

    /// A batch that takes longer to send than one attempt has is sent again for ever.
    fn validate_udp_rate(&self, check: &Checker<'_>) -> Result<(), ConfigError> {
        let SinkSection::Udp(udp) = &self.sink else {
            return Ok(());
        };
        let p = &self.pipeline;
        // A batch's JSON can be twice the estimate, and the record that fills it any size.
        let labels = serde_json::to_vec(&self.labels()).map_or(0, |json| json.len());
        let data = wide(p.max_bytes)
            .saturating_add(wide(p.max_events).saturating_mul(wide(labels)))
            .saturating_mul(2)
            .saturating_add(wide(udp.max_message_bytes));
        let piece = wide(udp.datagram_bytes.saturating_sub(UDP_PIECE_HEAD).max(1));
        let on_wire = wide(udp.datagram_bytes).saturating_add(UDP_WIRE_BYTES);
        let burst = u64::from(udp.burst_packets);
        // Records of just over half a message go one to each.
        let messages = (data
            .div_ceil(wide(udp.max_message_bytes).max(1))
            .saturating_mul(2))
        .min(wide(p.max_events));
        let packets = data.div_ceil(piece).saturating_add(messages);
        let repair = (packets.saturating_mul(udp.repair_percent.into()) / 100)
            .saturating_add(packets.min(messages.saturating_mul(burst)))
            .saturating_add(messages.saturating_mul(UDP_SPARE_PACKETS));
        // The repair packets of the batch before can go first.
        let least = packets
            .saturating_add(repair.saturating_mul(2))
            .saturating_mul(on_wire)
            .saturating_mul(1000)
            .div_ceil(p.attempt_timeout_ms.max(1));
        if udp.rate_bytes_per_sec < least {
            return Err(check.invalid(
                "sink.rate_bytes_per_sec",
                format!(
                    "{} is below {least}, what the largest batch needs to go in one attempt. For a slower link lower `sink.max_message_bytes` ({}) and `pipeline.max_bytes` ({}), or raise `pipeline.attempt_timeout_ms` ({})",
                    udp.rate_bytes_per_sec, udp.max_message_bytes, p.max_bytes, p.attempt_timeout_ms
                ),
            ));
        }
        if (burst * 2).saturating_mul(on_wire)
            > udp.rate_bytes_per_sec.saturating_mul(MAX_UDP_REPAIR_SECS)
        {
            return Err(check.invalid(
                "sink.burst_packets",
                format!(
                    "{burst} packets take over {} seconds at `sink.rate_bytes_per_sec` ({}). Lower it or raise the rate",
                    MAX_UDP_REPAIR_SECS / 2,
                    udp.rate_bytes_per_sec
                ),
            ));
        }
        Ok(())
    }

    /// Reads each credential the config names by file.
    fn resolve_secrets(&mut self, file: &str) -> Result<(), ConfigError> {
        let mut https = Vec::new();
        match &mut self.sink {
            SinkSection::Http(http) => https.push(("sink".to_owned(), http)),
            SinkSection::Routes(routes) => {
                for (i, route) in routes.routes.iter_mut().enumerate() {
                    if let SinkSection::Http(http) = &mut route.sink {
                        https.push((format!("sink.routes[{i}].sink"), http));
                    }
                }
            }
            _ => {}
        }
        for (sink, http) in https {
            Self::resolve_http_secrets(file, &sink, http)?;
        }
        if let Some(path) = &self.scrub.hash_key_file {
            let invalid = |message: String| ConfigError::Invalid {
                file: file.to_owned(),
                key: "scrub.hash_key_file".into(),
                message,
            };
            let text = read_secret_file(path).map_err(|e| invalid(e.to_string()))?;
            let named = |why: &str| invalid(format!("`{}` {why}", path.display()));
            self.scrub.hash_key = Some(
                crate::scrub::Key::new(text)
                    .map_err(|why| named(&why))?
                    .ok_or_else(|| named("holds no key"))?,
            );
        }
        Ok(())
    }

    fn resolve_http_secrets(
        file: &str,
        sink: &str,
        http: &mut HttpSection,
    ) -> Result<(), ConfigError> {
        for (i, endpoint) in http.endpoints.iter_mut().enumerate() {
            endpoint
                .auth
                .resolve()
                .map_err(|(field, message)| ConfigError::Invalid {
                    file: file.to_owned(),
                    key: if field.is_empty() {
                        format!("{sink}.endpoints[{i}].auth")
                    } else {
                        format!("{sink}.endpoints[{i}].auth.{field}")
                    },
                    message,
                })?;
        }
        Ok(())
    }

    /// The client certificate files the sink uses, each once. A routes sink gives every route's.
    /// Not that of `metrics.otlp`, whose connection keeps the certificate it started with through
    /// a reload.
    #[must_use]
    pub fn client_identities(&self) -> Vec<PathBuf> {
        let mut sections = Vec::new();
        tls_sections(&self.sink, &mut sections);
        let mut paths: Vec<PathBuf> = Vec::new();
        for path in sections
            .iter()
            .filter_map(|tls| tls.client_identity.as_ref())
        {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        paths
    }

    /// Each certificate, key and query list file the config names and holds no content of.
    #[must_use]
    pub fn named_files(&self) -> BTreeSet<PathBuf> {
        let mut sections = Vec::new();
        tls_sections(&self.sink, &mut sections);
        let collector = self.metrics.otlp.as_ref();
        let collector = collector.filter(|_| self.metrics.is_on());
        sections.extend(collector.map(|otlp| &otlp.tls));
        let mut files = BTreeSet::new();
        for tls in sections {
            files.extend(tls.extra_ca.iter().chain(&tls.client_identity).cloned());
        }
        if let SinkSection::Routes(routes) = &self.sink {
            files.extend(routes.routes.iter().flat_map(|route| route.pin.clone()));
        }
        files.extend(self.scrub.hash_key_file.clone());
        for source in self.sources.iter().flatten() {
            if let SourceSection::WindowsEventLog(log) = source {
                files.extend(log.query_list.clone());
            }
        }
        files
    }

    /// The pipeline tuning.
    #[must_use]
    pub fn pipeline_config(&self) -> PipelineConfig {
        let p = &self.pipeline;
        PipelineConfig {
            max_events: p.max_events.max(MIN_EVENTS),
            max_bytes: p.max_bytes.max(MIN_BYTES),
            max_wait: Duration::from_millis(p.max_wait_ms),
            attempt_timeout: Duration::from_millis(
                p.attempt_timeout_ms.max(MIN_ATTEMPT_TIMEOUT_MS),
            ),
            backoff_max: Duration::from_secs(p.backoff_max_secs.max(MIN_BACKOFF_MAX_SECS)),
            sink_failing_after: Duration::from_secs(p.sink_failing_secs),
            transport: self.sink.kind(),
            labels: Interned::new(self.labels()),
            tagging: Tagging {
                routing: self.agent.routing_tags,
                detail: None,
            },
            memory: (p.memory_limit_mb > 0).then(|| Arc::new(MemoryGate::new(p.memory_limit_mb))),
            ..PipelineConfig::default()
        }
    }

    /// The reject file, beside the cursors under `state_dir`.
    #[must_use]
    pub fn reject_file(state_dir: &Path) -> NdjsonFile {
        NdjsonFile::new(
            state_dir.join("rejects.ndjson"),
            // 30 MB at most, the oldest rotated file dropped first.
            Rotation {
                max_bytes: 10 << 20,
                keep: 2,
            },
        )
    }

    /// Where cursors are stored under `state_dir`.
    #[must_use]
    pub fn cursor_dir(state_dir: &Path) -> PathBuf {
        state_dir.join("cursors")
    }

    /// The spool under `state_dir`, when it is on.
    #[must_use]
    pub fn spool_config(&self, state_dir: &Path) -> Option<SpoolConfig> {
        let spool = &self.spool;
        spool.enabled.then(|| SpoolConfig {
            dir: state_dir.join("spool"),
            max_bytes: spool.max_mb.max(MIN_SPOOL_MB).saturating_mul(1 << 20),
            sync_interval: Duration::from_millis(spool.sync_interval_ms.max(MIN_SPOOL_SYNC_MS)),
            segment_bytes: SEGMENT_BYTES,
        })
    }
}

/// A file the agent reads by default that `paths` take in under no name of its own.
fn hidden_dataset(paths: &[String]) -> Option<&'static str> {
    if tags::files(paths) != tags::sources().custom_file {
        return None;
    }
    let mut patterns = paths.iter().filter_map(|p| glob::Pattern::new(p).ok());
    patterns.find_map(|pattern| tags::default_files(&pattern).next())
}

impl FileSection {
    /// Whether one of its globs matches `path`.
    #[must_use]
    pub fn takes(&self, path: &str) -> bool {
        let mut globs = self.paths.iter().filter_map(|p| glob::Pattern::new(p).ok());
        globs.any(|glob| glob.matches(path))
    }

    /// A source reading `paths` with every other setting at its default.
    #[must_use]
    pub fn new(name: impl Into<String>, paths: Vec<String>) -> Self {
        Self {
            name: name.into(),
            paths,
            include: Vec::new(),
            exclude: Vec::new(),
            start: StartSection::default(),
            poll_ms: default_poll_ms(),
            scan_ms: default_scan_ms(),
            max_line_bytes: default_max_line_bytes(),
            max_events_per_sec: None,
            follow_symlinks: false,
            ignore_older_secs: None,
            clean_removed_secs: default_clean_removed_secs(),
            encoding: EncodingSection::default(),
            identity: IdentitySection::default(),
            multiline: None,
            format: FormatSection::default(),
            filters: Vec::new(),
            owners: Vec::new(),
            dataset: None,
        }
    }

    /// The source settings, stamped with this host and agent.
    ///
    /// # Panics
    ///
    /// Never for a config that passed [`AgentConfig::load`], which compiled every pattern.
    #[must_use]
    #[expect(clippy::expect_used, reason = "patterns were compiled by validate")]
    pub fn to_tail_config(&self, host: &Host, agent: &AgentInfo) -> FileTailConfig {
        let compile = |p: &String| Regex::new(p).expect("validated at load");
        FileTailConfig {
            name: self.name.clone(),
            paths: self.paths.clone(),
            include: self.include.iter().map(compile).collect(),
            exclude: self.exclude.iter().map(compile).collect(),
            poll: Duration::from_millis(self.poll_ms.max(MIN_POLL_MS)),
            scan: Duration::from_millis(self.scan_ms.max(self.poll_ms).max(MIN_SCAN_MS)),
            start: match self.start {
                StartSection::Now => Start::Now,
                StartSection::Oldest => Start::Oldest,
            },
            max_line_bytes: self.max_line_bytes.max(MIN_LINE_BYTES),
            release_after_idle_polls: idle_polls(RELEASE_IDLE_MS, self.poll_ms),
            close_after_idle_polls: idle_polls(CLOSE_IDLE_MS, self.poll_ms),
            links: if self.follow_symlinks {
                Links::Follow
            } else {
                Links::Skip
            },
            max_events_per_sec: self.max_events_per_sec,
            owners: self.owners.clone(),
            dataset: self
                .dataset
                .as_deref()
                .map_or_else(|| tags::files(&self.paths), Dataset::named),
            ignore_older: self.ignore_older_secs.map(Duration::from_secs),
            clean_removed: Duration::from_secs(self.clean_removed_secs),
            encoding: match self.encoding {
                EncodingSection::Auto => Encoding::Auto,
                EncodingSection::Utf8 => Encoding::Utf8,
                EncodingSection::Utf16Le => Encoding::Utf16Le,
                EncodingSection::Utf16Be => Encoding::Utf16Be,
                code_page => code_page
                    .code_page()
                    .and_then(Charset::for_label)
                    .map_or(Encoding::Utf8, Encoding::CodePage),
            },
            identity: match self.identity {
                IdentitySection::Auto => Identity::Auto,
                IdentitySection::Native => Identity::Native,
                IdentitySection::Fingerprint => Identity::Fingerprint,
            },
            multiline: self.multiline.as_ref().map(|m| Multiline {
                start: Regex::new(&m.start).expect("validated at load"),
                max_lines: m.max_lines.max(MIN_MULTILINE_LINES),
                max_wait: Duration::from_millis(m.max_wait_ms.max(MIN_MULTILINE_WAIT_MS)),
            }),
            piece_wait: Duration::from_millis(crate::file_tail::DEFAULT_MAX_WAIT_MS),
            facts: None,
            format: match &self.format {
                FormatSection::Plain => Format::Plain,
                FormatSection::W3c => Format::W3c,
                FormatSection::Csv(csv) => Format::Csv {
                    columns: (!csv.header).then(|| csv.columns.clone()),
                },
                FormatSection::Cri => Format::Cri,
                FormatSection::DockerJson => Format::DockerJson,
                FormatSection::WindowsDnsDebug(dns) => Format::WindowsDnsDebug {
                    date_order: match dns.date_order {
                        DateOrderSection::Mdy => DateOrder::Mdy,
                        DateOrderSection::Dmy => DateOrder::Dmy,
                        DateOrderSection::Ymd => DateOrder::Ymd,
                    },
                },
            },
            host: host.clone(),
            agent: agent.clone(),
        }
    }
}

impl HttpSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> HttpSinkConfig {
        let endpoints = self
            .endpoints
            .iter()
            .map(|e| Endpoint {
                url: e.url.clone(),
                auth: match &e.auth {
                    AuthSection::None => Auth::None,
                    AuthSection::Basic { user, password, .. } => Auth::Basic {
                        user: user.clone(),
                        password: password.clone().unwrap_or_default(),
                    },
                    AuthSection::Bearer { token, .. } => {
                        Auth::Bearer(token.clone().unwrap_or_default())
                    }
                },
            })
            .collect();
        HttpSinkConfig {
            endpoints,
            body: match self.body {
                BodySection::Events => Body::EventsObject,
                BodySection::Array => Body::Array,
                BodySection::Ndjson => Body::Ndjson,
            },
            gzip: self.gzip,
            delivered_status: self.delivered_status.clone(),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            tls: self.tls.to_settings(),
            proxy: match self.proxy.trim() {
                "none" => ProxySetting::None,
                "system" => ProxySetting::System,
                url => ProxySetting::Url(url.to_owned()),
            },
        }
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

const fn default_poll_ms() -> u64 {
    1000
}

const fn default_scan_ms() -> u64 {
    10_000
}

const fn default_multiline_lines() -> usize {
    500
}

const fn default_multiline_wait_ms() -> u64 {
    DEFAULT_MAX_WAIT_MS
}

const fn default_clean_removed_secs() -> u64 {
    72 * 3600
}

const fn default_max_line_bytes() -> usize {
    1 << 20
}

const fn default_true() -> bool {
    true
}

fn default_delivered_status() -> Vec<u16> {
    vec![200, 201, 204]
}

fn default_proxy() -> String {
    "none".into()
}

const fn default_rotate_bytes() -> u64 {
    100 << 20
}

const fn default_keep() -> u32 {
    5
}

const fn default_facility() -> u8 {
    16
}

const fn default_max_message_bytes() -> usize {
    64 * 1024
}

const fn default_udp_rate() -> u64 {
    1_250_000
}

fn default_udp_datagram() -> usize {
    UdpConfig::default().datagram_bytes
}

fn default_udp_message() -> usize {
    UdpConfig::default().max_message_bytes
}

fn default_udp_repair() -> u8 {
    UdpConfig::default().repair_percent
}

fn default_udp_burst() -> u16 {
    UdpConfig::default().burst_packets
}

/// The keys in a sink section that its type doesn't take, as `at.<key>`.
///
/// The sink sections take unknown keys, so a policy or environment override can switch the sink's
/// type over the file's own sink. The file's sink is checked here instead, against its own type.
fn unknown_sink_keys(sink: &serde_json::Value, at: &str) -> Vec<String> {
    use serde::de::IntoDeserializer;
    let Some(mut body) = sink.as_object().cloned() else {
        return Vec::new();
    };
    let kind = body.remove("type");
    let mut unknown = Vec::new();
    let value = serde_json::Value::Object(body);
    let mut note = |path: serde_ignored::Path<'_>| unknown.push(format!("{at}.{path}"));
    let de = value.clone().into_deserializer();
    // A section that doesn't parse is reported by the full read.
    let _ = match kind.as_ref().and_then(serde_json::Value::as_str) {
        Some("http") => serde_ignored::deserialize::<_, _, HttpSection>(de, &mut note).map(drop),
        Some("syslog") => {
            serde_ignored::deserialize::<_, _, SyslogSection>(de, &mut note).map(drop)
        }
        Some("grpc") => serde_ignored::deserialize::<_, _, GrpcSection>(de, &mut note).map(drop),
        Some("otlp") => serde_ignored::deserialize::<_, _, OtlpSection>(de, &mut note).map(drop),
        Some("udp") => serde_ignored::deserialize::<_, _, UdpSection>(de, &mut note).map(drop),
        Some("file") => {
            serde_ignored::deserialize::<_, _, FileSinkSection>(de, &mut note).map(drop)
        }
        Some("routes") => {
            serde_ignored::deserialize::<_, _, RoutesSection>(de, &mut note).map(drop)
        }
        _ => Ok(()),
    };
    if let Some(routes) = value.get("routes").and_then(serde_json::Value::as_array) {
        for (i, route) in routes.iter().enumerate() {
            if let Some(sink) = route.get("sink") {
                unknown.extend(unknown_sink_keys(sink, &format!("{at}.routes.{i}.sink")));
            }
        }
    }
    unknown
}

/// The keys in a `metrics` section's `otlp` destination that an OTLP section doesn't take, as
/// `metrics.otlp.<key>`. An OTLP section reads leniently, so a key from policy or the
/// environment is checked here, as the sink's is.
fn unknown_metrics_otlp_keys(metrics: &serde_json::Value) -> Vec<String> {
    use serde::de::IntoDeserializer;
    let Some(otlp) = metrics.get("otlp") else {
        return Vec::new();
    };
    let mut unknown = Vec::new();
    let mut note = |path: serde_ignored::Path<'_>| unknown.push(format!("metrics.otlp.{path}"));
    // A section that doesn't parse is reported by the full read.
    let _ = serde_ignored::deserialize::<_, _, OtlpSection>(
        otlp.clone().into_deserializer(),
        &mut note,
    );
    unknown
}

/// Why a `tls` section at the top of the config does nothing.
const RETIRED_TLS: &str =
    "retired: a sink that needs TLS 1.2 sets `tls.exception` with `versions: tls12`";

/// Whether a source reading `pattern` reads what `sink` writes, its rotated files included.
fn reads_back(pattern: &str, sink: &FileSinkSection) -> bool {
    let options = glob::MatchOptions {
        case_sensitive: !cfg!(windows),
        require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    let mut rotated = sink.path.clone().into_os_string();
    rotated.push(".1");
    glob::Pattern::new(pattern).is_ok_and(|pattern| {
        pattern.matches_path_with(&sink.path, options)
            || (sink.keep > 0 && pattern.matches_path_with(Path::new(&rotated), options))
    })
}

fn is_https(url: &str) -> bool {
    Url::parse(url).is_ok_and(|url| url.scheme() == "https")
}

/// Whether `text`, which parses as the http:// `url`, gives a port. The parser drops an 80.
pub(crate) fn names_port(url: &Url, text: &str) -> bool {
    let after = text.split_once("://").map_or(text, |(_, after)| after);
    let host = after.split(['/', '?', '#']).next().unwrap_or(after);
    let port = host.trim_end().rsplit_once(':').map(|(_, port)| port);
    url.port().is_some() || port.is_some_and(|port| port.parse::<u16>().is_ok())
}

/// Why the TLS profile at `key` does nothing, where the sink has no TLS.
fn profile_warning(key: &str, tls: &TlsSection, has_tls: bool) -> Option<String> {
    (!has_tls && tls.profile != TlsProfile::default()).then(|| {
        format!("{key}.tls.profile: it does nothing, as this connection has no TLS: remove it")
    })
}

/// The file in the way of a folder at `path`, when there is one.
fn no_folder(path: &Path) -> Option<&Path> {
    let (at, found) = path
        .ancestors()
        .find_map(|at| Some((at, at.metadata().ok()?)))?;
    (!found.is_dir()).then_some(at)
}

/// Whether `sink` has TLS and takes a certificate from any CA the host trusts.
fn trusts_the_host(sink: &SinkSection) -> bool {
    match sink {
        SinkSection::Http(http) => {
            !http.tls.exclusive && http.endpoints.iter().any(|one| is_https(&one.url))
        }
        SinkSection::Grpc(grpc) => !grpc.tls.exclusive && is_https(&grpc.url),
        SinkSection::Otlp(otlp) => !otlp.tls.exclusive && is_https(&otlp.endpoint),
        SinkSection::Syslog(syslog) => {
            !syslog.tls.exclusive && syslog.transport != SyslogTransport::Tcp
        }
        SinkSection::Udp(_) | SinkSection::File(_) | SinkSection::Routes(_) => false,
    }
}

/// Why an endpoint with no port of its own is not reached on its scheme's: a proven route
/// connects it to the port proved, which is the first endpoint's.
fn port_warning(key: &str, endpoints: &[EndpointSection]) -> Option<String> {
    let port = |one: &EndpointSection| Url::parse(&one.url).ok()?.port_or_known_default();
    let first = port(endpoints.first()?)?;
    let (n, _) = endpoints.iter().enumerate().find(|(_, one)| {
        let named = Url::parse(&one.url).is_ok_and(|url| url.port().is_some());
        !named && port(one).is_some_and(|port| port != first)
    })?;
    Some(format!(
        "{key}.endpoints[{n}].url: it is reached on the first endpoint's port, {first}, and not on its own: give every endpoint the same port"
    ))
}

/// Why `proxy` at `key` may not be what was meant. The value can hold a password, so it is not
/// shown.
fn proxy_warning(key: &str, proxy: &str) -> Option<String> {
    let why = match proxy {
        "none" | "system" => return None,
        url if url.contains("://") => return None,
        blank if blank.trim().is_empty() => "is blank, so requests go direct",
        _ => "has no `http://`, so it is taken as the name of a proxy host",
    };
    Some(format!(
        "{key}.proxy: the value {why}: give `none`, `system` or an http:// URL"
    ))
}

/// The value `cascade` holds at `key`, when it holds one.
fn section<T: serde::de::DeserializeOwned>(
    cascade: &scalo::config::Config,
    key: &str,
    file: &str,
) -> Result<Option<T>, ConfigError> {
    if !cascade.contains(key) {
        return Ok(None);
    }
    cascade
        .unmarshal_key(key)
        .map(Some)
        .map_err(|e| cascade_error(file, e))
}

/// The variables that name a setting with one `_` after the prefix, not the documented two. A
/// name with no `__` counts only where it is a key of the config, as the installer has its own.
fn one_underscore_variables() -> Vec<String> {
    let mut found: Vec<String> = std::env::vars_os()
        .filter_map(|(name, value)| {
            let name = name.into_string().ok()?;
            let key = after_prefix(&name, CASCADE_PREFIX)?;
            let set = is_taken(&value)
                && !key.starts_with('_')
                && (key.contains("__") || is_top_level_key(&key.to_lowercase()));
            set.then_some(name)
        })
        .collect();
    found.sort();
    found
}

/// Whether scalo takes a variable's value, as it passes over one that is empty or isn't text.
fn is_taken(value: &std::ffi::OsStr) -> bool {
    value.to_str().is_some_and(|text| !text.is_empty())
}

/// What follows `prefix` in a variable's name, in any letter case, as scalo matches it.
fn after_prefix<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = name.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Whether the config has `key` at its top level.
fn is_top_level_key(key: &str) -> bool {
    static SCHEMA: LazyLock<serde_json::Value> = LazyLock::new(|| {
        serde_json::to_value(schemars::schema_for!(AgentConfig)).unwrap_or_default()
    });
    SCHEMA["properties"].get(key).is_some()
}

/// The `sink` and `metrics.otlp` keys policy and the environment under `prefix` set that the
/// agent does not have. Serde reads a sink leniently, so its keys are checked against the type
/// they leave: theirs, or `sink_type` from the file.
fn unknown_override_keys(
    file: &str,
    prefix: &str,
    managed: &scalo::config::ManagedSource,
    sink_type: Option<&serde_json::Value>,
) -> Result<Vec<String>, ConfigError> {
    let overrides = scalo::config::Config::new(scalo::config::ConfigOptions {
        env_prefix: prefix.to_owned(),
        ..policy_options(Some(managed.clone()))
    })
    .map_err(|e| cascade_error(file, e))?;
    let mut keys = Vec::new();
    if let Some(mut sink) = section::<serde_json::Value>(&overrides, "sink", file)? {
        if let (Some(set), Some(kind)) = (sink.as_object_mut(), sink_type) {
            set.entry("type").or_insert_with(|| kind.clone());
        }
        keys.extend(unknown_sink_keys(&sink, "sink"));
    }
    if let Some(metrics) = section::<serde_json::Value>(&overrides, "metrics", file)? {
        keys.extend(unknown_metrics_otlp_keys(&metrics));
    }
    Ok(keys)
}

/// A warning for each section policy or the environment sets that the agent does not have.
fn unknown_sections(cascade: &scalo::config::Config) -> Vec<String> {
    let set = cascade
        .unmarshal::<serde_json::Value>()
        .map_or_else(|_| serde_json::Map::new(), without_defaults);
    set.keys()
        .filter(|key| !is_top_level_key(key))
        .map(|key| match key.as_str() {
            "tls" => format!("tls: {RETIRED_TLS}"),
            _ => format!("{key}: the agent has no such section, so check its spelling"),
        })
        .collect()
}

/// A prefix no variable has, for a cascade read without the environment.
const NO_ENV_PREFIX: &str = "HYPERI_AGENT_WITHOUT_ENVIRONMENT";

/// The cascade without the environment: scalo's own defaults, and `managed` over them.
fn cascade_without_env(managed: Option<scalo::config::ManagedSource>) -> Option<serde_json::Value> {
    let options = scalo::config::ConfigOptions {
        env_prefix: NO_ENV_PREFIX.to_owned(),
        ..policy_options(managed)
    };
    let cascade = scalo::config::Config::new(options).ok()?;
    cascade.unmarshal().ok()
}

/// The top-level entries of a cascade's `value` that aren't scalo's own defaults.
fn without_defaults(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    let defaults = cascade_without_env(None).unwrap_or_default();
    let serde_json::Value::Object(mut set) = value else {
        return serde_json::Map::new();
    };
    set.retain(|key, value| defaults.get(key) != Some(value));
    set
}

/// The policy layer now in force, empty when policy sets nothing. `None` where the OS has no
/// policy store, or it can't be read.
fn policy_layer() -> Option<serde_json::Value> {
    if !cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    cascade_without_env(Some(managed_source()))
        .map(|value| serde_json::Value::Object(without_defaults(value)))
}

/// Merges `layer` over `base` as the cascade does: sections merge, anything else replaces.
fn overlay(base: &mut serde_json::Value, layer: serde_json::Value) {
    match (base, layer) {
        (serde_json::Value::Object(base), serde_json::Value::Object(layer)) => {
            for (key, value) in layer {
                overlay(base.entry(key).or_insert(serde_json::Value::Null), value);
            }
        }
        (base, layer) => *base = layer,
    }
}

/// The app environment when the host sets none through `APP_ENV`, `ENVIRONMENT`, `ENV` or the
/// cascade's `app_env`, as most hosts don't. scalo falls back to `development` and warns.
const APP_ENV: &str = "production";

/// The cascade read with no config file: policy and the environment, with no standard paths
/// or `.env`, and the agent's default app environment.
fn policy_options(managed: Option<scalo::config::ManagedSource>) -> scalo::config::ConfigOptions {
    scalo::config::ConfigOptions {
        env_prefix: CASCADE_PREFIX.to_owned(),
        app_env: Some(APP_ENV.to_owned()),
        search_standard_paths: false,
        load_dotenv: false,
        managed,
        ..scalo::config::ConfigOptions::default()
    }
}

/// Sets up scalo's global config cascade from policy and the environment, for a command that
/// reads no config file. A load from a file sets it up first, and a second call is refused.
///
/// # Errors
///
/// Returns the cascade error when the policy or the environment does not build.
pub fn setup_policy_cascade() -> Result<(), Box<scalo::config::ConfigError>> {
    scalo::config::setup(policy_options(Some(managed_source()))).map_err(Box::new)
}

/// Each scalar or list in `value` into `out`, under its dotted path.
fn leaves(prefix: &str, value: &serde_json::Value, out: &mut BTreeMap<String, serde_json::Value>) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, field) in fields {
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}.{name}")
                };
                leaves(&path, field, out);
            }
        }
        other => {
            out.insert(prefix.to_owned(), other.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<AgentConfig, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        std::fs::write(&path, text).unwrap();
        AgentConfig::load(&path)
    }

    const GOOD: &str = "state_dir: /var/lib/hyperi-agent
sources:
  - type: file
    name: syslog
    paths: ['/srv/log/*.log']
    exclude: ['^debug']
  - type: windows_event_log
    name: default
    query_list: 'C:\\ProgramData\\HyperI\\Agent\\queries.xml'
    optional_channels: ['Microsoft-Windows-Sysmon/Operational', 'ForwardedEvents']
sink:
  type: http
  endpoints:
    - url: https://hub.example/ingest
      auth: { type: bearer, token: abc }
    - url: https://backup.example/ingest
";

    #[test]
    fn each_file_whose_content_is_left_out_is_named_and_a_label_is_not() {
        let mut config = load(GOOD).unwrap();
        let label = ("query_list".to_owned(), "label".into());
        config.agent.fields.extend([label]);
        config.scrub.hash_key_file = Some("hash".into());
        let otlp = serde_json::json!({
            "endpoint": "https://m.example",
            "tls": { "client_identity": "metrics" },
        });
        config.metrics.otlp = Some(serde_json::from_value(otlp).unwrap());
        config.sink = serde_json::from_value(serde_json::json!({
            "type": "routes",
            "routes": [{
                "name": "one",
                "pin": ["pin"],
                "sink": {
                    "type": "http",
                    "endpoints": [{ "url": "https://hub.example" }],
                    "tls": { "extra_ca": ["ca"], "client_identity": "client" },
                },
            }],
        }))
        .unwrap();
        let list = "C:\\ProgramData\\HyperI\\Agent\\queries.xml";
        let wanted = [list, "ca", "client", "hash", "metrics", "pin"].map(PathBuf::from);
        assert_eq!(config.named_files(), BTreeSet::from(wanted));
    }

    #[test]
    fn file_source_settings_reach_the_tail_config() {
        let tail = |extra: &str| {
            let config =
                load(&GOOD.replace("'^debug']", &format!("'^debug']\n    {extra}"))).unwrap();
            let Some(SourceSection::File(file)) = config.sources.as_deref().and_then(<[_]>::first)
            else {
                panic!("no file source")
            };
            let host = Host {
                id: None,
                name: "h".into(),
                os: "linux".into(),
                via: None,
            };
            let agent = AgentInfo {
                version: "0".into(),
                id: "a".into(),
            };
            file.to_tail_config(&host, &agent)
        };

        let pages = [
            "windows-874",
            "windows-1250",
            "windows-1251",
            "windows-1252",
            "windows-1253",
            "windows-1254",
            "windows-1255",
            "windows-1256",
            "windows-1257",
            "windows-1258",
            "shift_jis",
            "euc-jp",
            "euc-kr",
            "gbk",
            "gb18030",
            "big5",
            "koi8-r",
        ];
        for page in pages {
            let Encoding::CodePage(charset) = tail(&format!("encoding: {page}")).encoding else {
                panic!("{page} is not a code page")
            };
            assert!(
                charset.name().eq_ignore_ascii_case(page),
                "{page} read as {}",
                charset.name()
            );
        }
        assert_eq!(tail("encoding: utf-16le").encoding, Encoding::Utf16Le);
        assert!(load(&GOOD.replace("'^debug']", "'^debug']\n    encoding: iso-2022-jp")).is_err());

        let plain = tail("poll_ms: 1000");
        assert!(plain.multiline.is_none());
        assert_eq!(plain.format, Format::Plain);
        assert_eq!(plain.max_events_per_sec, None, "no cap unless set");
        assert_eq!(
            tail("max_events_per_sec: 50").max_events_per_sec,
            NonZeroU32::new(50)
        );
        for rate in ["0", "-1", "fast"] {
            let text = GOOD.replace(
                "'^debug']",
                &format!("'^debug']\n    max_events_per_sec: {rate}"),
            );
            assert!(load(&text).is_err(), "{rate} is not a count from 1");
        }

        let multi = tail("multiline: { start: '^\\d{4}-' }").multiline.unwrap();
        assert_eq!(multi.max_lines, 500);
        assert_eq!(multi.max_wait, Duration::from_secs(1));
        assert!(multi.start.is_match("2024-01-01 boom"));

        let cases: &[(&str, Format)] = &[
            ("format: w3c", Format::W3c),
            ("format: plain", Format::Plain),
            ("format: cri", Format::Cri),
            ("format: docker-json", Format::DockerJson),
            (
                "format: { windows-dns-debug: {} }",
                Format::WindowsDnsDebug {
                    date_order: DateOrder::Mdy,
                },
            ),
            (
                "format: { windows-dns-debug: { date_order: dmy } }",
                Format::WindowsDnsDebug {
                    date_order: DateOrder::Dmy,
                },
            ),
            (
                "format: { windows-dns-debug: { date_order: ymd } }",
                Format::WindowsDnsDebug {
                    date_order: DateOrder::Ymd,
                },
            ),
            ("format: { csv: {} }", Format::Csv { columns: None }),
            (
                "format: { csv: { header: false, columns: [a, b] } }",
                Format::Csv {
                    columns: Some(vec!["a".into(), "b".into()]),
                },
            ),
        ];
        for (yaml, want) in cases {
            assert_eq!(&tail(yaml).format, want, "{yaml}");
        }
    }

    #[test]
    fn a_grpc_sink_takes_https_or_a_loopback_http_url_with_a_port() {
        let sources = GOOD.split("sink:").next().unwrap_or_default();
        let grpc = |rest: &str| format!("{sources}sink:\n  type: grpc\n{rest}");
        let config = load(&grpc("  url: http://127.0.0.1:6000\n")).unwrap();
        let SinkSection::Grpc(section) = &config.sink else {
            panic!("not grpc")
        };
        assert_eq!(
            section.to_sink_config().connect_timeout,
            Duration::from_secs(10)
        );
        for url in [
            "https://receiver.example:6000",
            "http://127.0.0.1:80",
            "http://[::1]:80/",
        ] {
            load(&grpc(&format!("  url: '{url}'\n"))).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        for (rest, key) in [
            (
                "  url: https://receiver.example\n  tls: { exclusive: true }\n",
                "sink.tls.exclusive",
            ),
            (
                "  url: http://127.0.0.1:6000\n  tls: { exclusive: true }\n",
                "sink.tls",
            ),
            ("  url: http://receiver.example:6000\n", "sink.url"),
            ("  url: http://127.0.0.1\n", "sink.url"),
            ("  url: http://127.0.0.1/a:80\n", "sink.url"),
            ("  url: not a url\n", "sink.url"),
            (
                "  url: http://[::1]:6000\n  connect_timeout_ms: 10\n",
                "sink.connect_timeout_ms",
            ),
        ] {
            let error = load(&grpc(rest)).unwrap_err().to_string();
            assert!(error.contains(key), "{rest}: {error}");
        }
    }

    #[test]
    fn an_otlp_sink_takes_https_or_a_loopback_http_endpoint_and_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let issued = rcgen::generate_simple_self_signed(vec!["c.example".to_owned()]).unwrap();
        let (one, two) = (dir.path().join("one.pem"), dir.path().join("two.pem"));
        std::fs::write(&one, issued.cert.pem()).unwrap();
        std::fs::write(&two, issued.cert.pem()).unwrap();
        let sources = GOOD.split("sink:").next().unwrap_or_default();
        let otlp = |rest: &str| format!("{sources}sink:\n  type: otlp\n{rest}");

        let config = load(&otlp("  endpoint: http://127.0.0.1:4318\n")).unwrap();
        let SinkSection::Otlp(section) = &config.sink else {
            panic!("not otlp")
        };
        let sink = section.to_sink_config();
        assert_eq!(sink.protocol, OtlpProtocol::Grpc);
        assert!(!sink.gzip, "gzip is off until asked for");
        assert_eq!(sink.timeout, Duration::from_secs(10));
        assert_eq!(sink.proxy, ProxySetting::None);

        let both = load(&otlp(
            "  endpoint: https://c.example:4318\n  protocol: http\n  gzip: true\n  \
             timeout_ms: 2500\n  headers: { x-api-key: key-456 }\n  proxy: system\n  \
             header_files: { x-token: { path: /etc/token, prefix: 'Bearer ' } }\n  \
             stored_count: { sent_header: x-sent, stored_header: x-stored }\n",
        ))
        .unwrap();
        let SinkSection::Otlp(section) = &both.sink else {
            panic!("not otlp")
        };
        let sink = section.to_sink_config();
        assert_eq!(sink.protocol, OtlpProtocol::Http);
        assert!(sink.gzip);
        assert_eq!(sink.timeout, Duration::from_millis(2500));
        assert_eq!(
            sink.headers,
            vec![("x-api-key".to_owned(), "key-456".to_owned())]
        );
        assert_eq!(sink.proxy, ProxySetting::System);
        let file = &sink.header_files["x-token"];
        assert_eq!(
            (file.path.as_path(), file.prefix.as_str()),
            (Path::new("/etc/token"), "Bearer ")
        );
        assert_eq!(
            sink.stored_count,
            Some(StoredCount::new("x-sent", "x-stored"))
        );
        let shown = format!("{both:?}");
        assert!(
            shown.contains("x-api-key") && !shown.contains("key-456"),
            "{shown}"
        );

        let ca = |files: &[&Path]| {
            let list: Vec<String> = files.iter().map(|f| format!("'{}'", f.display())).collect();
            format!(
                "  endpoint: https://c.example\n  tls: {{ extra_ca: [{}], exclusive: true }}\n",
                list.join(", ")
            )
        };
        load(&otlp(&ca(&[&one, &two]))).unwrap();
        for (rest, key) in [
            (
                "  endpoint: https://c.example\n  tls: { exclusive: true }\n".to_owned(),
                "sink.tls.exclusive",
            ),
            (
                "  endpoint: http://127.0.0.1:4317\n  tls: { exclusive: true }\n".to_owned(),
                "sink.tls",
            ),
            (
                "  endpoint: http://collector.example:4317\n".to_owned(),
                "sink.endpoint",
            ),
            ("  endpoint: not a url\n".to_owned(), "sink.endpoint"),
            ("  endpoint: ftp://c.example\n".to_owned(), "sink.endpoint"),
            (
                "  endpoint: https://c.example\n  timeout_ms: 10\n".to_owned(),
                "sink.timeout_ms",
            ),
            (
                "  endpoint: https://c.example\n  protocol: carrier-pigeon\n".to_owned(),
                "expected one of grpc, http",
            ),
            (
                "  endpoint: https://c.example\n  url: https://c.example\n".to_owned(),
                "sink.url",
            ),
            (
                "  endpoint: https://c.example\n  header_files: { x-a: { path: token } }\n"
                    .to_owned(),
                "sink.header_files.x-a.path",
            ),
            (
                "  endpoint: https://c.example\n  header_files: { x-a: { path: /a }, X-A: { path: /b } }\n"
                    .to_owned(),
                "is there twice",
            ),
            (
                "  endpoint: https://c.example\n  headers: { X-A: b }\n  header_files: { x-a: { path: /a } }\n"
                    .to_owned(),
                "is in `headers` as well",
            ),
        ] {
            let error = load(&otlp(&rest)).unwrap_err().to_string();
            assert!(error.contains(key), "{rest}: {error}");
        }
    }

    #[test]
    fn metrics_otlp_takes_an_otlp_sections_keys_and_is_held_to_its_checks() {
        let with = |otlp: &str| {
            GOOD.replace(
                "state_dir:",
                &format!("metrics: {{ otlp: {{ {otlp} }} }}\nstate_dir:"),
            )
        };
        assert!(load(GOOD).unwrap().metrics.otlp.is_none(), "off unless set");
        let config = load(&with(
            "endpoint: 'http://127.0.0.1:4318', protocol: http, headers: { x-tenant: blue }, timeout_ms: 2000",
        ))
        .unwrap();
        let sink = config.metrics.otlp.expect("a destination").to_sink_config();
        assert_eq!(sink.endpoint, "http://127.0.0.1:4318");
        assert_eq!(sink.protocol, OtlpProtocol::Http);
        assert_eq!(sink.headers, [("x-tenant".to_owned(), "blue".to_owned())]);
        assert_eq!(sink.timeout, Duration::from_secs(2));

        let cases = [
            ("endpoint: not a url", "metrics.otlp.endpoint"),
            ("endpoint: 'ftp://c.example'", "metrics.otlp.endpoint"),
            (
                "endpoint: 'http://collector.example:4317'",
                "metrics.otlp.endpoint: `http://collector.example:4317`: plain http:// is for a loopback address",
            ),
            (
                "endpoint: 'https://c.example', timeout_ms: 10",
                "metrics.otlp.timeout_ms: at least 100",
            ),
            (
                "endpoint: 'http://127.0.0.1:4318', tls: { exclusive: true }",
                "metrics.otlp.tls: applies only to an https:// endpoint",
            ),
            (
                "endpoint: 'https://c.example', filters: [{ expression: 'true' }]",
                "metrics.otlp.filters",
            ),
            (
                "endpoint: 'https://c.example', url: 'https://c.example'",
                "metrics.otlp.url",
            ),
            ("protocol: http", "endpoint"),
            (
                "endpoint: 'https://c.example', protocol: carrier-pigeon",
                "expected one of grpc, http",
            ),
        ];
        for (otlp, needle) in cases {
            let error = load(&with(otlp)).unwrap_err().to_string();
            assert!(
                error.contains(needle),
                "{otlp}: wanted `{needle}` in {error}"
            );
        }
    }

    #[test]
    fn a_good_file_loads_with_its_defaults() {
        let config = load(GOOD).unwrap();
        assert_eq!(config.sources.as_ref().map(Vec::len), Some(2));
        let SinkSection::Http(http) = &config.sink else {
            panic!("not http")
        };
        let sink = http.to_sink_config();
        assert_eq!(sink.endpoints.len(), 2);
        assert_eq!(sink.delivered_status, vec![200, 201, 204]);
        assert!(sink.gzip);
        assert_eq!(sink.proxy, ProxySetting::None);
        assert_eq!(config.pipeline_config().max_events, 500);
        assert_eq!(
            config.pipeline.cpu_cap_percent, 25,
            "the cap is on by default"
        );
        let state = Path::new("/var/lib/hyperi-agent");
        assert!(config.spool_config(state).is_none(), "off by default");
        let on = load(&GOOD.replace("state_dir:", "spool: { enabled: true }\nstate_dir:")).unwrap();
        let spool = on.spool_config(state).unwrap();
        assert_eq!(spool.dir, state.join("spool"));
        assert_eq!(spool.max_bytes, 1024 << 20);
        assert_eq!(spool.sync_interval, Duration::from_millis(500));
        for (set, want) in [("0", 0), ("60", 60), ("100", 100)] {
            let text = GOOD.replace(
                "state_dir:",
                &format!("pipeline: {{ cpu_cap_percent: {set} }}\nstate_dir:"),
            );
            assert_eq!(load(&text).unwrap().pipeline.cpu_cap_percent, want);
        }
        assert!(!config.discover.is_on(), "discovery is opt-in");
        let scrub = &config.scrub;
        assert_eq!(
            (scrub.mode, scrub.secrets, scrub.pii, scrub.redaction),
            (
                ScrubModeSection::Enforce,
                true,
                true,
                RedactionSection::Mask
            ),
            "secrets and personal data are scrubbed by default, masked"
        );
        assert!(
            scrub
                .except_fields
                .iter()
                .any(|f| f == "event.event_data.TargetLogonId")
        );
        assert_eq!(
            (config.collection.current(), config.collection.why()),
            (Level::Medium, "profiles names no level"),
        );
        assert_eq!(
            config.collection.budget.eps, None,
            "the budget is off by default"
        );
        let stepped = config.collection.at(Level::Low);
        assert_eq!(
            (stepped.current(), stepped.why()),
            (Level::Low, "stepped by collection.budget")
        );
        assert_eq!(config.discover.rescan_secs, 300);

        let listed = load(&GOOD.replace(
            "state_dir:",
            "discover: { services: [iis, mssql], overrides: { mssql: { config: 'D:\\x.ini' } } }\nstate_dir:",
        ))
        .unwrap();
        assert!(listed.discover.selects("mssql") && listed.discover.lists("iis"));
        let profiled = load(&GOOD.replace(
            "state_dir:",
            "discover: { services: [dns], overrides: { dns: { profile: standard } } }\nstate_dir:",
        ))
        .unwrap();
        assert_eq!(
            profiled.discover.overrides["dns"].profile.as_deref(),
            Some("standard")
        );
        assert!(!listed.discover.selects("exchange"));
        let all = load(&GOOD.replace(
            "state_dir:",
            "discover: { services: all, exclude: [exchange] }\nstate_dir:",
        ))
        .unwrap();
        assert!(all.discover.selects("iis") && !all.discover.selects("exchange"));
        assert!(!all.discover.lists("iis"), "all names no service itself");
    }

    #[test]
    fn a_journald_source_expands_units_into_matches_and_names_a_bad_entry() {
        let sources = GOOD.split("sink:").next().unwrap_or_default();
        let sink = GOOD.split("sink:").nth(1).unwrap_or_default();
        let with = |journald: &str| {
            format!("{sources}  - type: journald\n    name: j\n{journald}sink:{sink}")
        };

        let config = with(
            "    matches: ['_SYSTEMD_UNIT=sshd.service', 'SYSLOG_IDENTIFIER=sudo']\n    units: [cron, 'user@1000.service']\n    start: oldest\n",
        );
        let loaded = load(&config).unwrap();
        let Some(SourceSection::Journald(j)) = loaded.sources.as_ref().and_then(|s| s.last())
        else {
            panic!("no journald source")
        };
        assert_eq!(j.start, StartSection::Oldest);
        assert_eq!(
            j.all_matches(),
            [
                "_SYSTEMD_UNIT=sshd.service",
                "SYSLOG_IDENTIFIER=sudo",
                "_SYSTEMD_UNIT=cron.service",
                "_SYSTEMD_UNIT=user@1000.service",
            ]
        );
        assert!(
            load(&with("")).is_ok(),
            "no matches reads the whole journal"
        );

        for (rest, key) in [
            ("    matches: ['sshd.service']\n", "sources[2].matches[0]"),
            (
                "    matches: ['_SYSTEMD_UNIT=a', 'priority=3']\n",
                "sources[2].matches[1]",
            ),
            ("    matches: ['=x']\n", "sources[2].matches[0]"),
            ("    matches: ['1ST=x']\n", "sources[2].matches[0]"),
            ("    matches: ['A=b', '+']\n", "sources[2].matches[1]"),
            ("    units: ['sshd', 'a b']\n", "sources[2].units[1]"),
            ("    units: ['']\n", "sources[2].units[0]"),
            ("    units: ['x=y']\n", "sources[2].units[0]"),
            ("    paths: ['/srv/log/x']\n", "paths"),
        ] {
            let error = load(&with(rest)).unwrap_err().to_string();
            assert!(error.contains(key), "{rest}: {error}");
        }
    }

    #[test]
    fn the_macos_sources_parse_everywhere_and_name_a_bad_entry() {
        let sources = GOOD.split("sink:").next().unwrap_or_default();
        let sink = GOOD.split("sink:").nth(1).unwrap_or_default();
        let with = |source: &str| format!("{sources}  - {source}\nsink:{sink}");
        let last = |text: &str| {
            load(&with(text))
                .unwrap()
                .sources
                .and_then(|mut s| s.pop())
                .unwrap()
        };

        let SourceSection::HyperiAudit(spool) =
            last("{type: hyperi_audit, name: a, stream: syslog}")
        else {
            panic!("not a spool source")
        };
        assert_eq!(spool.stream, HyperiAuditStream::Syslog);
        let SourceSection::UnifiedLog(log) =
            last("{type: unified_log, name: u, predicate: 'process == \"sshd\"', start: oldest}")
        else {
            panic!("not a unified log source")
        };
        assert_eq!(log.predicate.as_deref(), Some(r#"process == "sshd""#));
        assert_eq!(log.start, StartSection::Oldest);
        let SourceSection::UnifiedLog(log) = last("{type: unified_log, name: u}") else {
            panic!("not a unified log source")
        };
        assert_eq!(log.predicate, None, "the default predicate");
        assert_eq!(SourceSection::UnifiedLog(log).needs_os(), Some("macos"));

        for (text, key) in [
            ("{type: hyperi_audit, name: a}", "stream"),
            (
                "{type: hyperi_audit, name: a, stream: kernel}",
                "expected one of audit, syslog",
            ),
            (
                "{type: hyperi_audit, name: a, stream: audit, dir: /tmp}",
                "dir",
            ),
            (
                "{type: unified_log, name: u, predicate: '  '}",
                "sources[2].predicate",
            ),
            ("{type: unified_log, name: u, level: debug}", "level"),
            (
                "{type: hyperi_audit, name: a, stream: audit}\n  - {type: hyperi_audit, name: b, stream: audit}",
                "sources[3].stream",
            ),
        ] {
            let error = load(&with(text)).unwrap_err().to_string();
            assert!(error.contains(key), "{text}: {error}");
        }
    }

    #[test]
    fn each_bad_config_names_what_is_wrong() {
        let cases: &[(&str, &str)] = &[
            (&GOOD.replace("exclude:", "exlude:"), "exlude"),
            (
                &GOOD.replace("state_dir:", "statedir: /x\nstate_dir:"),
                "statedir",
            ),
            (
                &GOOD.replace("type: file", "type: syslog_ng"),
                "expected one of file, windows_event_log",
            ),
            (
                &GOOD.replace("'^debug'", "'(unclosed'"),
                "sources[0].exclude[0]",
            ),
            (
                &GOOD.replace(
                    "    exclude: ['^debug']",
                    "    include: ['ok', '(unclosed']\n    exclude: ['^debug']",
                ),
                "sources[0].include[1]",
            ),
            (
                &GOOD.replace(
                    "    exclude: ['^debug']",
                    "    include: ['ok']\n    exclude: ['(unclosed']",
                ),
                "sources[0].exclude[0]",
            ),
            (&GOOD.replace("name: syslog", "name: 'sys:log'"), "sources[0].name"),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    poll_ms: 1"),
                "sources[0].poll_ms: 1 is below the minimum, 10",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    scan_ms: 5"),
                "sources[0].scan_ms: 5 is below the minimum, 10",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    poll_ms: 5000\n    scan_ms: 2000"),
                "sources[0].scan_ms: 2000 is below `poll_ms`, 5000",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    max_line_bytes: 1"),
                "sources[0].max_line_bytes: 1 is below the minimum, 2",
            ),
            (
                &GOOD.replace("state_dir:", "pipeline: { max_events: 0 }\nstate_dir:"),
                "pipeline.max_events: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace("state_dir:", "pipeline: { max_bytes: 0 }\nstate_dir:"),
                "pipeline.max_bytes: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace("state_dir:", "pipeline: { attempt_timeout_ms: 0 }\nstate_dir:"),
                "pipeline.attempt_timeout_ms: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace("state_dir:", "pipeline: { backoff_max_secs: 0 }\nstate_dir:"),
                "pipeline.backoff_max_secs: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace("state_dir:", "pipeline: { cpu_cap_percent: 101 }\nstate_dir:"),
                "pipeline.cpu_cap_percent: 101 is not a percentage: 0 to 100",
            ),
            (
                &GOOD.replace("state_dir:", "spool: { enabled: true, max_mb: 16 }\nstate_dir:"),
                "spool.max_mb: 16 is below the minimum, 64",
            ),
            (
                &GOOD.replace("state_dir:", "spool: { sync_interval_ms: 0 }\nstate_dir:"),
                "spool.sync_interval_ms: 0 is below the minimum, 10",
            ),
            (
                &GOOD.replace("state_dir:", "spool: { when_full: drop_newest }\nstate_dir:"),
                "expected one of block",
            ),
            (
                &GOOD.replace(
                    "type: bearer, token: abc",
                    "type: basic, user: u, password_fle: /x",
                ),
                "password_fle",
            ),
            (
                &GOOD.replace("token: abc", "token: ''"),
                "sink.endpoints[0].auth.token: `token` is empty",
            ),
            (
                &GOOD.replace("type: bearer, token: abc", "type: basic, user: '', password: p"),
                "sink.endpoints[0].auth.user",
            ),
            (
                &GOOD.replace("  endpoints:\n", "  tls: { exclusive: true }\n  endpoints:\n"),
                "sink.tls.exclusive",
            ),
            (
                &GOOD.replace(
                    "  endpoints:\n",
                    "  delivered_status: [200, 700]\n  endpoints:\n",
                ),
                "sink.delivered_status: 700 is not an HTTP status",
            ),
            (
                &GOOD.replace("  endpoints:\n", "  delivered_status: []\n  endpoints:\n"),
                "sink.delivered_status",
            ),
            (
                &GOOD.replace("state_dir: /var/lib/hyperi-agent", "state_dir: rel/state"),
                "state_dir: `rel/state` is relative",
            ),
            (
                &GOOD.replace("'C:\\ProgramData\\HyperI\\Agent\\queries.xml'", "queries.xml"),
                "sources[1].query_list",
            ),
            (
                &GOOD.replace("token: abc", "token_file: rel/token"),
                "sink.endpoints[0].auth.token_file",
            ),
            (
                &GOOD.replace(
                    "type: bearer, token: abc",
                    "type: basic, user: u, password_file: pw",
                ),
                "sink.endpoints[0].auth.password_file",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, overrides: { iis: { config: 'x.ini' } } }\nstate_dir:",
                ),
                "discover.overrides.iis.config",
            ),
            (
                "state_dir: /x\nsources:\n  - { type: file, name: a, paths: ['/x/*.log'] }\nsink: { type: file, path: out.ndjson }\n",
                "sink.path",
            ),
            (
                &GOOD.replace("name: default", "name: syslog"),
                "sources[1].name",
            ),
            (
                &GOOD.replace("query_list:", "channel: Security\n    query_list:"),
                "exactly one of",
            ),
            (
                &GOOD.replace("https://hub.example", "ftp://hub.example"),
                "sink.endpoints[0].url",
            ),
            (
                &GOOD.replace("https://hub.example", "http://hub.example"),
                "sink.endpoints[0].url: `http://hub.example/...` sends the credentials in clear",
            ),
            (
                &format!("{GOOD}tls: {{ profiles: {{ standard: {{ allow_tls12: true }} }} }}\n"),
                "tls: retired: a sink that needs TLS 1.2 sets `tls.exception`",
            ),
            (
                &GOOD.replace("  type: http\n", "  type: http\n  tls: { profile: standard }\n"),
                "TLS profile `standard` is retired",
            ),
            (
                &GOOD.replace(
                    "  type: http\n",
                    "  type: http\n  tls: { profile: cnsa2-strict, exception: { name: hub, reason: r, versions: tls12 } }\n",
                ),
                "sink.tls.exception",
            ),
            (
                &GOOD.replace(
                    "  type: http\n",
                    "  type: http\n  tls: { exception: { name: hub, reason: r, groups: no-such-group } }\n",
                ),
                "no-such-group",
            ),
            (
                &GOOD.replace(
                    "  type: http\n",
                    "  type: http\n  tls: { exception: { name: hub, versions: tls12 } }\n",
                ),
                "reason",
            ),
            (
                &GOOD.replace("  type: http\n", "  type: http\n  tls: { profile: fips }\n"),
                "expected one of cnsa2, cnsa2-strict",
            ),
            (
                &GOOD.replace("https://hub.example", "https://u:p@hub.example"),
                "sink.endpoints[0].url: `https://hub.example/...` has credentials in its URL and an `auth` as well: use one",
            ),
            (
                &GOOD.replace("token: abc", "token: abc, token_file: /x"),
                "exactly one of `token` and `token_file`",
            ),
            (
                &GOOD.replace("type: bearer, token: abc", "type: basic, user: u"),
                "exactly one of `password` and `password_file`",
            ),
            (
                &GOOD.replace("token: abc", "token_file: /no/such/token"),
                "sink.endpoints[0].auth",
            ),
            (
                "state_dir: /x\nsources: []\nsink: { type: file, path: /x/out.ndjson }\n",
                "empty list collects nothing",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: [iis, mysqll] }\nstate_dir:"),
                "discover.services",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, exclude: [exchnage] }\nstate_dir:",
                ),
                "discover.exclude",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, overrides: { webserver: { paths: ['/x'] } } }\nstate_dir:",
                ),
                "discover.overrides.webserver",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, overrides: { dns: { profile: loud } } }\nstate_dir:",
                ),
                "discover.overrides.dns.profile: `loud` is not a profile of `dns`: it has full, standard, targeted",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, overrides: { iis: { profile: standard } } }\nstate_dir:",
                ),
                "`standard` is not a profile of `iis`: it has none",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: all, rescan_secs: 1 }\nstate_dir:"),
                "discover.rescan_secs",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: some }\nstate_dir:"),
                "`none`, `all` or a list of service ids",
            ),
            (
                &GOOD.replace("state_dir:", "profiles: [web, hihg]\nstate_dir:"),
                "profiles[1]: `hihg` is no level, overlay or service",
            ),
            (
                &GOOD.replace("state_dir:", "leave_out: [dcc]\nstate_dir:"),
                "leave_out[0]: `dcc` is no level, overlay or service",
            ),
            (
                &GOOD.replace("state_dir:", "leave_out: [high]\nstate_dir:"),
                "leave_out[0]: `high` is a level",
            ),
            (
                &GOOD.replace("state_dir:", "collection: { budget: { eps: 0 } }\nstate_dir:"),
                "collection.budget.eps: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace("state_dir:", "metrics: { enabled: true }\nstate_dir:"),
                "metrics.enabled: metrics have nowhere to go: set metrics.otlp to a collector, or make the sink an OTLP sink with sink.type: otlp",
            ),
            (
                &GOOD.replace("state_dir:", "metrics: { interval_secs: 9 }\nstate_dir:"),
                "metrics.interval_secs: 9 is below the minimum, 10",
            ),
            (
                &GOOD.replace("state_dir:", "metrics: { interval_secs: 0 }\nstate_dir:"),
                "metrics.interval_secs: 0 is below the minimum, 10",
            ),
            (
                &GOOD.replace("state_dir:", "metrics: { interval_secs: 86401 }\nstate_dir:"),
                "metrics.interval_secs: 86401 is above the maximum, 86400",
            ),
            (
                &GOOD.replace("state_dir:", "checks: { interval_secs: 299 }\nstate_dir:"),
                "checks.interval_secs: 299 is below the minimum, 300",
            ),
            (
                &GOOD.replace("state_dir:", "checks: { interval_secs: 86401 }\nstate_dir:"),
                "checks.interval_secs: 86401 is above the maximum, 86400",
            ),
            (
                &GOOD.replace("state_dir:", "secrets: { folders: [projects] }\nstate_dir:"),
                "secrets.folders[0]: `projects` is relative",
            ),
            (
                &GOOD.replace("state_dir:", "secrets: { folders: [/srv, /etc/x] }\nstate_dir:"),
                "secrets.folders[1]: `/etc/x` is `/` or a system folder",
            ),
            (
                &GOOD.replace("state_dir:", "secrets: { folders: [/srv/../etc] }\nstate_dir:"),
                "secrets.folders[0]: `/srv/../etc` has a `..` in it",
            ),
            (
                &GOOD.replace("state_dir:", "checks: { tls: { profiles: [] } }\nstate_dir:"),
                "profiles",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { filesystems: { include_mountpoints: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.filesystems.include_mountpoints[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { filesystems: { exclude_mountpoints: ['/ok', '[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.filesystems.exclude_mountpoints[1]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { interfaces: { include: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.interfaces.include[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { interfaces: { exclude: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.interfaces.exclude[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { disks: { include: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.disks.include[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { disks: { exclude: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.disks.exclude[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { filesystems: { include_types: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.filesystems.include_types[0]",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "metrics: { host: { filesystems: { exclude_types: ['[bad'] } } }\nstate_dir:",
                ),
                "metrics.host.filesystems.exclude_types[0]",
            ),
            (
                &GOOD.replace("state_dir:", "metrics: { host: { cpu: true } }\nstate_dir:"),
                "unknown field `cpu`, expected one of enabled, per_cpu, pressure, disks, filesystems, interfaces",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    multiline: { start: '(unclosed' }"),
                "sources[0].multiline.start",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    multiline: { start: 'x', max_lines: 0 }"),
                "sources[0].multiline.max_lines: 0 is below the minimum, 1",
            ),
            (
                &GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    multiline: { start: 'x', max_lines: 100001 }",
                ),
                "sources[0].multiline.max_lines: 100001 is above the maximum, 100000",
            ),
            (
                &GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    multiline: { start: 'x', max_wait_ms: 5 }",
                ),
                "sources[0].multiline.max_wait_ms: 5 is below the minimum, 10",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    multiline: { max_lines: 3 }"),
                "start",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    format: { csv: { columns: [a] } }"),
                "sources[0].format.csv.columns",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    format: { csv: { header: false } }"),
                "sources[0].format.csv.columns: needed when `header` is false",
            ),
            (
                &GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    format: { csv: { header: false, columns: [a, ''] } }",
                ),
                "sources[0].format.csv.columns: a column name is empty",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    format: { csv: { heder: true } }"),
                "heder",
            ),
            (
                &GOOD.replace("'^debug']", "'^debug']\n    format: iis"),
                "expected one of plain, w3c",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "filters: [{ expression: 'true', action: label, techniques: [T1053] }, { expression: 'true', action: label, techniques: [T9999] }]\nstate_dir:",
                ),
                "filters[1]: `T9999` is not a technique in ATT&CK",
            ),
            (
                &GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    filters: [{ expression: 'true', techniques: [T1053] }]",
                ),
                "sources[0].filters[0]: `techniques` goes with `action: label`",
            ),
            (
                &GOOD.replace(
                    "  endpoints:\n",
                    "  filters: [{ expression: 'true', action: label, techniques: [T1053] }]\n  endpoints:\n",
                ),
                "sink.filters[0].action: `label` goes on a source",
            ),
            (
                &GOOD.replace("state_dir:", "scrub: { mode: strict }\nstate_dir:"),
                "expected one of enforce, observe, off",
            ),
            (
                &GOOD.replace("state_dir:", "scrub: { piii: false }\nstate_dir:"),
                "piii",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "scrub: { redaction: hash, hash_key_file: scrub.key }\nstate_dir:",
                ),
                "scrub.hash_key_file: `scrub.key` is relative",
            ),
            (
                &GOOD.replace("state_dir:", "scrub: { hash_key_file: /etc/scrub.key }\nstate_dir:"),
                "scrub.hash_key_file: goes with `redaction: hash`",
            ),
            (
                &GOOD.replace("state_dir:", "scrub: { except_fields: [event_data.x] }\nstate_dir:"),
                "scrub.except_fields[0]: `event_data.x` is not under `event.`",
            ),
            (
                &GOOD.replace("state_dir:", "scrub: { exclude_rules: [no-such-rule] }\nstate_dir:"),
                "scrub.exclude_rules[0]: `no-such-rule` is not a rule",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "scrub: { allow_values: [{ regexes: ['(unclosed'] }] }\nstate_dir:",
                ),
                "scrub.allow_values[0].regexes",
            ),
            (
                &GOOD.replace(
                    "  endpoints:\n",
                    "  filters: [{ expression: 'true', action: scrub, mode: off }]\n  endpoints:\n",
                ),
                "sink.filters[0].mode: `off` here undoes nothing",
            ),
            (
                &GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    filters: [{ expression: 'true', mode: observe }]",
                ),
                "sources[0].filters[0]: `mode` goes with `action: scrub`",
            ),
        ];
        let mut unnamed = Vec::new();
        for (text, needle) in cases {
            let err = load(text).expect_err(needle).to_string();
            if !err.contains(needle) {
                unnamed.push(format!("wanted `{needle}` in: {err}"));
            }
            assert!(
                err.contains("agent.yaml"),
                "error does not name the file: {err}"
            );
        }
        assert!(unnamed.is_empty(), "{unnamed:#?}");
    }

    #[test]
    fn a_named_proxy_never_gets_what_goes_to_this_host_in_clear() {
        let sources = GOOD.split("sink:\n").next().unwrap();
        let http = |port: &str| format!("type: http, endpoints: [{{ url: '{port}/x' }}]");
        let otlp = |port: &str| format!("type: otlp, endpoint: '{port}'");
        for (to, plain) in [
            ("http://127.0.0.1:1", true),
            ("http://localhost:1", true),
            ("https://hub.example", false),
        ] {
            for (proxy, named) in [
                ("http://u:S3cret@p.example:1", true),
                ("u:S3cret@p.example", true),
                ("system", false),
                ("none", false),
            ] {
                for (key, text) in [
                    (
                        "sink",
                        format!("{sources}sink: {{ {}, proxy: '{proxy}' }}\n", http(to)),
                    ),
                    (
                        "sink",
                        format!("{sources}sink: {{ {}, proxy: '{proxy}' }}\n", otlp(to)),
                    ),
                    (
                        "metrics.otlp",
                        format!(
                            "{GOOD}metrics: {{ otlp: {{ endpoint: '{to}', proxy: '{proxy}' }} }}\n"
                        ),
                    ),
                ] {
                    let loaded = load(&text);
                    assert_eq!(
                        loaded.is_err(),
                        plain && named,
                        "{key} {to} {proxy}: {loaded:?}"
                    );
                    if let Err(why) = loaded {
                        let why = why.to_string();
                        assert!(
                            why.contains(&format!("{key}.proxy: the proxy would get")),
                            "{why}"
                        );
                        assert!(!why.contains("S3cret"), "{why}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_refused_value_is_never_in_the_error() {
        let sinks = |sink: &str| {
            let head = GOOD.split("sink:\n").next().unwrap();
            format!("{head}sink: {{ {sink} }}\n")
        };
        let auth = "type: bearer, token: abc";
        // (config, what the error still says)
        let cases = [
            (
                GOOD.replace(auth, "type: bearer, token: 12345678"),
                "invalid type: found integer, expected a string",
            ),
            (
                GOOD.replace(&format!("{{ {auth} }}"), "S3cretValue"),
                "invalid type: found string, expected",
            ),
            (
                GOOD.replace(auth, "type: bearer, token: ['S3cretValue, expected a b']"),
                "invalid type: found sequence, expected",
            ),
            (
                GOOD.replace(auth, "type: bearer, token:S3cretValue"),
                "unknown field `token:...`",
            ),
            (
                sinks("type: http, endpoints: 'https://u:S3cretValue@h.example/x'"),
                "invalid type: found string, expected a sequence",
            ),
            (
                sinks("type: http, endpoints: [{ url: 'u:S3cretValue@h.example/x' }]"),
                "sink.endpoints[0].url: not an http(s) URL",
            ),
            (
                sinks("type: http, endpoints: [{ url: 'https://u:S3cret/Value@h.example/x' }]"),
                "sink.endpoints[0].url",
            ),
            (
                sinks("type: http, headers: Bearer S3cretValue, endpoints: []"),
                "invalid type: found string, expected a map",
            ),
            (
                sinks("type: otlp, endpoint: 'u:S3cretValue@h.example'"),
                "sink.endpoint: not an http or https URL",
            ),
            (
                sinks("type: grpc, url: 'u:S3cretValue@h.example'"),
                "sink.url: not an http or https URL",
            ),
            (format!("{GOOD}token:S3cretValue: 1\n"), "token:..."),
        ];
        for (text, needle) in cases {
            let error = load(&text).expect_err(needle);
            // `{:#}` is how the agent logs it, `{:?}` how a careless caller might.
            for shown in [error.to_string(), format!("{error:?}")] {
                assert!(
                    !shown.contains("S3cret") && !shown.contains("12345678"),
                    "the value is in: {shown}"
                );
            }
            let source = std::error::Error::source(&error);
            assert!(source.is_none(), "a cause could hold it: {source:?}");
            let error = error.to_string();
            assert!(error.contains(needle), "wanted `{needle}` in: {error}");
        }
    }

    #[test]
    fn each_client_certificate_file_is_listed_once() {
        let with = |file: &str| format!("tls: {{ client_identity: /etc/agent/{file} }}");
        let route = |name: &str, sink: &str| {
            format!("    - {{ name: {name}, proof: static, sink: {{ {sink} }} }}\n")
        };
        let http = "type: http, endpoints: [{ url: 'https://a.example/x' }]";
        let grpc = "type: grpc, url: 'https://b.example:6000'";
        let routes = format!(
            "sink:\n  type: routes\n  routes:\n{}{}{}{}",
            route("lan", &format!("{http}, {}", with("one.pem"))),
            route("vpn", http),
            route("wan", &format!("{grpc}, {}", with("two.pem"))),
            route("web", &format!("{http}, {}", with("one.pem"))),
        );
        let sources = GOOD.split("sink:\n").next().unwrap();
        let otlp = format!("endpoint: 'https://c.example:4317', {}", with("three.pem"));
        let metrics = format!("metrics: {{ otlp: {{ {otlp} }} }}\n");
        for (text, files) in [
            (GOOD.to_owned(), &[][..]),
            (format!("{sources}{routes}"), &["one.pem", "two.pem"]),
            (
                format!("{metrics}{sources}{routes}"),
                &["one.pem", "two.pem"],
            ),
            (format!("{metrics}{GOOD}"), &[]),
        ] {
            let found = load(&text).unwrap().client_identities();
            let wanted: Vec<PathBuf> = files
                .iter()
                .map(|file| Path::new("/etc/agent").join(file))
                .collect();
            assert_eq!(found, wanted, "{text}");
        }
    }

    #[test]
    fn a_setting_that_loads_but_cannot_work_is_named_in_a_warning() {
        let source = |paths: &str| GOOD.replace("'/srv/log/*.log'", paths);
        let hides = |on_linux: &'static [&'static str]| -> &'static [&'static str] {
            if cfg!(target_os = "linux") {
                on_linux
            } else {
                &[]
            }
        };
        let file_sink = |text: &str, sink: &str| {
            let head = text.split("sink:\n").next().unwrap();
            format!("{head}sink: {{ type: file, {sink} }}\n")
        };
        let proxy = |value: &str| {
            GOOD.replace(
                "  type: http\n",
                &format!("  type: http\n  proxy: {value}\n"),
            )
        };
        let route = |filters: &str| {
            let head = GOOD.split("sink:\n").next().unwrap();
            format!(
                "{head}sink:\n  type: routes\n  routes:\n    - name: lan\n      proof: static\n      \
                 sink: {{ type: http, endpoints: [{{ url: 'https://hub.example/x' }}], filters: [{filters}] }}\n"
            )
        };
        let sink = |sink: &str| {
            let head = GOOD.split("sink:\n").next().unwrap();
            format!("{head}sink: {{ {sink}, tls: {{ profile: public-web }} }}\n")
        };
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let issued = rcgen::generate_simple_self_signed(vec!["hub.example".to_owned()]).unwrap();
        std::fs::write(&ca, issued.cert.pem()).unwrap();
        let proven = |pin: &str, tls: &str, urls: &[&str]| {
            let head = GOOD.split("sink:\n").next().unwrap();
            let urls: Vec<String> = urls.iter().map(|u| format!("{{ url: '{u}' }}")).collect();
            format!(
                "{head}sink:\n  type: routes\n  routes:\n    - name: lan\n      proof: verified\n      {pin}\n      \
                 sink: {{ type: http, {tls}endpoints: [{}] }}\n",
                urls.join(", ")
            )
            .replace("CA_FILE", &ca.display().to_string())
        };
        let otlp_route = |tls: &str| {
            proven("pin: ['CA_FILE']", tls, &["URL"])
                .replace("type: http", "type: otlp")
                .replace(
                    "endpoints: [{ url: 'URL' }]",
                    "endpoint: 'https://hub.example'",
                )
        };
        let idle: &[&str] = &["sink.tls.profile: it does nothing"];
        // (config, what each warning starts with)
        let rules = |on: &str, id: &str| {
            GOOD.replace(
                "state_dir:",
                &format!(
                    "{on}filters: [{{ expression: 'true', action: label, techniques: [{id}] }}]\nstate_dir:"
                ),
            )
        };
        let label = "[{ expression: 'true', action: label, techniques: [T1053] }]";
        let ours = dir.path().join("ours.yaml");
        std::fs::write(
            &ours,
            format!(
                "id: ours\nname: Ours\nos: linux\ninstalled: [file: /c/a]\nlogs: [{{ part: p, file: /a, filters: {label}, profiles: {{ minimal: {label} }} }}]\n"
            ),
        )
        .unwrap();
        let cases: [(String, &[&str]); 43] = [
            (
                GOOD.replace(
                    "state_dir:",
                    &format!("discover: {{ definitions: ['{}'] }}\nstate_dir:", ours.display()),
                ),
                &[
                    "service definition ours: logs[0].filters[0]: `label` does nothing",
                    "service definition ours: logs[0].profiles.minimal[0]: `label` does nothing",
                ],
            ),
            (sink("type: http, endpoints: [{ url: 'http://127.0.0.1:1/x' }]"), idle),
            (sink("type: http, endpoints: [{ url: 'https://hub.example/x' }]"), &[]),
            (sink("type: grpc, url: 'http://127.0.0.1:6000'"), idle),
            (sink("type: otlp, endpoint: 'http://127.0.0.1:4317'"), idle),
            (sink("type: syslog, address: '127.0.0.1:514', transport: tcp"), idle),
            (sink("type: syslog, address: 'a.example:6514', transport: tls"), &[]),
            (
                GOOD.replace(
                    "state_dir:",
                    "metrics: { otlp: { endpoint: 'http://127.0.0.1:4317', tls: { profile: public-web } } }\nstate_dir:",
                ),
                &["metrics.otlp.tls.profile: it does nothing"],
            ),
            (GOOD.to_owned(), &[]),
            (rules("attack_labels: true\n", "T1053"), &[]),
            (rules("", "T1053"), &["filters[0]: `label` does nothing until `attack_labels`"]),
            (
                rules("attack_labels: true\n", "T1053, T1026"),
                &["filters[0].techniques: MITRE retired T1026"],
            ),
            (
                GOOD.replace(
                    "'^debug']",
                    "'^debug']\n    filters: [{ expression: 'true', action: label, techniques: [T1053] }]",
                ),
                &["sources[0].filters[0]: `label` does nothing"],
            ),
            (
                GOOD.replace(
                    "state_dir:",
                    "attack_labels: true\ndiscover: { overrides: { nginx: { filters: [{ expression: 'true', action: label, techniques: [T1026] }] } } }\nstate_dir:",
                ),
                &["discover.overrides.nginx.filters[0].techniques: MITRE retired T1026"],
            ),
            (
                GOOD.replace("state_dir:", "noise_filter_except: [no-such-drop]\nstate_dir:"),
                &["noise_filter_except: `no-such-drop` is not a noise drop"],
            ),
            (
                source("'/a/*.log', 'logs/*.log', '~/x.log'"),
                &["sources[0].paths[1]: `logs/*.log`", "sources[0].paths[2]: `~/x.log`"],
            ),
            (source("'C:\\logs\\*.log'"), &[]),
            (
                source("'/srv/a.log', '/var/log/*.log'"),
                hides(&["sources[0].paths: /var/log/auth.log goes out as `custom.file`"]),
            ),
            (
                format!("{GOOD}\ndiscover: {{ overrides: {{ nginx: {{ paths: ['/var/log/*.log'] }} }} }}\n"),
                hides(&["discover.overrides.nginx.paths: /var/log/auth.log goes out as"]),
            ),
            (
                source("'/var/log/*.log']\n    dataset: acme.logs\n    exclude: ['x'")
                    .replace("    exclude: ['^debug']\n", ""),
                &[],
            ),
            (source("'/var/log/auth.log'"), &[]),
            (
                GOOD.replace(
                    "state_dir:",
                    "discover: { overrides: { nginx: { paths: ['a.log'] } } }\nstate_dir:",
                ),
                &["discover.overrides.nginx.paths[0]: `a.log`"],
            ),
            (
                file_sink(GOOD, "path: /srv/log/out.log"),
                &["sources[0].paths[0]: `/srv/log/*.log` matches the file sink's own files"],
            ),
            (
                file_sink(&source("'/srv/log/*'"), "path: /srv/log/sub/out.log"),
                &[],
            ),
            (
                file_sink(&source("'/srv/log/*.1'"), "path: /srv/log/out"),
                &["sources[0].paths[0]: `/srv/log/*.1` matches"],
            ),
            (
                file_sink(&source("'/srv/log/*.1'"), "path: /srv/log/out, keep: 0"),
                &[],
            ),
            (proxy("'None'"), &["sink.proxy: the value has no `http://`"]),
            (proxy("''"), &["sink.proxy: the value is blank"]),
            (proxy("'http://u:S3cret@proxy.example:3128'"), &[]),
            (
                sink("type: http, endpoints: [{ url: 'http://127.0.0.1:1/x' }], proxy: system"),
                idle,
            ),
            (
                GOOD.replace(
                    "state_dir:",
                    "discover: { overrides: { dns: { paths: ['/a.log'], profile: full } } }\nstate_dir:",
                ),
                &["discover.overrides.dns.profile: it does nothing"],
            ),
            (
                proven("pin: ['CA_FILE']", "", &["https://hub.example/x"]),
                &["sink.routes[0].pin: only the proof is held to it"],
            ),
            (otlp_route(""), &["sink.routes[0].pin: only the proof is held to it"]),
            (
                proven(
                    "pin: ['CA_FILE']",
                    "tls: { exclusive: true, extra_ca: ['CA_FILE'] }, ",
                    &["https://hub.example:8443/x", "https://hub.example/x"],
                ),
                &["sink.routes[0].sink.endpoints[1].url: it is reached on the first endpoint's"],
            ),
            (
                proven("pin: ['CA_FILE']\n      beacon: 8443", "", &["https://hub.example/x"]),
                &[],
            ),
            (
                proven(
                    "",
                    "tls: { exclusive: true, extra_ca: ['CA_FILE'] }, ",
                    &["https://hub.example/x", "https://hub.example:8443/x"],
                ),
                &[],
            ),
            (
                GOOD.replace("state_dir:", "state_dir: '/dev/null/state' #"),
                if cfg!(unix) {
                    &["state_dir: no folder can be made there, as /dev/null is not one"]
                } else {
                    &[]
                },
            ),
            (
                GOOD.replace(
                    "state_dir:",
                    "metrics: { otlp: { endpoint: 'https://c.example', proxy: 'u:S3cret@p' } }\nstate_dir:",
                ),
                &["metrics.otlp.proxy: the value has no `http://`"],
            ),
            (
                GOOD.replace(
                    "state_dir:",
                    "metrics: { services: { scrape: [{ name: a, url: 'http://127.0.0.1/m' }] } }\nstate_dir:",
                ),
                &["metrics.services.scrape: no endpoint is read"],
            ),
            (
                // On macOS it is an error and no warning.
                GOOD.replace(
                    "state_dir:",
                    if cfg!(target_os = "macos") {
                        "state_dir:"
                    } else {
                        "metrics: { services: { enabled: true } }\nstate_dir:"
                    },
                ),
                if cfg!(target_os = "macos") {
                    &[]
                } else {
                    &["metrics.services.enabled: no service is measured"]
                },
            ),
            (route("{ expression: 'event.a == 1' }"), &[]),
            (
                route("{ expression: 'event.a == 1' }, { expression: 'event.a ==' }"),
                &["sink.routes[0].sink.filters[1]: the rule is left out"],
            ),
            (
                route("{ expression: 'true', action: label, techniques: [T1053] }"),
                &["sink.routes[0].sink.filters[0]: the rule is left out, as it can't run: `label` goes"],
            ),
        ];
        for (text, wanted) in cases {
            let warnings = load(&text)
                .unwrap_or_else(|e| panic!("{text}: {e}"))
                .warnings;
            assert_eq!(warnings.len(), wanted.len(), "{text}: {warnings:?}");
            for (warning, start) in warnings.iter().zip(wanted) {
                assert!(warning.starts_with(start), "wanted `{start}` in: {warning}");
                assert!(!warning.contains("S3cret"), "{warning}");
            }
        }
    }

    #[test]
    fn a_scraped_endpoint_is_named_once_and_holds_no_credential() {
        let one = |name: &str, url: &str| format!("{{ name: '{name}', url: '{url}' }}");
        let page = "http://127.0.0.1:9100/metrics";
        let many: Vec<String> = (0..=MOST_SCRAPED)
            .map(|n| one(&format!("a{n}"), page))
            .collect();
        for (list, key, why) in [
            (one("A", page), "[0].name", "lower case"),
            (one("-a", page), "[0].name", "lower case"),
            (one("host", page), "[0].name", "the agent's own"),
            (
                format!("{}, {}", one("a", page), one("a", page)),
                "[1].name",
                "twice",
            ),
            (one("a", "https://127.0.0.1/m"), "[0].url", "http://"),
            (one("a", "http://10.0.0.1/m"), "[0].url", "this host"),
            (
                one("a", &format!("{page}?{}", "x".repeat(MOST_URL))),
                "[0].url",
                "2000",
            ),
            (
                one("a", &format!("{page}?{}", "\u{1f980}".repeat(MOST_URL / 8))),
                "[0].url",
                "2000",
            ),
            (one("a", &format!("{page}#token")), "[0].url", "fragment"),
            (one("hyperi-agent", page), "[0].name", "agent's own"),
            (one("a-", page), "[0].name", "hyphen"),
            (one(&"a".repeat(65), page), "[0].name", "64"),
            (
                one(concat!("glpat", "-a1b2c3d4e5f6g7h8i9j0"), page),
                "[0].name",
                "credential",
            ),
            (many.join(", "), "", "at most 20"),
        ] {
            let text = GOOD.replace(
                "state_dir:",
                &format!("metrics: {{ services: {{ scrape: [{list}] }} }}\nstate_dir:"),
            );
            let got = load(&text).unwrap_err().to_string();
            assert!(
                got.contains(&format!("metrics.services.scrape{key}")),
                "{list}: {got}"
            );
            assert!(got.contains(why), "{list}: {got}");
            assert!(!got.contains("a1b2c3d4e5f6g7h8i9j0"), "{got}");
        }
        let fine = one("node-1", &format!("{page}?collect[]=cpu"));
        let text = GOOD.replace(
            "state_dir:",
            &format!("metrics: {{ services: {{ scrape: [{fine}] }} }}\nstate_dir:"),
        );
        assert_eq!(load(&text).unwrap().metrics.services.scrape.len(), 1);
    }

    #[test]
    fn a_kept_config_loads_under_the_policy_kept_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        let (copy, policy) = (file("copy.yaml"), file("policy.json"));
        let kept = |copy: &Path, layer: &serde_json::Value| {
            std::fs::write(&policy, layer.to_string()).unwrap();
            AgentConfig::load_kept(copy, &policy, &file("agent.yaml"))
        };
        std::fs::write(
            &copy,
            GOOD.replace("state_dir:", "agent: { id: 0123 }\nstate_dir:"),
        )
        .unwrap();

        let config = kept(&copy, &serde_json::json!({})).unwrap();
        assert_eq!(config.agent.id.as_deref(), Some("0123"), "text stays text");
        assert_eq!(config.pipeline.cpu_cap_percent, 25);
        assert_eq!(config.sink.kind(), "http");

        // Policy changes one key of a section, and can switch the sink's type over the file's.
        let layer = serde_json::json!({
            "pipeline": { "cpu_cap_percent": 10 },
            "sink": { "type": "syslog", "address": "collector.example:6514" },
        });
        let config = kept(&copy, &layer).unwrap();
        assert_eq!(config.pipeline.cpu_cap_percent, 10);
        assert_eq!(config.pipeline.max_events, 500);
        assert_eq!(config.sink.kind(), "syslog");
        assert_eq!(config.sources.as_ref().map(Vec::len), Some(2));

        // A section the agent does not have was only warned of when it started.
        let mut stray = layer.clone();
        stray["tls"] = serde_json::json!({ "a": 1 });
        stray["spoool"] = serde_json::json!({ "enabled": true });
        assert_eq!(kept(&copy, &stray).unwrap().sink.kind(), "syslog");

        // With no copy the kept policy is the whole config.
        let absent = file("absent.yaml");
        assert_eq!(kept(&absent, &layer).unwrap().sink.kind(), "syslog");
        assert!(kept(&absent, &serde_json::json!({})).is_err(), "no sink");

        let refused = kept(
            &copy,
            &serde_json::json!({ "pipeline": { "cpu_cap_percent": 250 } }),
        );
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("pipeline.cpu_cap_percent"), "{refused}");
    }

    #[test]
    fn a_load_remembers_the_bytes_it_read_and_never_shows_them() {
        let config = load(GOOD).unwrap();
        assert_eq!(config.origin.file.as_deref(), Some(GOOD.as_bytes()));
        let shown = format!("{:?}", config.origin);
        assert!(!shown.contains("hub"), "{shown}");
        let bytes = format!("{:?}", &GOOD.as_bytes()[..8]);
        assert!(!shown.contains(bytes.trim_end_matches(']')), "{shown}");
    }

    #[test]
    fn a_parse_error_carries_its_line() {
        let err = load(&GOOD.replace(
            "    paths: ['/srv/log/*.log']",
            "    paths: ['/srv/log/*.log'",
        ))
        .unwrap_err();
        let ConfigError::Parse(yaml) = err else {
            panic!("not a parse error: {err}")
        };
        assert!(yaml.line.is_some(), "no line in {yaml}");
    }

    #[test]
    fn the_memory_ceiling_is_off_unless_set() {
        for (pipeline, limit_mb) in [
            ("", None),
            ("pipeline: { memory_limit_mb: 0 }\n", None),
            ("pipeline: { memory_limit_mb: 512 }\n", Some(512)),
        ] {
            let config =
                load(&GOOD.replace("state_dir:", &format!("{pipeline}state_dir:"))).expect("loads");
            let gate = config.pipeline_config().memory;
            assert_eq!(
                gate.as_ref().map(|g| g.limit_mb()),
                limit_mb,
                "{pipeline:?}"
            );
        }
    }

    #[test]
    fn the_app_environment_is_production_unless_the_host_names_one() {
        load(GOOD).unwrap();
        // What scalo reads first: APP_ENV, then ENVIRONMENT, then ENV.
        let named = ["APP_ENV", "ENVIRONMENT", "ENV"].iter().find_map(|name| {
            let value = std::env::var(name).ok()?;
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        });
        assert_eq!(
            scalo::env::get_app_env(),
            named.unwrap_or_else(|| "production".to_owned())
        );
    }

    #[test]
    fn the_tap_is_on_unless_turned_off() {
        for (tap, enabled) in [
            ("", true),
            ("tap: { enabled: true }\n", true),
            ("tap: { enabled: false }\n", false),
        ] {
            let config =
                load(&GOOD.replace("state_dir:", &format!("{tap}state_dir:"))).expect("loads");
            assert_eq!(config.tap.enabled, enabled, "{tap:?}");
        }
    }

    #[test]
    fn metrics_are_on_with_enabled_or_a_collector_and_enabled_needs_somewhere_to_go() {
        let otlp_sink = "sink: { type: otlp, endpoint: 'https://logs.example:4317' }\n";
        let collector = "otlp: { endpoint: 'https://collector.example:4317' }";
        // sink, metrics section, on (None when the config is refused)
        let cases = [
            ("a file sink and no metrics key", "", "", Some(false)),
            ("an OTLP sink alone", otlp_sink, "", Some(false)),
            (
                "enabled with an OTLP sink",
                otlp_sink,
                "enabled: true",
                Some(true),
            ),
            (
                "enabled false with an OTLP sink",
                otlp_sink,
                "enabled: false",
                Some(false),
            ),
            ("enabled with no destination", "", "enabled: true", None),
            ("a collector alone", "", collector, Some(true)),
            (
                "a collector with an OTLP sink",
                otlp_sink,
                collector,
                Some(true),
            ),
            (
                "enabled with a collector",
                "",
                "enabled: true, otlp: { endpoint: 'https://collector.example:4317' }",
                Some(true),
            ),
            (
                "enabled false with a collector",
                "",
                "enabled: false, otlp: { endpoint: 'https://collector.example:4317' }",
                Some(false),
            ),
            (
                "enabled false with a collector and an OTLP sink",
                otlp_sink,
                "enabled: false, otlp: { endpoint: 'https://collector.example:4317' }",
                Some(false),
            ),
            (
                "enabled false with no destination",
                "",
                "enabled: false",
                Some(false),
            ),
        ];
        for (name, sink, metrics, on) in cases {
            let mut text = GOOD.to_owned();
            if !sink.is_empty() {
                text = text.split("sink:").next().unwrap().to_owned() + sink;
            }
            if !metrics.is_empty() {
                text = text.replace(
                    "state_dir:",
                    &format!("metrics: {{ {metrics} }}\nstate_dir:"),
                );
            }
            let loaded = load(&text).map(|config| config.metrics.is_on());
            assert_eq!(loaded.as_ref().ok().copied(), on, "{name}: {loaded:?}");
        }
    }

    #[test]
    fn profiles_turn_services_on_and_leave_out_always_wins() {
        // What the config adds, whether nginx and PostgreSQL are read, and whether discovery runs.
        let cases = [
            ("profiles: [high]", [false, false], false),
            ("profiles: [nginx]", [true, false], true),
            ("profiles: [nginx, nginx]", [true, false], true),
            ("profiles: [web, postgresql]", [true, true], true),
            ("profiles: [postgresql, web]", [true, true], true),
            ("profiles: [iis]", [false, false], false),
            (
                "profiles: [web, nginx, database]\nleave_out: [nginx]",
                [false, true],
                true,
            ),
            (
                "profiles: [nginx]\nleave_out: [nginx]",
                [false, false],
                false,
            ),
            ("profiles: [nginx]\nleave_out: [web]", [false, false], false),
            (
                "discover: { services: all }\nleave_out: [nginx]",
                [false, true],
                true,
            ),
            (
                "discover: { services: [nginx] }\nleave_out: [web]",
                [false, false],
                false,
            ),
            ("discover: { services: [] }", [false, false], false),
            (
                "profiles: [web, postgresql]\ndiscover: { exclude: [nginx] }",
                [false, true],
                true,
            ),
            (
                "profiles: [nginx]\ndiscover: { exclude: [nginx] }",
                [false, false],
                false,
            ),
        ];
        for (more, reads, is_on) in cases {
            let text = GOOD.replace("state_dir:", &format!("{more}\nstate_dir:"));
            let mut config = load(&text).unwrap();
            config.apply_profiles("linux");
            let discover = &config.discover;
            let read = ["nginx", "postgresql"].map(|id| discover.selects(id));
            assert_eq!((read, discover.is_on()), (reads, is_on), "{more}");
        }
    }

    #[test]
    fn docker_on_windows_is_turned_on_and_off_by_its_name() {
        for (more, reads) in [
            ("profiles: [docker]", true),
            ("profiles: [container]", true),
            ("discover: { services: all }\nleave_out: [docker]", false),
        ] {
            let text = GOOD.replace("state_dir:", &format!("{more}\nstate_dir:"));
            let mut config = load(&text).unwrap();
            config.apply_profiles("windows");
            assert_eq!(config.discover.selects("docker"), reads, "{more}");
        }
    }

    #[test]
    fn checks_are_off_until_turned_on_and_a_mistake_in_one_still_loads() {
        let site = "{ id: site.root, title: Root login, read: { setting: { file: /etc/ssh/sshd_config, format: words, key: PermitRootLogin } }, want: { one_of: [no] } }";
        // config, TLS checks on, site checks, what the warning says
        let cases = [
            ("", false, 0, None),
            ("profiles: [tls-check]\n", true, 0, None),
            (
                "profiles: [tls-check]\nchecks: { tls: { profile: { schema: 1, name: web, version: '1', extends: cnsa2, groups: x25519 } } }\n",
                true,
                0,
                None,
            ),
            (&format!("checks: {{ site: [{site}] }}\n"), false, 1, None),
            (
                "profiles: [tls-check]\nchecks: { tls: { profile: cnsa3 } }\n",
                true,
                0,
                Some(
                    "checks.tls.profile: nothing is checked, as this reporter has no profile of that name",
                ),
            ),
            (
                "profiles: [tls-check]\nchecks: { tls: { profile: { schema: 1, name: web, version: '1', groups: x2519 } } }\n",
                true,
                0,
                Some(
                    "checks.tls.profile: nothing is checked, as groups: x2519 is not a known name",
                ),
            ),
            (
                &format!("checks: {{ site: [{site}, {site}] }}\n"),
                false,
                2,
                Some("checks.site: nothing is checked, as site.root is there twice"),
            ),
            (
                "checks: { site: [{ id: site.root, command: id }] }\n",
                false,
                1,
                Some("checks.site: nothing is checked, as check 1 is not valid"),
            ),
        ];
        for (checks, tls, site, says) in cases {
            let config = load(&GOOD.replace("state_dir:", &format!("{checks}state_dir:")))
                .unwrap_or_else(|e| panic!("{checks}: {e}"));
            assert_eq!(config.checks.interval_secs, 3600);
            assert_eq!(config.checks.tls.enabled, tls, "{checks}");
            assert!(!config.checks.tls.live);
            let listed = config.checks.site.as_array().map(Vec::len);
            assert_eq!(listed, Some(site), "{checks}");
            let warned = config.warnings.iter().find(|w| w.starts_with("checks"));
            assert_eq!(warned.map(String::as_str), says, "{checks}");
        }
    }

    #[test]
    fn metrics_sample_every_minute_and_leave_out_pseudo_filesystems_and_the_loopback() {
        // config, interval, host on, exclude_types lists tmpfs, exclude lists the loopback
        let cases = [
            ("", 60, true, true, true),
            ("metrics: { interval_secs: 10 }\n", 10, true, true, true),
            (
                "metrics: { host: { enabled: false } }\n",
                60,
                false,
                true,
                true,
            ),
            (
                "metrics: { host: { filesystems: { exclude_types: [] }, interfaces: { exclude: [] } } }\n",
                60,
                true,
                false,
                false,
            ),
        ];
        for (metrics, interval, host, pseudo, loopback) in cases {
            let config =
                load(&GOOD.replace("state_dir:", &format!("{metrics}state_dir:"))).expect("loads");
            let m = &config.metrics;
            assert_eq!(m.interval_secs, interval, "{metrics:?}");
            assert_eq!(m.host.enabled, host, "{metrics:?}");
            let listed = |list: &[String], name: &str| list.iter().any(|t| t == name);
            assert_eq!(listed(&m.host.filesystems.exclude_types, "tmpfs"), pseudo);
            assert_eq!(listed(&m.host.interfaces.exclude, "lo"), loopback);
            assert!(
                m.host.filesystems.include_mountpoints.is_empty(),
                "{metrics:?}"
            );
            // A pod volume has a pod id in its path, so the default leaves such mounts out.
            let mounts = &m.host.filesystems.exclude_mountpoints;
            assert_eq!(
                (
                    listed(mounts, "/var/lib/kubelet/*"),
                    listed(mounts, "/Volumes/*")
                ),
                (true, true),
                "{metrics:?}"
            );
        }
    }

    #[test]
    fn tags_and_fields_reach_the_pipeline() {
        let config = load(&GOOD.replace(
            "state_dir:",
            "agent: { tags: [site-a, dc], fields: { team: soc, tier: 1 } }\nstate_dir:",
        ))
        .unwrap();
        let labels = config.pipeline_config().labels;
        assert_eq!(labels.tags, vec!["site-a", "dc"]);
        assert_eq!(labels.fields["team"], "soc");
        assert_eq!(labels.fields["tier"], 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_only_the_agent_can_read_is_used() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "from-file\n").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let text = GOOD.replace("token: abc", &format!("token_file: '{}'", token.display()));
        let config = load(&text).unwrap();
        let SinkSection::Http(http) = &config.sink else {
            panic!("not http")
        };
        let Auth::Bearer(read) = &http.to_sink_config().endpoints[0].auth else {
            panic!("not bearer")
        };
        assert_eq!(read, "from-file");

        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(err.contains("sink.endpoints[0].auth"), "{err}");

        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&token, "\n").unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(
            err.contains("sink.endpoints[0].auth.token: `token_file` holds no token"),
            "{err}"
        );

        // The scrub hash key is read the same way.
        let key = dir.path().join("scrub.key");
        std::fs::write(&key, "the site's own key\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let text = GOOD.replace(
            "state_dir:",
            &format!(
                "scrub: {{ redaction: hash, hash_key_file: '{}' }}\nstate_dir:",
                key.display()
            ),
        );
        let config = load(&text).unwrap();
        assert!(config.scrub.hash_key.is_some());
        assert!(
            !format!("{config:?}").contains("own key"),
            "the key in Debug"
        );
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(err.contains("scrub.hash_key_file"), "{err}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&key, "\n").unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(
            err.contains("scrub.hash_key_file") && err.contains("holds no key"),
            "{err}"
        );
        std::fs::write(&key, "site key\n").unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(
            err.contains("scrub.hash_key_file") && err.contains("holds a key under 16 bytes"),
            "{err}"
        );
    }

    #[test]
    fn credentials_never_reach_debug_output() {
        let text = GOOD
            .replace(
                "https://backup.example/ingest",
                "https://hubuser:hubpass@backup.example/ingest",
            )
            .replace(
                "  endpoints:\n",
                "  headers: { X-Api-Key: headerval }\n  proxy: 'http://pxuser:pxpass@proxy.example:3128'\n  endpoints:\n",
            );
        let config = load(&text).unwrap();
        let shown = format!("{config:?}");
        for fake in ["abc", "hubuser", "hubpass", "headerval", "pxuser", "pxpass"] {
            assert!(!shown.contains(fake), "`{fake}` in Debug output: {shown}");
        }
        assert!(
            shown.contains("X-Api-Key") && shown.contains("hub.example"),
            "redaction removed what a reader needs: {shown}"
        );
    }

    /// scalo's TLS profile parity fixture, from the package of the scalo version Cargo.lock pins
    /// in cargo's registry, which a build always holds. `cargo metadata` would fetch every
    /// platform's crates, so it fails offline.
    fn scalo_tls_parity() -> serde_json::Value {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
                .unwrap();
        let version = lock
            .split("[[package]]")
            .find(|package| package.lines().any(|line| line == "name = \"scalo\""))
            .and_then(|package| {
                package
                    .lines()
                    .find_map(|line| line.strip_prefix("version = \""))
            })
            .and_then(|version| version.strip_suffix('"'))
            .unwrap();
        let cargo_home = std::env::var_os("CARGO_HOME").map_or_else(
            || {
                let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
                PathBuf::from(home.unwrap()).join(".cargo")
            },
            PathBuf::from,
        );
        let package = std::fs::read_dir(cargo_home.join("registry").join("src"))
            .unwrap()
            .map(|index| index.unwrap().path().join(format!("scalo-{version}")))
            .find(|package| package.is_dir())
            .unwrap_or_else(|| panic!("scalo {version} isn't in {}", cargo_home.display()));
        let fixture = package.join("tests/fixtures/crypto_profiles_parity.json");
        serde_json::from_str(&std::fs::read_to_string(fixture).unwrap()).unwrap()
    }

    fn strings(list: &serde_json::Value) -> Vec<&str> {
        list.as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect()
    }

    #[test]
    fn a_sink_tls_profile_and_exception_reach_its_settings_and_cnsa2_is_the_default() {
        let settings = |extra: &str| {
            let config =
                load(&GOOD.replace("  type: http\n", &format!("  type: http\n{extra}"))).unwrap();
            let SinkSection::Http(http) = &config.sink else {
                panic!("not an http sink")
            };
            http.tls.to_settings()
        };
        let with_tls = |tls: &str| {
            GOOD.replace(
                "  type: http\n",
                &format!("  type: http\n  tls: {{ {tls} }}\n"),
            )
        };
        let profile = |name: &str| settings(&format!("  tls: {{ profile: {name} }}\n")).profile;
        let parity = scalo_tls_parity();
        let rules = &parity["rules"];

        assert_eq!(settings("").profile, TlsProfile::Cnsa2);
        assert_eq!(
            settings("").profile,
            profile(rules["default"].as_str().unwrap())
        );
        assert!(settings("").exception.is_none());
        assert_eq!(
            strings(&rules["profiles"]),
            TlsProfile::NAMES,
            "scalo's profile names"
        );
        for (name, want) in [
            ("cnsa2", TlsProfile::Cnsa2),
            ("cnsa2-strict", TlsProfile::Cnsa2Strict),
            ("public-web", TlsProfile::PublicWeb),
        ] {
            assert_eq!(profile(name), want, "{name}");
        }
        for name in strings(&rules["retired"]) {
            assert!(
                load(&with_tls(&format!("profile: {name}"))).is_err(),
                "{name}"
            );
        }
        // ChaCha20 is in no profile, so the exception adds to every profile that takes one.
        for case in parity["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let excepted = load(&with_tls(&format!(
                "profile: {name}, exception: {{ name: hub, reason: r, ciphers: TLS_CHACHA20_POLY1305_SHA256 }}"
            )));
            assert_eq!(
                excepted.as_ref().is_ok(),
                case["takes_exceptions"] == true,
                "{name} with an exception: {:?}",
                excepted.err()
            );
        }

        let hub = settings(
            "  tls: { exception: { name: esh-intake, reason: TLS 1.2 only, versions: tls12 } }\n",
        );
        let public = settings("  tls: { exception: public-rest }\n").exception;
        assert_eq!(public.unwrap().name(), "public-rest");
        let exception = hub.exception.unwrap();
        assert_eq!(exception.name(), "esh-intake");
        assert_eq!(exception.reason(), "TLS 1.2 only");
        assert_eq!(
            exception.names(scalo::tls::ExceptionAxis::Versions),
            ["tls12"]
        );
    }

    #[test]
    fn plain_tcp_syslog_goes_off_this_machine_only_when_allowed() {
        let syslog = |sink: &str| {
            let head = GOOD.split("sink:\n").next().unwrap();
            load(&format!("{head}sink: {{ type: syslog, {sink} }}\n"))
        };
        for sink in [
            "address: 'collector.example:6514'",
            "address: 'collector.example:6514', transport: tls",
            "address: '127.0.0.1:514', transport: tcp",
            "address: 'localhost:514', transport: tcp",
            "address: '[::1]:514', transport: tcp",
            "address: 'collector.example:514', transport: tcp, allow_insecure_transport: true",
        ] {
            syslog(sink).unwrap_or_else(|e| panic!("{sink} refused: {e}"));
        }
        for sink in [
            "address: 'collector.example:514', transport: tcp",
            "address: '10.0.0.5:514', transport: tcp",
            "address: 'localhost.example.com:514', transport: tcp",
            "address: '10.0.0.5:514', transport: tcp, allow_insecure_transport: false",
        ] {
            let err = syslog(sink).expect_err(sink).to_string();
            assert!(err.contains("sink.transport"), "{sink}: {err}");
            assert!(err.contains("allow_insecure_transport"), "{sink}: {err}");
        }
    }

    #[test]
    fn one_way_udp_says_what_it_gives_up_and_goes_fast_enough_for_a_batch() {
        let udp = |sink: &str, rest: &str| {
            let head = GOOD.split("sink:\n").next().unwrap();
            load(&format!("{head}sink: {{ type: udp, {sink} }}\n{rest}"))
        };
        let far = "address: 'diode.example:7400', allow_insecure_transport: true, delivery: none";
        let slow = format!("{far}, rate_bytes_per_sec: 27000, max_message_bytes: 200000");
        for (sink, rest) in [
            (far, ""),
            ("address: '[::1]:7400', delivery: none", ""),
            (
                &slow,
                "pipeline: { max_bytes: 100000, attempt_timeout_ms: 60000 }\n",
            ),
        ] {
            udp(sink, rest).unwrap_or_else(|e| panic!("{sink} refused: {e}"));
        }
        let bad = |sink: &str| format!("{far}, {sink}");
        for (sink, named) in [
            ("address: '127.0.0.1:7400'".to_owned(), "delivery"),
            (
                "address: '127.0.0.1:7400', delivery: at_least_once".to_owned(),
                "expected one of none",
            ),
            (
                "address: '127.0.0.1', delivery: none".to_owned(),
                "sink.address",
            ),
            (
                "address: 'udp://u:hunter2@127.0.0.1:7400', delivery: none".to_owned(),
                "`udp://127.0.0.1:7400` is not host:port",
            ),
            (
                "address: '10.0.0.5:7400', delivery: none".to_owned(),
                "allow_insecure_transport",
            ),
            (bad("max_message_bytes: 2047"), "sink.max_message_bytes"),
            (slow, "sink.rate_bytes_per_sec"),
            (bad("rate_bytes_per_sec: 0"), "sink.rate_bytes_per_sec"),
            (bad("burst_packets: 15000"), "sink.burst_packets"),
            (bad("tls: { exclusive: true }"), "tls"),
        ] {
            let err = udp(&sink, "").expect_err(&sink).to_string();
            assert!(err.contains(named), "{sink}: {err}");
        }
        let long = "x".repeat(32 << 10);
        for labels in [
            format!("fields: {{ note: {long} }}"),
            format!("tags: [{long}]"),
        ] {
            assert!(
                udp(far, &format!("agent: {{ {labels} }}\n")).is_err(),
                "labels that make every batch 16 times as big"
            );
        }
        let most = format!("pipeline: {{ max_bytes: {} }}\n", i64::MAX);
        assert!(udp(&bad("datagram_bytes: 48"), &most).is_err());
        let short = bad("max_message_bytes: 2048, rate_bytes_per_sec: 1000000");
        for (max_events, fits) in [(5000, false), (500, true)] {
            let rest = format!("pipeline: {{ max_events: {max_events} }}\n");
            assert_eq!(
                udp(&short, &rest).is_ok(),
                fits,
                "{max_events} short messages"
            );
        }
        let SinkSection::Udp(section) = udp(far, "").unwrap().sink else {
            panic!("another sink");
        };
        let named = UdpSection {
            sender: Some("site-a".into()),
            datagram_bytes: 1300,
            max_message_bytes: 1 << 19,
            rate_bytes_per_sec: 2_000_000,
            repair_percent: 30,
            burst_packets: 50,
            ..section.clone()
        };
        for (section, sender, sizes) in [
            (section, "web1", (1400, 1 << 20, 1_250_000, 20, 100)),
            (named, "site-a", (1300, 1 << 19, 2_000_000, 30, 50)),
        ] {
            let config = section.to_sink_config("web1");
            assert_eq!(config.address, "diode.example:7400");
            assert_eq!(config.sender.as_deref(), Some(sender));
            let got = (
                config.datagram_bytes,
                config.max_message_bytes,
                config.rate_bytes_per_sec,
                config.repair_percent,
                config.burst_packets,
            );
            assert_eq!(got, sizes);
        }
    }

    #[test]
    fn a_port_the_url_parser_drops_is_still_one_the_config_names() {
        for (text, names) in [
            ("http://localhost:80", true),
            ("http://127.0.0.1:080/x", true),
            ("http://[::1]:4317", true),
            ("http://[::1]", false),
            ("http://localhost/x:80", false),
        ] {
            assert_eq!(
                names_port(&Url::parse(text).unwrap(), text),
                names,
                "{text}"
            );
        }
    }

    #[test]
    fn plain_http_is_accepted_for_this_machine_only() {
        let with_url = |url: &str| GOOD.replace("https://hub.example/ingest", url);
        for url in [
            "https://hub.example/ingest",
            "http://127.0.0.1:8080/ingest",
            "http://127.8.9.1/ingest",
            "http://localhost:8080/ingest",
            "http://LOCALHOST/ingest",
            "http://[::1]:8080/ingest",
        ] {
            load(&with_url(url)).unwrap_or_else(|e| panic!("{url} refused: {e}"));
        }
        for url in [
            "http://hub.example/ingest",
            "http://10.0.0.5/ingest",
            "http://localhost.example.com/ingest",
            "http://s3cretpw@hub.example/ingest",
        ] {
            let err = load(&with_url(url)).expect_err(url).to_string();
            assert!(err.contains("sink.endpoints[0].url"), "{url}: {err}");
            assert!(!err.contains("s3cretpw"), "userinfo in the error: {err}");
        }
    }

    #[test]
    fn tls_files_are_present_absolute_and_hold_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let issued = rcgen::generate_simple_self_signed(vec!["hub.example".to_owned()]).unwrap();
        std::fs::write(&ca, issued.cert.pem()).unwrap();
        let junk = dir.path().join("junk.pem");
        std::fs::write(&junk, "not a certificate\n").unwrap();
        let tls = |files: &[&Path], exclusive: bool| {
            let list: Vec<String> = files.iter().map(|f| format!("'{}'", f.display())).collect();
            GOOD.replace(
                "  endpoints:\n",
                &format!(
                    "  tls: {{ extra_ca: [{}], exclusive: {exclusive} }}\n  endpoints:\n",
                    list.join(", ")
                ),
            )
        };

        load(&tls(&[&ca], true)).unwrap();
        let missing = dir.path().join("missing.pem");
        let cases = [
            (tls(&[&junk], false), "sink.tls.extra_ca[0]"),
            (tls(&[&ca, &junk], false), "sink.tls.extra_ca[1]"),
            (tls(&[&missing], false), "sink.tls.extra_ca[0]"),
            (tls(&[], true), "sink.tls.exclusive"),
            (
                GOOD.replace(
                    "  endpoints:\n",
                    "  tls: { extra_ca: ['ca.pem'] }\n  endpoints:\n",
                ),
                "sink.tls.extra_ca[0]: `ca.pem` is relative",
            ),
            (
                GOOD.replace(
                    "  endpoints:\n",
                    "  tls: { client_identity: id.pem }\n  endpoints:\n",
                ),
                "sink.tls.client_identity",
            ),
        ];
        for (text, needle) in cases {
            let err = load(&text).expect_err(needle).to_string();
            assert!(err.contains(needle), "wanted `{needle}` in: {err}");
        }
    }

    /// `HYPERI_AGENT_WRITE_SCHEMA=1` rewrites the committed schema from these types.
    #[test]
    fn the_committed_schemas_match_the_code() {
        let schemas = [
            ("agent-config", schemars::schema_for!(AgentConfig)),
            (
                "service-definition",
                schemars::schema_for!(crate::catalogue::Definition),
            ),
        ];
        for (name, schema) in schemas {
            let text = serde_json::to_string_pretty(&schema).unwrap() + "\n";
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../schema/{name}.schema.json"));
            if std::env::var_os("HYPERI_AGENT_WRITE_SCHEMA").is_some() {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, &text).unwrap();
            }
            // A Windows checkout can turn the committed LF endings into CRLF.
            let committed = std::fs::read_to_string(&path)
                .unwrap_or_default()
                .replace("\r\n", "\n");
            let first_difference = committed
                .lines()
                .zip(text.lines())
                .position(|(a, b)| a != b);
            assert!(
                committed == text,
                "schema/{name}.schema.json is stale from line {:?}: run this test with \
                 HYPERI_AGENT_WRITE_SCHEMA=1",
                first_difference.map(|n| n + 1)
            );
        }
    }
}
