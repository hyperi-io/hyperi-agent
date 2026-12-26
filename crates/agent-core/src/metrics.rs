// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics.rs
// Purpose:   Host and agent measurements, recorded through the metrics facade
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Host and agent measurements, recorded through the `metrics` facade.
//!
//! A value goes through `metrics::gauge!`, `counter!` and `histogram!`, so collection is
//! apart from the exporter: [`Export`] installs scalo's OTLP push when the sink is OTLP, and
//! with no recorder installed the facade discards each value. The gauges in `LIVE` go through
//! `live`, as what they measure can go away. Host series follow
//! the OpenTelemetry semantic conventions for system metrics (v1.45.0). The agent's series use
//! scalo's `ServiceMetrics` names where scalo has one. `DESCRIPTORS` is the one list of
//! names, units and attributes: [`describe_all`] hands it to the recorder and [`manifest`]
//! writes it as `docs/metrics-manifest.json`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use glob::{MatchOptions, Pattern, PatternError};
use metrics::Unit;
use scalo::metrics::{MetricsConfig, MetricsManager, OtelMetricsConfig};
use serde::Serialize;
use sysinfo::{DiskRefreshKind, Disks, MemoryRefreshKind, Networks, System};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::cert_health::{CertWatch, CertWindow};
use crate::config::{HostMetricsSection, MIN_METRICS_INTERVAL_SECS, MetricsSection};
use crate::otlp_sink::{OtlpConnection, SERVICE_NAME};
use crate::pass::Pass;
use crate::pipeline::PipelineStats;
use crate::platform::{CpuMode, CpuTimes, InterfaceDrops, Platform};

mod live;

use live::Live;

const CPU_UTILIZATION: &str = "system.cpu.utilization";
const MEMORY_USAGE: &str = "system.memory.usage";
const MEMORY_UTILIZATION: &str = "system.memory.utilization";
const FILESYSTEM_USAGE: &str = "system.filesystem.usage";
const FILESYSTEM_UTILIZATION: &str = "system.filesystem.utilization";
const NETWORK_IO: &str = "system.network.io";
const NETWORK_ERRORS: &str = "system.network.errors";
const NETWORK_DROPPED: &str = "system.network.packet.dropped";
const UPTIME: &str = "system.uptime";
const PAGING_USAGE: &str = "system.paging.usage";

const RECORDS_RECEIVED: &str = "records_received_total";
const RECORDS_FILTERED: &str = "records_filtered_total";
const RECORDS_DELIVERED: &str = "records_delivered_total";
const RECORDS_DLQ: &str = "records_dlq_total";
const PIPELINE_RETRIES: &str = "pipeline_retries_total";
const SEND_DURATION: &str = "transport_send_duration_seconds";
const SINK_FILTERED: &str = "agent_sink_filtered_total";
const SOURCE_QUEUE_DEPTH: &str = "agent_source_queue_depth";
const OLDEST_UNREAD_AGE: &str = "agent_pipeline_oldest_unread_age_seconds";
const LAST_DELIVERY: &str = "agent_pipeline_last_delivery_timestamp_seconds";
const MEMORY_PAUSED: &str = "agent_pipeline_memory_paused";
const MEMORY_PAUSES: &str = "agent_pipeline_memory_pauses_total";
const SOURCE_ERRORS: &str = "agent_source_errors_total";
const SOURCE_GAPS: &str = "agent_source_gaps_total";
const SOURCE_UNDECODABLE: &str = "agent_source_undecodable_total";
const HELD_DELETED: &str = "agent_held_deleted_bytes";
const CERT_EXPIRY: &str = "agent_tls_client_cert_expiry_timestamp_seconds";
const SCRUB_FINDINGS: &str = "agent_scrub_findings_total";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instrument {
    Counter,
    Gauge,
    Histogram,
}

impl Instrument {
    const fn label(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

/// One series name with the type, unit and attribute keys every value recorded under it has.
struct Descriptor {
    name: &'static str,
    instrument: Instrument,
    /// None for a count, and for a fraction, which the facade has no unit for.
    unit: Option<Unit>,
    description: &'static str,
    labels: &'static [&'static str],
    /// `host` for the system conventions, `platform` for scalo's names, `app` for the rest.
    group: &'static str,
}

/// The gauges of what can go away while the agent runs.
const LIVE: &[&str] = &[
    FILESYSTEM_USAGE,
    FILESYSTEM_UTILIZATION,
    PAGING_USAGE,
    SOURCE_QUEUE_DEPTH,
];

const FILESYSTEM_LABELS: &[&str] = &[
    "system.device.name",
    "system.filesystem.mode",
    "system.filesystem.mountpoint",
    "system.filesystem.state",
    "system.filesystem.type",
];

const NETWORK_LABELS: &[&str] = &["network.interface.name", "network.io.direction"];

const DESCRIPTORS: &[Descriptor] = &[
    Descriptor {
        name: CPU_UTILIZATION,
        instrument: Instrument::Gauge,
        unit: None,
        description: "Fraction of the host's CPU time spent in each mode over the last interval, 0 to 1. The modes the OS reports add up to 1",
        labels: &["cpu.mode"],
        group: "host",
    },
    Descriptor {
        name: MEMORY_USAGE,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Bytes),
        description: "Memory in bytes by state: available, and used as the total less available",
        labels: &["system.memory.state"],
        group: "host",
    },
    Descriptor {
        name: MEMORY_UTILIZATION,
        instrument: Instrument::Gauge,
        unit: None,
        description: "Fraction of memory by state, 0 to 1. Used and available add up to 1",
        labels: &["system.memory.state"],
        group: "host",
    },
    Descriptor {
        name: FILESYSTEM_USAGE,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Bytes),
        description: "Filesystem bytes by state: free to unprivileged users, and used as the size less free",
        labels: FILESYSTEM_LABELS,
        group: "host",
    },
    Descriptor {
        name: FILESYSTEM_UTILIZATION,
        instrument: Instrument::Gauge,
        unit: None,
        description: "Fraction of the filesystem's bytes used, 0 to 1",
        labels: FILESYSTEM_LABELS,
        group: "host",
    },
    Descriptor {
        name: NETWORK_IO,
        instrument: Instrument::Counter,
        unit: Some(Unit::Bytes),
        description: "Bytes received and transmitted by an interface since the host started",
        labels: NETWORK_LABELS,
        group: "host",
    },
    Descriptor {
        name: NETWORK_ERRORS,
        instrument: Instrument::Counter,
        unit: None,
        description: "{error} Receive and transmit errors on an interface since the host started",
        labels: NETWORK_LABELS,
        group: "host",
    },
    Descriptor {
        name: NETWORK_DROPPED,
        instrument: Instrument::Counter,
        unit: None,
        description: "{packet} Packets an interface dropped with no error since the host started. macOS has no transmit count",
        labels: NETWORK_LABELS,
        group: "host",
    },
    Descriptor {
        name: UPTIME,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Seconds),
        description: "Seconds the host has been running",
        labels: &[],
        group: "host",
    },
    Descriptor {
        name: PAGING_USAGE,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Bytes),
        description: "Swap, or the pagefile on Windows, in bytes by state: free, and used as the total less free",
        labels: &["system.paging.state"],
        group: "host",
    },
    Descriptor {
        name: RECORDS_RECEIVED,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records read from each source, those it dropped and those read again after a reload included",
        labels: &["source"],
        group: "platform",
    },
    Descriptor {
        name: RECORDS_FILTERED,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records a source read and did not send: dropped by its include and exclude patterns or its filter rules, or a line it could not use",
        labels: &["source"],
        group: "platform",
    },
    Descriptor {
        name: RECORDS_DELIVERED,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records the sink stored",
        labels: &["transport"],
        group: "platform",
    },
    Descriptor {
        name: RECORDS_DLQ,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records the receiver rejected for good, written to the reject file",
        labels: &["transport"],
        group: "platform",
    },
    Descriptor {
        name: PIPELINE_RETRIES,
        instrument: Instrument::Counter,
        unit: None,
        description: "Source restarts after a failure (stage source) and delivery attempts answered with a retry or a hold (stage sink)",
        labels: &["stage"],
        group: "platform",
    },
    Descriptor {
        name: SEND_DURATION,
        instrument: Instrument::Histogram,
        unit: Some(Unit::Seconds),
        description: "Time a delivery attempt to the sink took, a failed or timed-out attempt included",
        labels: &["transport"],
        group: "platform",
    },
    Descriptor {
        name: SINK_FILTERED,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records the sink's filter rules dropped before delivery",
        labels: &["transport"],
        group: "app",
    },
    Descriptor {
        name: SOURCE_QUEUE_DEPTH,
        instrument: Instrument::Gauge,
        unit: None,
        description: "Records a source has sent into the pipeline's channel and the pipeline has not taken out yet",
        labels: &["source"],
        group: "app",
    },
    Descriptor {
        name: OLDEST_UNREAD_AGE,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Seconds),
        description: "Age of the oldest record read and not yet delivered or rejected, 0 when none waits",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: LAST_DELIVERY,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Seconds),
        description: "Unix time the sink last stored a batch, 0 before the first",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: MEMORY_PAUSED,
        instrument: Instrument::Gauge,
        unit: None,
        description: "1 while reading is paused because process memory reached pipeline.memory_limit_mb, else 0",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: MEMORY_PAUSES,
        instrument: Instrument::Counter,
        unit: None,
        description: "Times reading paused because process memory reached its limit",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: SOURCE_ERRORS,
        instrument: Instrument::Counter,
        unit: None,
        description: "Errors a source has hit since the agent started, as the heartbeat counts them",
        labels: &["source"],
        group: "app",
    },
    Descriptor {
        name: SOURCE_GAPS,
        instrument: Instrument::Counter,
        unit: None,
        description: "Gap records a source has sent, each marking records it could not read",
        labels: &["source"],
        group: "app",
    },
    Descriptor {
        name: SOURCE_UNDECODABLE,
        instrument: Instrument::Counter,
        unit: None,
        description: "Records a file source sent with bytes that didn't decode in the file's encoding, each written as U+FFFD",
        labels: &["source"],
        group: "app",
    },
    Descriptor {
        name: HELD_DELETED,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Bytes),
        description: "Bytes held in deleted files that running sources still have open, which the disk can't free",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: CERT_EXPIRY,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Seconds),
        description: "Unix time the first of the client certificates stops being valid, as loaded. Absent when there are none, and 0 once a reload removes the last",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: SCRUB_FINDINGS,
        instrument: Instrument::Counter,
        unit: None,
        description: "What scrubbing found, by rule, layer and kind: redacted, observed, allowlisted_value, excepted_field, low_entropy, malformed or log_fp (a log value a check would wrongly take for PII or a secret, left alone). A rule the running config's scrubber left out counts 1 as skipped_rule",
        labels: &["kind", "layer", "rule"],
        group: "app",
    },
];

/// Describes every series to the installed recorder, so an exporter has each one's unit and
/// description before the first value arrives. Call it before the values are recorded.
pub fn describe_all() {
    for d in DESCRIPTORS.iter().filter(|d| !LIVE.contains(&d.name)) {
        match (d.instrument, d.unit) {
            (Instrument::Counter, Some(unit)) => {
                metrics::describe_counter!(d.name, unit, d.description);
            }
            (Instrument::Counter, None) => metrics::describe_counter!(d.name, d.description),
            (Instrument::Gauge, Some(unit)) => {
                metrics::describe_gauge!(d.name, unit, d.description);
            }
            (Instrument::Gauge, None) => metrics::describe_gauge!(d.name, d.description),
            (Instrument::Histogram, Some(unit)) => {
                metrics::describe_histogram!(d.name, unit, d.description);
            }
            (Instrument::Histogram, None) => metrics::describe_histogram!(d.name, d.description),
        }
    }
}

#[derive(Serialize)]
struct Manifest {
    schema_version: u32,
    app: &'static str,
    namespace: &'static str,
    version: &'static str,
    commit: &'static str,
    registered_at: &'static str,
    metrics: Vec<ManifestMetric>,
}

#[derive(Serialize)]
struct ManifestMetric {
    name: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    description: &'static str,
    unit: String,
    labels: &'static [&'static str],
    group: &'static str,
}

/// The metric manifest, in the format scalo's `/metrics/manifest` serves, as
/// `docs/metrics-manifest.json` holds it. A name scalo has too is scalo's, and the agent's own
/// start with `agent_`.
///
/// # Panics
///
/// Never in practice: the manifest holds only strings and numbers.
#[must_use]
pub fn manifest() -> String {
    let manifest = Manifest {
        schema_version: 1,
        app: "hyperi-agent",
        namespace: "",
        version: crate::VERSION,
        commit: "unknown",
        registered_at: "",
        metrics: DESCRIPTORS
            .iter()
            .map(|d| {
                let (unit, description) = manifest_unit(d);
                ManifestMetric {
                    name: d.name,
                    kind: d.instrument.label(),
                    description,
                    unit,
                    labels: d.labels,
                    group: d.group,
                }
            })
            .collect(),
    };
    let mut text = serde_json::to_string_pretty(&manifest).unwrap_or_default();
    text.push('\n');
    text
}

/// A descriptor's unit and description as the manifest holds them, which is how scalo exports
/// them: with no facade unit, a description that opens with an `{annotation}` gives it as the
/// unit and loses it from the text.
fn manifest_unit(d: &Descriptor) -> (String, &'static str) {
    if d.unit.is_none()
        && let Some(rest) = d.description.trim_start().strip_prefix('{')
        && let Some((annotation, text)) = rest.split_once('}')
    {
        return (format!("{{{annotation}}}"), text.trim());
    }
    (
        d.unit.map_or_default(|u| u.as_str()).to_owned(),
        d.description,
    )
}

/// The filesystems and interfaces a config lets through.
#[derive(Debug)]
pub struct HostFilters {
    include_mountpoints: Vec<Pattern>,
    exclude_mountpoints: Vec<Pattern>,
    include_types: Vec<String>,
    exclude_types: Vec<String>,
    include_interfaces: Vec<Pattern>,
    exclude_interfaces: Vec<Pattern>,
}

fn patterns(list: &[String]) -> Result<Vec<Pattern>, PatternError> {
    list.iter().map(|p| Pattern::new(p)).collect()
}

fn lowered(list: &[String]) -> Vec<String> {
    list.iter().map(|t| t.to_lowercase()).collect()
}

/// Whether the list is empty or `hit` is true for some entry: an include list.
fn included<T>(list: &[T], hit: impl Fn(&T) -> bool) -> bool {
    list.is_empty() || list.iter().any(hit)
}

impl HostFilters {
    /// Compiles the patterns of `section`.
    ///
    /// # Errors
    ///
    /// Returns the first pattern that does not compile. The config check rejects those.
    pub fn new(section: &HostMetricsSection) -> Result<Self, PatternError> {
        let (filesystems, interfaces) = (&section.filesystems, &section.interfaces);
        Ok(Self {
            include_mountpoints: patterns(&filesystems.include_mountpoints)?,
            exclude_mountpoints: patterns(&filesystems.exclude_mountpoints)?,
            include_types: lowered(&filesystems.include_types),
            exclude_types: lowered(&filesystems.exclude_types),
            include_interfaces: patterns(&interfaces.include)?,
            exclude_interfaces: patterns(&interfaces.exclude)?,
        })
    }

    /// Whether the filesystem at `mountpoint` of type `fs_type` is reported.
    #[must_use]
    pub fn filesystem(&self, mountpoint: &str, fs_type: &str) -> bool {
        // Windows drive letters differ in case between tools, and no other OS folds it.
        let options = MatchOptions {
            case_sensitive: !cfg!(windows),
            require_literal_separator: false,
            require_literal_leading_dot: false,
        };
        let matches = |p: &Pattern| p.matches_with(mountpoint, options);
        let fs_type = fs_type.to_lowercase();
        included(&self.include_mountpoints, matches)
            && !self.exclude_mountpoints.iter().any(matches)
            && included(&self.include_types, |t| *t == fs_type)
            && !self.exclude_types.contains(&fs_type)
    }

    /// Whether the network interface called `name` is reported.
    #[must_use]
    pub fn interface(&self, name: &str) -> bool {
        let options = MatchOptions {
            case_sensitive: false,
            require_literal_separator: false,
            require_literal_leading_dot: false,
        };
        let matches = |p: &Pattern| p.matches_with(name, options);
        included(&self.include_interfaces, matches) && !self.exclude_interfaces.iter().any(matches)
    }
}

/// What one pass read from the host, before any filter.
#[derive(Debug, Default)]
struct HostReading {
    /// Share of CPU time in each mode, 0 to 1. Empty until two reads are an interval apart.
    cpu: Vec<(CpuMode, f64)>,
    memory: Option<MemoryReading>,
    /// Swap, or the pagefile. None when the host has none.
    paging: Option<PagingReading>,
    /// Seconds since the host started.
    uptime: Option<u64>,
    interfaces: Vec<InterfaceReading>,
    drops: Vec<InterfaceDrops>,
}

#[derive(Debug, Clone, Copy)]
struct MemoryReading {
    total: u64,
    available: u64,
}

#[derive(Debug, Clone, Copy)]
struct PagingReading {
    total: u64,
    free: u64,
}

#[derive(Debug)]
struct FilesystemReading {
    device: String,
    mountpoint: String,
    fs_type: String,
    read_only: bool,
    total: u64,
    available: u64,
}

#[derive(Debug)]
struct InterfaceReading {
    name: String,
    received: u64,
    transmitted: u64,
    receive_errors: u64,
    transmit_errors: u64,
}

/// A byte or count as a gauge value. A host's counts stay far below 2^53, where `f64` is exact.
#[expect(clippy::cast_precision_loss, reason = "counts below 2^53 are exact")]
const fn as_value(n: u64) -> f64 {
    n as f64
}

/// `part` over `whole`, or None when there is no whole.
fn fraction(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| (as_value(part) / as_value(whole)).clamp(0.0, 1.0))
}

/// Records one pass of the host's values, those `filters` leave out excepted.
fn record_host(reading: &HostReading, filters: &HostFilters, live: &Live) {
    for &(mode, share) in &reading.cpu {
        metrics::gauge!(CPU_UTILIZATION, "cpu.mode" => mode.as_str()).set(share);
    }
    if let Some(MemoryReading { total, available }) = reading.memory {
        let used = total.saturating_sub(available);
        for (state, bytes) in [("used", used), ("available", available)] {
            metrics::gauge!(MEMORY_USAGE, "system.memory.state" => state).set(as_value(bytes));
            if let Some(share) = fraction(bytes, total) {
                metrics::gauge!(MEMORY_UTILIZATION, "system.memory.state" => state).set(share);
            }
        }
    }
    let paging = reading
        .paging
        .map_or_default(|PagingReading { total, free }| {
            let free = free.min(total);
            let state = |state: &str, bytes| {
                let labels = vec![("system.paging.state", state.to_owned())];
                (labels, as_value(bytes))
            };
            vec![state("used", total - free), state("free", free)]
        });
    live.set(PAGING_USAGE, paging);
    if let Some(seconds) = reading.uptime {
        metrics::gauge!(UPTIME).set(as_value(seconds));
    }
    for net in reading
        .interfaces
        .iter()
        .filter(|net| filters.interface(&net.name))
    {
        record_interface(net);
    }
    for drops in reading
        .drops
        .iter()
        .filter(|drops| filters.interface(&drops.name))
    {
        record_drops(drops);
    }
}

/// Records the filesystems `filters` let through, which are then all that is reported.
fn record_filesystems(all: &[FilesystemReading], filters: &HostFilters, live: &Live) {
    let (mut usage, mut utilization) = (Vec::new(), Vec::new());
    // sysinfo leaves the total at 0 when the OS gives no size, as for a share whose server died.
    let known = all.iter().filter(|fs| fs.total > 0);
    for fs in known.filter(|fs| filters.filesystem(&fs.mountpoint, &fs.fs_type)) {
        let used = fs.total.saturating_sub(fs.available);
        let mode = if fs.read_only { "ro" } else { "rw" };
        let labels = |state: &str| {
            vec![
                ("system.device.name", fs.device.clone()),
                ("system.filesystem.mode", mode.to_owned()),
                ("system.filesystem.mountpoint", fs.mountpoint.clone()),
                ("system.filesystem.state", state.to_owned()),
                ("system.filesystem.type", fs.fs_type.clone()),
            ]
        };
        usage.push((labels("used"), as_value(used)));
        usage.push((labels("free"), as_value(fs.available)));
        if let Some(share) = fraction(used, fs.total) {
            utilization.push((labels("used"), share));
        }
    }
    live.set(FILESYSTEM_USAGE, usage);
    live.set(FILESYSTEM_UTILIZATION, utilization);
}

fn record_drops(drops: &InterfaceDrops) {
    for (direction, count) in [
        ("receive", Some(drops.received)),
        ("transmit", drops.transmitted),
    ] {
        if let Some(count) = count {
            metrics::counter!(
                NETWORK_DROPPED,
                "network.interface.name" => drops.name.clone(),
                "network.io.direction" => direction,
            )
            .absolute(count);
        }
    }
}

fn record_interface(net: &InterfaceReading) {
    for (direction, bytes, errors) in [
        ("receive", net.received, net.receive_errors),
        ("transmit", net.transmitted, net.transmit_errors),
    ] {
        metrics::counter!(
            NETWORK_IO,
            "network.interface.name" => net.name.clone(),
            "network.io.direction" => direction,
        )
        .absolute(bytes);
        metrics::counter!(
            NETWORK_ERRORS,
            "network.interface.name" => net.name.clone(),
            "network.io.direction" => direction,
        )
        .absolute(errors);
    }
}

/// Each mode's share of the CPU time between two reads, 0 to 1. Empty when no time passed, or
/// when a counter went backwards, which is a reset and has no interval to measure. Linux's
/// iowait can go backwards with no reset, and counts nothing then.
fn cpu_shares(before: &CpuTimes, now: &CpuTimes) -> Vec<(CpuMode, f64)> {
    let mut deltas = Vec::new();
    for (mode, time) in now.iter() {
        match before.get(mode) {
            Some(was) if time >= was || mode == CpuMode::Iowait => {
                deltas.push((mode, time.saturating_sub(was)));
            }
            Some(_) => return Vec::new(),
            None => {}
        }
    }
    let total: u64 = deltas.iter().map(|&(_, d)| d).sum();
    if total == 0 {
        return Vec::new();
    }
    deltas
        .into_iter()
        .map(|(mode, d)| (mode, as_value(d) / as_value(total)))
        .collect()
}

/// Reads the host: memory and interfaces through sysinfo, and CPU time and dropped
/// packets through the OS crate's [`Platform`]. CPU use is the change since the last read, so
/// the first read after [`HostSampler::prime`] needs an interval.
struct HostSampler {
    system: System,
    networks: Networks,
    platform: Option<Arc<dyn Platform>>,
    /// CPU time at the last read.
    cpu: Option<CpuTimes>,
}

impl HostSampler {
    fn new(platform: Option<Arc<dyn Platform>>) -> Result<Self, sysinfo::Error> {
        Ok(Self {
            system: System::new()?,
            networks: Networks::new()?,
            platform,
            cpu: None,
        })
    }

    /// Takes the CPU baseline the first utilization is taken from.
    fn prime(&mut self) {
        self.cpu = self.platform.as_ref().and_then(|p| p.cpu_times());
    }

    fn read(&mut self) -> HostReading {
        let times = self.platform.as_ref().and_then(|p| p.cpu_times());
        let cpu = match (&self.cpu, &times) {
            (Some(before), Some(now)) => cpu_shares(before, now),
            _ => Vec::new(),
        };
        self.cpu = times;
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram().with_swap());
        self.networks.refresh(true);

        let total = self.system.total_memory();
        HostReading {
            cpu,
            memory: (total > 0).then(|| MemoryReading {
                total,
                available: self.system.available_memory().min(total),
            }),
            paging: (self.system.total_swap() > 0).then(|| PagingReading {
                total: self.system.total_swap(),
                free: self.system.free_swap(),
            }),
            uptime: System::uptime().ok(),
            interfaces: self
                .networks
                .iter()
                .map(|(name, data)| InterfaceReading {
                    name: name.to_string_lossy().into_owned(),
                    received: data.total_received(),
                    transmitted: data.total_transmitted(),
                    receive_errors: data.total_errors_on_received(),
                    transmit_errors: data.total_errors_on_transmitted(),
                })
                .collect(),
            drops: self
                .platform
                .as_ref()
                .map_or_default(|p| p.interface_drops()),
        }
    }
}

/// The mounted filesystems, from a list made afresh, as sysinfo keeps the options a mount was
/// first seen with.
fn read_filesystems() -> Result<Vec<FilesystemReading>, sysinfo::Error> {
    let kind = DiskRefreshKind::nothing().with_storage();
    let disks = Disks::new_with_refreshed_list_specifics(kind)?;
    let read = disks.iter().map(|disk| FilesystemReading {
        device: disk.name().to_string_lossy().into_owned(),
        mountpoint: disk.mount_point().to_string_lossy().into_owned(),
        fs_type: disk.file_system().to_string_lossy().into_owned(),
        read_only: disk.is_read_only(),
        total: disk.total_space(),
        available: disk.available_space(),
    });
    Ok(read.collect())
}

/// The host half of the collector: the sampler, and the filters its readings pass.
struct HostCollector {
    sampler: Arc<Mutex<HostSampler>>,
    filters: Arc<HostFilters>,
    live: Arc<Live>,
    /// The end of the run that reads, after which a late pass records nothing.
    stop: CancellationToken,
}

impl HostCollector {
    /// None, with a warning, where the OS gives sysinfo nothing to read or a pattern is bad.
    fn new(
        section: &HostMetricsSection,
        platform: Option<Arc<dyn Platform>>,
        live: Arc<Live>,
        stop: CancellationToken,
    ) -> Option<Self> {
        let filters = HostFilters::new(section)
            .inspect_err(
                |e| tracing::warn!(error = %e, "host metrics off: a filter pattern is bad"),
            )
            .ok()?;
        let sampler = HostSampler::new(platform)
            .inspect_err(
                |e| tracing::warn!(error = %e, "host metrics off: this host can't be read"),
            )
            .ok()?;
        Some(Self {
            sampler: Arc::new(Mutex::new(sampler)),
            filters: Arc::new(filters),
            live,
            stop,
        })
    }

    /// Takes the CPU baseline.
    fn prime(&self) -> Pass {
        let sampler = Arc::clone(&self.sampler);
        Pass::spawn("host-metrics", move || {
            let mut sampler = sampler.lock().unwrap_or_else(PoisonError::into_inner);
            sampler.prime();
        })
    }

    /// Reads the host, all but its filesystems, and records it.
    fn pass(&self) -> Pass {
        let (sampler, filters) = (Arc::clone(&self.sampler), Arc::clone(&self.filters));
        let (live, stop) = (Arc::clone(&self.live), self.stop.clone());
        Pass::spawn("host-metrics", move || {
            let mut held = sampler.lock().unwrap_or_else(PoisonError::into_inner);
            let reading = held.read();
            drop(held);
            live.record_until(&stop, |live| record_host(&reading, &filters, live));
        })
    }

    /// Reads the filesystems and records them, apart from the rest as a dead mount can hold it
    /// for good.
    fn disk_pass(&self) -> Pass {
        let (filters, live) = (Arc::clone(&self.filters), Arc::clone(&self.live));
        let stop = self.stop.clone();
        Pass::spawn("host-metrics", move || {
            let all = read_filesystems().unwrap_or_else(|e| {
                tracing::warn!(error = %e, "the filesystems can't be read");
                Vec::new()
            });
            live.record_until(&stop, |live| record_filesystems(&all, &filters, live));
        })
    }
}

/// The counts whose series carry the sink's type.
#[derive(Debug, Clone, Copy, Default)]
struct SinkCounts {
    delivered: u64,
    rejected: u64,
    filtered: u64,
}

impl SinkCounts {
    fn of(stats: &PipelineStats) -> Self {
        let counts = stats.snapshot();
        Self {
            delivered: counts.delivered,
            rejected: counts.rejected,
            filtered: counts.filtered,
        }
    }

    const fn less(self, other: Self) -> Self {
        Self {
            delivered: self.delivered.saturating_sub(other.delivered),
            rejected: self.rejected.saturating_sub(other.rejected),
            filtered: self.filtered.saturating_sub(other.filtered),
        }
    }
}

/// Records the agent's counts, as the heartbeat reads them.
///
/// `transport` is the sink's `type`. Counters are set to the agent's running totals, so a series
/// is the agent's count and never a second one.
pub fn record_agent(stats: &PipelineStats, transport: &'static str) {
    record_agent_since(stats, transport, SinkCounts::default());
}

/// [`record_agent`], with the sink's counts taken from `since` on.
fn record_agent_since(stats: &PipelineStats, transport: &'static str, since: SinkCounts) {
    for source in stats.sources.running() {
        let name = source.name;
        metrics::counter!(RECORDS_RECEIVED, "source" => name.clone()).absolute(source.read);
        metrics::counter!(RECORDS_FILTERED, "source" => name.clone()).absolute(source.dropped);
        metrics::counter!(SOURCE_ERRORS, "source" => name.clone()).absolute(source.errors);
        metrics::counter!(SOURCE_GAPS, "source" => name.clone()).absolute(source.gaps);
        metrics::counter!(SOURCE_UNDECODABLE, "source" => name).absolute(source.undecodable);
    }
    metrics::gauge!(HELD_DELETED).set(as_value(stats.sources.held_deleted_bytes()));
    let counts = stats.snapshot();
    let sink = SinkCounts::of(stats).less(since);
    metrics::counter!(RECORDS_DELIVERED, "transport" => transport).absolute(sink.delivered);
    metrics::counter!(RECORDS_DLQ, "transport" => transport).absolute(sink.rejected);
    metrics::counter!(SINK_FILTERED, "transport" => transport).absolute(sink.filtered);
    metrics::counter!(PIPELINE_RETRIES, "stage" => "sink").absolute(counts.retries);
    metrics::counter!(PIPELINE_RETRIES, "stage" => "source").absolute(counts.restarts);
    metrics::counter!(MEMORY_PAUSES).absolute(counts.memory_pauses);
    metrics::gauge!(MEMORY_PAUSED).set(f64::from(u8::from(counts.memory_paused)));
    for row in stats.scrub.rows() {
        metrics::counter!(SCRUB_FINDINGS, "rule" => row.rule, "layer" => row.layer, "kind" => row.kind)
            .absolute(row.count);
    }

    let now = OffsetDateTime::now_utc();
    let waiting = stats
        .oldest_unread()
        .map_or(0.0, |at| (now - at).as_seconds_f64().max(0.0));
    metrics::gauge!(OLDEST_UNREAD_AGE).set(waiting);
    let last = stats
        .last_delivered()
        .and_then(|at| u64::try_from(at.unix_timestamp()).ok())
        .unwrap_or(0);
    metrics::gauge!(LAST_DELIVERY).set(as_value(last));
}

/// Records how much waits in the channel from each source that runs.
fn record_depths(stats: &PipelineStats, live: &Live) {
    let depths = (stats.sources.running().into_iter())
        .map(|source| (vec![("source", source.name)], as_value(source.depth)));
    live.set(SOURCE_QUEUE_DEPTH, depths.collect());
}

/// Records when a client certificate stops being valid. A window before 1970 is left
/// out, as no certificate has one.
pub fn record_cert(window: &CertWindow) {
    if let Ok(at) = u64::try_from(window.not_after.unix_timestamp()) {
        metrics::gauge!(CERT_EXPIRY).set(as_value(at));
    }
}

/// Sets the certificate series to 0 once a reload leaves the sink with no client certificate,
/// as the recorder can't drop a series and never exports a NaN.
fn clear_cert() {
    metrics::gauge!(CERT_EXPIRY).set(0.0);
}

/// Records how long one delivery attempt to the sink took.
pub fn record_send(transport: &'static str, elapsed: Duration) {
    metrics::histogram!(SEND_DURATION, "transport" => transport).record(elapsed.as_secs_f64());
}

/// What one pipeline run tells the metrics about itself.
pub struct Run<'a> {
    /// The sampling config.
    pub config: &'a MetricsSection,
    /// The sink's `type`, which labels the delivery series.
    pub transport: &'static str,
    /// The OTLP connection metrics go over: the one `metrics.otlp` names, else the sink's when
    /// the sink is OTLP. None when metrics are off.
    pub otlp: Option<&'a OtlpConnection>,
    /// The settings that connection was built from, as written down, to tell a reload that
    /// changed them.
    pub destination: Option<&'a serde_json::Value>,
    /// Watches the client certificates, whose first expiry the agent series carry.
    pub cert: Option<&'a Arc<CertWatch>>,
    /// The OS crate, which reads CPU time by mode and dropped packets. None leaves those
    /// series out.
    pub platform: Option<&'a Arc<dyn Platform>>,
}

/// The metrics push of one agent process, over an OTLP connection.
///
/// The global recorder installs once per process, so the push is installed by the first run
/// with an OTLP destination and ends for good at the first later run with none, or at exit. A
/// reload that keeps a destination keeps the connection the push started with.
#[derive(Default)]
pub struct Export {
    /// Holds the recorder and the meter provider the push exports from.
    manager: Option<MetricsManager>,
    /// The destination's settings when the push was installed.
    destination: Option<serde_json::Value>,
    /// The push has ended, so no later run can install it again.
    ended: bool,
    /// The last run's sink `type`, which labels the final counts.
    transport: &'static str,
    /// The agent's counts that went to sinks of another type than the last run's.
    elsewhere: SinkCounts,
    /// What each type a run has left had counted by then.
    left: HashMap<&'static str, SinkCounts>,
    /// The sampling interval the push was installed with.
    interval_secs: u64,
    /// The last run reported a client certificate.
    had_cert: bool,
    /// The gauges whose series can end.
    live: Arc<Live>,
    /// The last read of the filesystems, which a dead mount can hold past the run that began it.
    disks: LastPass,
}

/// The last pass of one kind, kept from one run to the next. The run that starts passes holds it.
type LastPass = Arc<tokio::sync::Mutex<Option<Pass>>>;

impl Export {
    /// Moves the sink's counts to the series of `transport`, each type's carrying on from where
    /// it stood, so the series add up to the agent's totals.
    fn change_transport(&mut self, transport: &'static str, stats: &PipelineStats) {
        if self.transport != transport && !self.transport.is_empty() {
            let total = SinkCounts::of(stats);
            record_agent_since(stats, self.transport, self.elsewhere);
            self.left.insert(self.transport, total.less(self.elsewhere));
            self.elsewhere = total.less(self.left.remove(transport).unwrap_or_default());
        }
        self.transport = transport;
    }

    /// Starts sampling for one pipeline run, until `stop` is cancelled, and installs the push
    /// first when this is the first run with an OTLP destination. A run with none samples
    /// nothing, as nothing would send it. `None` when nothing is sampled.
    ///
    /// Wait for the task after `stop` and before the next run, or its last counts can land on
    /// this run's transport and the next one's.
    pub async fn run(
        &mut self,
        run: &Run<'_>,
        stats: &Arc<PipelineStats>,
        stop: CancellationToken,
    ) -> Option<JoinHandle<()>> {
        self.change_transport(run.transport, stats);
        if std::mem::replace(&mut self.had_cert, run.cert.is_some()) && run.cert.is_none() {
            clear_cert();
        }
        let Some(otlp) = run.otlp else {
            if self.manager.is_some() {
                tracing::info!(
                    "metrics push ended: metrics are off or have no OTLP destination, and the push starts again at the next agent start"
                );
                self.end().await;
            }
            return None;
        };
        if self.manager.is_none() {
            if self.ended {
                tracing::warn!(
                    "metrics stay off until the agent restarts: their push ended on an earlier reload"
                );
                return None;
            }
            self.manager = Some(install(run.config, otlp));
            self.interval_secs = run.config.interval_secs;
            self.destination = run.destination.cloned();
            describe_all();
            self.live.export(LIVE);
        } else if self.destination.as_ref() != run.destination {
            tracing::warn!(
                "the metrics destination changed, and the push keeps the connection the agent started with until it restarts"
            );
        }
        if self.interval_secs != run.config.interval_secs {
            tracing::warn!(
                running = self.interval_secs,
                configured = run.config.interval_secs,
                "metrics.interval_secs changed: readings follow it now, and the push keeps the interval the agent started with until it restarts"
            );
        }
        let period = Duration::from_secs(run.config.interval_secs.max(MIN_METRICS_INTERVAL_SECS));
        // What the last run read isn't this one's until it has read it too, and the first
        // sample can come before the pipeline has started its sources.
        stats.sources.begin_run();
        self.live.clear(LIVE);
        let platform = run.platform.map(Arc::clone);
        if run.config.host.enabled
            && let Some(host) = HostCollector::new(
                &run.config.host,
                platform,
                Arc::clone(&self.live),
                stop.clone(),
            )
        {
            tokio::spawn(sample_host(period, host, Arc::clone(&self.disks)));
        }
        Some(tokio::spawn(sample_agent(
            period,
            (run.transport, self.elsewhere),
            Arc::clone(stats),
            run.cert.map(Arc::clone),
            (Arc::clone(&self.live), stop),
        )))
    }

    /// Records the agent's last counts and flushes the push. Call it once the pipeline has
    /// stopped, before the process exits.
    pub async fn finish(&mut self, stats: &PipelineStats) {
        if self.manager.is_some() {
            record_agent_since(stats, self.transport, self.elsewhere);
            record_depths(stats, &self.live);
        }
        self.end().await;
    }

    /// Flushes what is pending and stops the push. It waits on the collector for at most two
    /// seconds, so it runs off the runtime's threads.
    async fn end(&mut self) {
        self.ended = true;
        let Some(manager) = self.manager.take() else {
            return;
        };
        if let Err(e) = tokio::task::spawn_blocking(scalo::metrics::shutdown_otel_export).await {
            tracing::debug!(error = %e, "the metrics flush did not finish");
        }
        drop(manager);
    }
}

/// Installs scalo's OTLP push through `otlp`: its connection, trust, proxy and headers, and
/// the resource its logs name.
fn install(config: &MetricsSection, otlp: &OtlpConnection) -> MetricsManager {
    MetricsManager::with_otlp_transport(
        metrics_config(config.interval_secs, &otlp.resource),
        Arc::clone(&otlp.transport),
    )
}

/// What scalo's push runs under. Names are bare. The process gauges are on and the container
/// gauges are off, and one interval, `interval_secs` held to the minimum, drives the export and
/// the refresh of the process gauges.
fn metrics_config(interval_secs: u64, resource: &BTreeMap<String, String>) -> MetricsConfig {
    let interval = interval_secs.max(MIN_METRICS_INTERVAL_SECS);
    MetricsConfig {
        enable_process_metrics: true,
        enable_container_metrics: false,
        update_interval: Duration::from_secs(interval),
        otel: OtelMetricsConfig {
            service_name: SERVICE_NAME.to_owned(),
            resource_attributes: resource.clone().into_iter().collect(),
            export_interval_secs: interval,
            ..OtelMetricsConfig::default()
        },
        ..MetricsConfig::default()
    }
}

/// Records the agent's counts every `period`, the sink's under its type and less what went to
/// other types. It never waits on the host's passes, so a disk or
/// share that doesn't answer leaves the agent's series as they are.
async fn sample_agent(
    period: Duration,
    (transport, elsewhere): (&'static str, SinkCounts),
    stats: Arc<PipelineStats>,
    cert: Option<Arc<CertWatch>>,
    (live, shutdown): (Arc<Live>, CancellationToken),
) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            // The counts since the last tick, of sources the next run may not have.
            () = shutdown.cancelled() => return record_agent_since(&stats, transport, elsewhere),
            _ = tick.tick() => {}
        }
        record_agent_since(&stats, transport, elsewhere);
        record_depths(&stats, &live);
        if let Some(window) = cert.as_ref().and_then(|watch| watch.window()) {
            record_cert(&window);
        }
    }
}

/// Reads the host every `period`, all but the filesystems as soon as the CPU has a baseline.
async fn sample_host(period: Duration, host: HostCollector, last_disks: LastPass) {
    let rest = async {
        tokio::select! {
            () = host.stop.cancelled() => return,
            () = host.prime().finished() => {}
        }
        tokio::select! {
            () = host.stop.cancelled() => return,
            () = tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL) => {}
        }
        let last = LastPass::default();
        run_passes(period, host.stop.clone(), last, || host.pass(), || {}).await;
    };
    // Nobody knows how full a disk that doesn't answer is.
    let forget = || {
        (host.live).record_until(&host.stop, |live| {
            record_filesystems(&[], &host.filters, live);
        });
    };
    let disks = run_passes(
        period,
        host.stop.clone(),
        last_disks,
        || host.disk_pass(),
        forget,
    );
    tokio::join!(rest, disks);
}

/// Starts a pass through `start` every `period` until `shutdown`, unless the last pass has not
/// finished. A pass stuck on a dead network or FUSE mount is waited for, not stacked behind, so
/// threads don't pile up, and one warning says so after `stuck` has run. One an earlier run left
/// in `last` has a period to finish first. Shutdown never waits on a stuck pass.
async fn run_passes(
    period: Duration,
    shutdown: CancellationToken,
    last: LastPass,
    mut start: impl FnMut() -> Pass,
    stuck: impl Fn(),
) {
    let mut last = last.lock().await;
    let first = if last.as_mut().is_some_and(Pass::running) {
        tokio::time::Instant::now() + period
    } else {
        tokio::time::Instant::now()
    };
    let mut tick = tokio::time::interval_at(first, period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut stalled = false;
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        if last.as_mut().is_some_and(Pass::running) {
            if !stalled {
                stalled = true;
                stuck();
                tracing::warn!(
                    "host metrics skipped: the last pass is still reading, so a disk or a network share is not answering"
                );
            }
            continue;
        }
        if std::mem::take(&mut stalled) {
            tracing::info!("host metrics read again");
        }
        *last = Some(start());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    /// Everything `work` records on this thread, after the series are described, one line a
    /// series: `name{attribute=value,...} unit value`, sorted.
    fn recorded(work: impl FnOnce(&Live)) -> Vec<String> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let live = Live::default();
        metrics::with_local_recorder(&recorder, || {
            describe_all();
            work(&live);
        });
        let lines = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, unit, _, value)| {
                let (_, key) = key.into_parts();
                let labels: Vec<String> = key
                    .labels()
                    .map(|l| format!("{}={}", l.key(), l.value()))
                    .collect();
                let value = match value {
                    DebugValue::Counter(n) => n.to_string(),
                    DebugValue::Gauge(g) => g.into_inner().to_string(),
                    DebugValue::Histogram(h) => format!("{} values", h.len()),
                };
                let unit = unit.map_or_default(|u| u.as_str());
                format!("{}{{{}}} {unit} {value}", key.name(), labels.join(","))
            });
        let mut lines: Vec<String> = lines.chain(live_lines(&live)).collect();
        lines.sort();
        lines
    }

    /// Each series of `live`, in the lines of [`recorded`].
    fn live_lines(live: &Live) -> Vec<String> {
        let as_line = |d: &Descriptor, (labels, value): live::Series| {
            let labels: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let unit = d.unit.map_or_default(|u| u.as_str());
            format!("{}{{{}}} {unit} {value}", d.name, labels.join(","))
        };
        let gauges = DESCRIPTORS.iter().filter(|d| LIVE.contains(&d.name));
        gauges
            .flat_map(|d| {
                live.series(d.name)
                    .into_iter()
                    .map(move |one| as_line(d, one))
            })
            .collect()
    }

    fn filters(section: &serde_json::Value) -> HostFilters {
        HostFilters::new(&serde_json::from_value(section.clone()).unwrap()).unwrap()
    }

    fn mounted() -> Vec<FilesystemReading> {
        let fs = |device: &str, mountpoint: &str, fs_type: &str| FilesystemReading {
            device: device.into(),
            mountpoint: mountpoint.into(),
            fs_type: fs_type.into(),
            read_only: false,
            total: 1000,
            available: 250,
        };
        vec![
            fs("/dev/sda1", "/", "ext4"),
            fs("tmpfs", "/run", "tmpfs"),
            fs("/dev/sdb1", "/mnt/data", "xfs"),
        ]
    }

    #[test]
    fn a_filesystem_whose_size_the_os_does_not_give_is_left_out() {
        let mut all = mounted();
        all.push(FilesystemReading {
            device: "files:/share".into(),
            mountpoint: "/mnt/share".into(),
            fs_type: "xfs".into(),
            read_only: false,
            total: 0,
            available: 0,
        });
        let live = Live::default();
        record_filesystems(&all, &filters(&serde_json::json!({})), &live);
        let lines = live_lines(&live);
        assert!(lines.iter().any(|line| line.contains("/mnt/data")));
        assert!(
            !lines.iter().any(|line| line.contains("/mnt/share")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_pass_of_a_run_that_ended_records_nothing_once_the_next_has_cleared() {
        let live = Live::default();
        let defaults = filters(&serde_json::json!({}));
        let ended = CancellationToken::new();
        let record = || {
            live.record_until(&ended, |live| {
                record_filesystems(&mounted(), &defaults, live);
            });
            live_lines(&live).len()
        };
        assert_ne!(record(), 0);
        ended.cancel();
        live.clear(LIVE);
        assert_eq!(record(), 0);
    }

    fn reading() -> HostReading {
        let net = |name: &str| InterfaceReading {
            name: name.into(),
            received: 5000,
            transmitted: 3000,
            receive_errors: 2,
            transmit_errors: 1,
        };
        let drops = |name: &str, received, transmitted| InterfaceDrops {
            name: name.into(),
            received,
            transmitted,
        };
        HostReading {
            cpu: vec![
                (CpuMode::User, 0.125),
                (CpuMode::System, 0.125),
                (CpuMode::Idle, 0.75),
            ],
            memory: Some(MemoryReading {
                total: 8000,
                available: 2000,
            }),
            paging: Some(PagingReading {
                total: 4000,
                free: 3000,
            }),
            uptime: Some(90_061),
            interfaces: vec![net("eth0"), net("lo"), net("Loopback Pseudo-Interface 1")],
            drops: vec![drops("eth0", 7, Some(4)), drops("lo", 1, Some(1))],
        }
    }

    #[test]
    fn a_host_pass_records_the_system_series_with_their_names_units_and_attributes() {
        let defaults = filters(&serde_json::json!({}));
        let got = recorded(|live| {
            record_host(&reading(), &defaults, live);
            record_filesystems(&mounted(), &defaults, live);
        });

        let fs = |device: &str, mountpoint: &str, fs_type: &str, state: &str| {
            format!(
                "system.device.name={device},system.filesystem.mode=rw,\
                 system.filesystem.mountpoint={mountpoint},system.filesystem.state={state},\
                 system.filesystem.type={fs_type}"
            )
        };
        let mut want = vec![
            "system.cpu.utilization{cpu.mode=user}  0.125".to_owned(),
            "system.cpu.utilization{cpu.mode=system}  0.125".to_owned(),
            "system.cpu.utilization{cpu.mode=idle}  0.75".to_owned(),
            "system.memory.usage{system.memory.state=used} bytes 6000".to_owned(),
            "system.memory.usage{system.memory.state=available} bytes 2000".to_owned(),
            "system.memory.utilization{system.memory.state=used}  0.75".to_owned(),
            "system.memory.utilization{system.memory.state=available}  0.25".to_owned(),
            "system.paging.usage{system.paging.state=used} bytes 1000".to_owned(),
            "system.paging.usage{system.paging.state=free} bytes 3000".to_owned(),
            "system.uptime{} seconds 90061".to_owned(),
        ];
        for (device, mountpoint, fs_type) in [
            ("/dev/sda1", "/", "ext4"),
            ("/dev/sdb1", "/mnt/data", "xfs"),
        ] {
            let at = |state| fs(device, mountpoint, fs_type, state);
            want.push(format!(
                "system.filesystem.usage{{{}}} bytes 750",
                at("used")
            ));
            want.push(format!(
                "system.filesystem.usage{{{}}} bytes 250",
                at("free")
            ));
            want.push(format!(
                "system.filesystem.utilization{{{}}}  0.75",
                at("used")
            ));
        }
        for (direction, bytes, errors) in [("receive", 5000, 2), ("transmit", 3000, 1)] {
            let net = format!("network.interface.name=eth0,network.io.direction={direction}");
            want.push(format!("system.network.io{{{net}}} bytes {bytes}"));
            want.push(format!("system.network.errors{{{net}}}  {errors}"));
        }
        for (name, direction, count) in [("eth0", "receive", 7), ("eth0", "transmit", 4)] {
            let net = format!("network.interface.name={name},network.io.direction={direction}");
            want.push(format!("system.network.packet.dropped{{{net}}}  {count}"));
        }
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn a_filesystem_swap_or_source_that_goes_away_leaves_no_series() {
        let defaults = filters(&serde_json::json!({}));
        let live = Live::default();
        let record = |all: &[FilesystemReading], paging, source: &str| {
            let reading = HostReading {
                paging,
                ..HostReading::default()
            };
            record_host(&reading, &defaults, &live);
            record_filesystems(all, &defaults, &live);
            let stats = PipelineStats::default();
            stats.sources.source(source).note_read();
            record_depths(&stats, &live);
            live_lines(&live)
        };
        let has = |lines: &[String], text: &str| lines.iter().any(|line| line.contains(text));

        let before = record(&mounted(), reading().paging, "app");
        let mut left = mounted();
        left.truncate(1);
        left[0].read_only = true;
        let after = record(&left, None, "web");
        for (text, was, is) in [
            ("mountpoint=/,", true, true),
            ("mode=rw,", true, false),
            ("mode=ro,", false, true),
            ("mountpoint=/mnt/data,", true, false),
            ("system.paging.usage", true, false),
            ("source=app", true, false),
            ("source=web", false, true),
        ] {
            assert_eq!(has(&before, text), was, "{text} before {before:?}");
            assert_eq!(has(&after, text), is, "{text} after {after:?}");
        }
    }

    #[test]
    fn an_interface_with_no_transmit_drop_count_records_receive_only() {
        let got = recorded(|_| {
            record_drops(&InterfaceDrops {
                name: "en0".into(),
                received: 9,
                transmitted: None,
            });
        });
        assert_eq!(
            got,
            [
                "system.network.packet.dropped{network.interface.name=en0,network.io.direction=receive}  9"
            ]
        );
    }

    #[test]
    fn cpu_shares_are_each_modes_part_of_the_time_between_two_reads() {
        type Ticks<'a> = &'a [(CpuMode, u64)];
        type Shares<'a> = &'a [(CpuMode, f64)];
        use CpuMode::{Idle, Interrupt, Iowait, Nice, System, User};
        let times = |modes: &[(CpuMode, u64)]| {
            let mut times = CpuTimes::default();
            for &(mode, time) in modes {
                times.add(mode, time);
            }
            times
        };
        // before, now, shares
        let cases: [(Ticks, Ticks, Shares); 8] = [
            (
                &[(User, 100), (System, 50), (Idle, 850)],
                &[(User, 150), (System, 100), (Idle, 1750)],
                &[(User, 0.05), (System, 0.05), (Idle, 0.9)],
            ),
            (
                &[(User, 0), (Nice, 0), (Iowait, 0)],
                &[(User, 10), (Nice, 0), (Iowait, 30)],
                &[(User, 0.25), (Nice, 0.0), (Iowait, 0.75)],
            ),
            // No time passed.
            (&[(User, 5), (Idle, 5)], &[(User, 5), (Idle, 5)], &[]),
            // A counter went backwards: a reset has no interval to measure.
            (&[(User, 500), (Idle, 500)], &[(User, 10), (Idle, 900)], &[]),
            (
                &[(User, 0), (Idle, 0), (Iowait, 9)],
                &[(User, 1), (Idle, 3), (Iowait, 7)],
                &[(User, 0.25), (Idle, 0.75), (Iowait, 0.0)],
            ),
            // A mode with no earlier figure is left out until there is one.
            (
                &[(User, 0), (Idle, 0)],
                &[(User, 1), (Idle, 3), (Interrupt, 9)],
                &[(User, 0.25), (Idle, 0.75)],
            ),
            (&[], &[(User, 1), (Idle, 1)], &[]),
            (&[(User, 1)], &[], &[]),
        ];
        for (before, now, want) in cases {
            assert_eq!(
                cpu_shares(&times(before), &times(now)),
                want,
                "{before:?} {now:?}"
            );
        }
    }

    #[test]
    fn two_counters_of_one_mode_are_one_figure() {
        let mut times = CpuTimes::default();
        times.add(CpuMode::Interrupt, 4);
        times.add(CpuMode::Interrupt, 6);
        assert_eq!(times.get(CpuMode::Interrupt), Some(10));
        assert_eq!(times.get(CpuMode::Steal), None);
    }

    #[test]
    fn filters_leave_an_excluded_mount_and_interface_with_no_series() {
        use serde_json::json;
        // config, mount points reported, interfaces reported
        let cases = [
            (json!({}), vec!["/", "/mnt/data"], vec!["eth0"]),
            (
                json!({"filesystems": {"exclude_mountpoints": ["/mnt/*"]}}),
                vec!["/"],
                vec!["eth0"],
            ),
            (
                json!({"filesystems": {"include_mountpoints": ["/mnt/*", "/run"]}}),
                vec!["/mnt/data"],
                vec!["eth0"],
            ),
            (
                json!({"filesystems": {"include_types": ["EXT4"]}}),
                vec!["/"],
                vec!["eth0"],
            ),
            (
                json!({"filesystems": {"exclude_types": []}}),
                vec!["/", "/run", "/mnt/data"],
                vec!["eth0"],
            ),
            (
                json!({"interfaces": {"exclude": []}}),
                vec!["/", "/mnt/data"],
                vec!["eth0", "lo", "Loopback Pseudo-Interface 1"],
            ),
            (
                json!({"interfaces": {"include": ["ETH*"]}}),
                vec!["/", "/mnt/data"],
                vec!["eth0"],
            ),
            (
                json!({"interfaces": {"exclude": ["eth*"]}}),
                vec!["/", "/mnt/data"],
                vec!["lo", "Loopback Pseudo-Interface 1"],
            ),
        ];
        for (section, mounts, interfaces) in cases {
            let section_filters = filters(&json!({
                "filesystems": section.get("filesystems").cloned().unwrap_or_else(|| json!({})),
                "interfaces": section.get("interfaces").cloned().unwrap_or_else(|| json!({})),
            }));
            let got = recorded(|live| {
                record_host(&reading(), &section_filters, live);
                record_filesystems(&mounted(), &section_filters, live);
            });
            let seen = |attribute: &str| -> BTreeSet<String> {
                got.iter()
                    .filter_map(|line| {
                        let labels = &line[line.find('{')? + 1..line.find('}')?];
                        labels
                            .split(',')
                            .find_map(|l| l.strip_prefix(attribute)?.strip_prefix('='))
                            .map(str::to_owned)
                    })
                    .collect()
            };
            let owned = |list: Vec<&str>| -> BTreeSet<String> {
                list.into_iter().map(str::to_owned).collect()
            };
            assert_eq!(
                seen("system.filesystem.mountpoint"),
                owned(mounts),
                "mount points under {section}"
            );
            assert_eq!(
                seen("network.interface.name"),
                owned(interfaces),
                "interfaces under {section}"
            );
        }
    }

    #[test]
    fn the_default_filters_leave_out_pseudo_filesystems_transient_mounts_and_container_interfaces_on_every_os()
     {
        let defaults = filters(&serde_json::json!({}));
        let filesystems = [
            ("/", "ext4", true),
            ("/run", "tmpfs", false),
            ("/", "overlay", false),
            ("/snap/core", "squashfs", false),
            ("/sys", "sysfs", false),
            ("/proc", "proc", false),
            ("/sys/fs/cgroup", "cgroup2", false),
            ("/dev", "devtmpfs", false),
            ("/dev", "devfs", false),
            ("/System/Volumes/Data", "apfs", true),
            ("C:\\", "NTFS", true),
            ("C:\\", "TMPFS", false),
            // A real disk stays, and a pod, snap or removable mount goes, by its path.
            ("/data", "ext4", true),
            ("/mnt/data", "xfs", true),
            ("/var/lib/kubelet", "ext4", true),
            (
                "/var/lib/kubelet/pods/6f1c2a/volumes/kubernetes.io~csi/pvc-1/mount",
                "ext4",
                false,
            ),
            (
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/fs",
                "ext4",
                false,
            ),
            ("/snap/core22/1380", "ext4", false),
            ("/media/derek/USB", "vfat", false),
            ("/run/media/derek/Backup", "exfat", false),
            ("/Volumes/Backup", "apfs", false),
        ];
        for (mountpoint, fs_type, want) in filesystems {
            assert_eq!(
                defaults.filesystem(mountpoint, fs_type),
                want,
                "{fs_type} at {mountpoint}"
            );
        }
        let interfaces = [
            ("eth0", true),
            ("en0", true),
            ("Ethernet 2", true),
            ("lo", false),
            ("lo0", false),
            ("Loopback Pseudo-Interface 1", false),
            ("veth3a1f2c9", false),
            ("docker0", false),
            ("br-5c2e9a1b7d40", false),
            ("cni0", false),
            ("flannel.1", false),
            ("cali4f1e2d3c5b6", false),
            ("cilium_host", false),
            ("lxc8d2f1a", false),
            ("vEthernet (Default Switch)", true),
            ("bond0", true),
        ];
        for (name, want) in interfaces {
            assert_eq!(defaults.interface(name), want, "{name}");
        }
    }

    #[test]
    fn a_pattern_that_does_not_compile_is_an_error() {
        let section: HostMetricsSection =
            serde_json::from_value(serde_json::json!({"interfaces": {"include": ["[eth"]}}))
                .unwrap();
        assert!(HostFilters::new(&section).is_err());
    }

    #[test]
    fn paging_is_used_and_free_and_a_host_with_no_swap_reports_none() {
        // name, reading, series
        let cases = [
            ("no swap", None, vec![]),
            (
                "half used",
                Some(PagingReading {
                    total: 4000,
                    free: 2000,
                }),
                vec![
                    "system.paging.usage{system.paging.state=free} bytes 2000",
                    "system.paging.usage{system.paging.state=used} bytes 2000",
                ],
            ),
            (
                "free over total is held to the total",
                Some(PagingReading {
                    total: 4000,
                    free: 9000,
                }),
                vec![
                    "system.paging.usage{system.paging.state=free} bytes 4000",
                    "system.paging.usage{system.paging.state=used} bytes 0",
                ],
            ),
        ];
        let defaults = filters(&serde_json::json!({}));
        for (name, paging, want) in cases {
            let reading = HostReading {
                paging,
                ..HostReading::default()
            };
            let got = recorded(|live| record_host(&reading, &defaults, live));
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn the_certificate_expiry_is_a_unix_time_and_a_date_before_1970_is_left_out() {
        let at = |secs| OffsetDateTime::from_unix_timestamp(secs).unwrap();
        // not_after, series
        let cases = [
            (
                1_800_000_000,
                vec!["agent_tls_client_cert_expiry_timestamp_seconds{} seconds 1800000000"],
            ),
            (
                0,
                vec!["agent_tls_client_cert_expiry_timestamp_seconds{} seconds 0"],
            ),
            (-1, vec![]),
        ];
        for (not_after, want) in cases {
            let window = CertWindow {
                not_before: at(1_700_000_000),
                not_after: at(not_after),
            };
            assert_eq!(recorded(|_| record_cert(&window)), want, "{not_after}");
            let cleared = recorded(|_| {
                record_cert(&window);
                clear_cert();
            });
            assert_eq!(
                cleared,
                ["agent_tls_client_cert_expiry_timestamp_seconds{} seconds 0"]
            );
        }
    }

    #[test]
    fn one_interval_drives_the_export_and_the_process_gauges() {
        let resource = BTreeMap::from([("host.name".to_owned(), "web1".to_owned())]);
        // interval_secs, the interval both run at
        let cases = [(0, 10), (5, 10), (10, 10), (60, 60), (3600, 3600)];
        for (interval_secs, want) in cases {
            let config = metrics_config(interval_secs, &resource);
            assert!(config.enable_process_metrics, "{interval_secs}");
            assert!(!config.enable_container_metrics, "{interval_secs}");
            assert_eq!(
                config.update_interval,
                Duration::from_secs(want),
                "{interval_secs}"
            );
            assert_eq!(config.otel.export_interval_secs, want, "{interval_secs}");
            assert_eq!(
                config
                    .otel
                    .resource_attributes
                    .get("host.name")
                    .map(String::as_str),
                Some("web1")
            );
        }
    }

    #[test]
    fn an_empty_reading_records_nothing() {
        let defaults = filters(&serde_json::json!({}));
        let got = recorded(|live| record_host(&HostReading::default(), &defaults, live));
        assert_eq!(got, Vec::<String>::new());
    }

    #[test]
    fn the_agent_series_follow_the_pipeline_counts() {
        let stats = PipelineStats::default();
        let app = stats.sources.source("app");
        for _ in 0..3 {
            app.note_read();
        }
        app.note_dropped();
        app.note_gap();
        app.note_gap();
        app.note_undecodable();
        app.set_held_deleted_bytes(4096);
        stats.sources.source("idle");
        stats.record_delivery(5);
        stats.rejected.fetch_add(2, Ordering::Relaxed);
        stats.retries.fetch_add(4, Ordering::Relaxed);
        // It counts as an error of the source too.
        stats.sources.note_restart("app", "stopped");
        stats.memory_pauses.fetch_add(6, Ordering::Relaxed);
        stats.memory_paused.store(true, Ordering::Relaxed);
        stats.note_filtered();
        stats.scrub.note("github-pat", "secret", "redacted", 2);
        stats.scrub.note("credential-field", "text", "observed", 1);

        let mut got = recorded(|live| {
            record_agent(&stats, "http");
            record_depths(&stats, live);
        });
        let stamp = got
            .iter()
            .position(|l| l.starts_with("agent_pipeline_last_delivery_timestamp_seconds"))
            .expect("a last delivery series");
        let at: f64 = got[stamp].rsplit(' ').next().unwrap().parse().unwrap();
        assert!(at > 1.7e9, "{}", got[stamp]);
        got[stamp] = "agent_pipeline_last_delivery_timestamp_seconds{} seconds".to_owned();
        assert_eq!(
            got,
            [
                "agent_held_deleted_bytes{} bytes 4096",
                "agent_pipeline_last_delivery_timestamp_seconds{} seconds",
                "agent_pipeline_memory_paused{}  1",
                "agent_pipeline_memory_pauses_total{}  6",
                "agent_pipeline_oldest_unread_age_seconds{} seconds 0",
                "agent_scrub_findings_total{rule=credential-field,layer=text,kind=observed}  1",
                "agent_scrub_findings_total{rule=github-pat,layer=secret,kind=redacted}  2",
                "agent_sink_filtered_total{transport=http}  1",
                "agent_source_errors_total{source=app}  1",
                "agent_source_errors_total{source=idle}  0",
                "agent_source_gaps_total{source=app}  2",
                "agent_source_gaps_total{source=idle}  0",
                "agent_source_queue_depth{source=app}  0",
                "agent_source_queue_depth{source=idle}  0",
                "agent_source_undecodable_total{source=app}  1",
                "agent_source_undecodable_total{source=idle}  0",
                "pipeline_retries_total{stage=sink}  4",
                "pipeline_retries_total{stage=source}  1",
                "records_delivered_total{transport=http}  5",
                "records_dlq_total{transport=http}  2",
                "records_filtered_total{source=app}  1",
                "records_filtered_total{source=idle}  0",
                "records_received_total{source=app}  3",
                "records_received_total{source=idle}  0",
            ]
        );
    }

    /// The sink type a run has, the records it delivers, and what each type then stands at.
    type TransportRun = (&'static str, u64, &'static [(&'static str, u64)]);

    #[test]
    fn a_reload_to_another_sink_type_never_counts_a_record_twice() {
        let stats = PipelineStats::default();
        let mut export = Export::default();
        let runs: [TransportRun; 4] = [
            ("http", 5, &[("http", 5)]),
            ("otlp", 3, &[("http", 5), ("otlp", 3)]),
            ("otlp", 1, &[("http", 5), ("otlp", 4)]),
            ("http", 2, &[("http", 7), ("otlp", 4)]),
        ];
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let mut stands: BTreeMap<String, u64> = BTreeMap::new();
        metrics::with_local_recorder(&recorder, || {
            for (transport, delivered, want) in runs {
                export.change_transport(transport, &stats);
                stats.record_delivery(delivered);
                record_agent_since(&stats, export.transport, export.elsewhere);
                for (key, _, _, value) in snapshotter.snapshot().into_vec() {
                    let (_, key) = key.into_parts();
                    if let (RECORDS_DELIVERED, DebugValue::Counter(n)) = (key.name(), value) {
                        let label = key.labels().next().unwrap().value().to_owned();
                        let stand = stands.entry(label).or_default();
                        *stand = (*stand).max(n);
                    }
                }
                let got: Vec<(&str, u64)> = stands.iter().map(|(k, n)| (k.as_str(), *n)).collect();
                assert_eq!(got, want, "after {delivered} over {transport}");
            }
        });
    }

    #[test]
    fn a_send_time_is_recorded_under_the_sinks_transport() {
        let got = recorded(|_| {
            record_send("grpc", Duration::from_millis(40));
            record_send("grpc", Duration::from_millis(60));
        });
        assert_eq!(
            got,
            ["transport_send_duration_seconds{transport=grpc} seconds 2 values"]
        );
    }

    #[test]
    fn every_recorded_series_has_a_descriptor_with_its_type_unit_and_attributes() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let stats = PipelineStats::default();
        stats.sources.source("app");
        stats.scrub.note("email", "pii", "redacted", 1);
        let defaults = filters(&serde_json::json!({}));
        let live = Live::default();
        metrics::with_local_recorder(&recorder, || {
            describe_all();
            record_host(&reading(), &defaults, &live);
            record_filesystems(&mounted(), &defaults, &live);
            record_depths(&stats, &live);
            record_agent(&stats, "file");
            record_send("file", Duration::from_millis(1));
            let at = |secs| OffsetDateTime::from_unix_timestamp(secs).unwrap();
            record_cert(&CertWindow {
                not_before: at(1_700_000_000),
                not_after: at(1_800_000_000),
            });
        });
        let mut seen = BTreeSet::new();
        for (key, unit, description, value) in snapshotter.snapshot().into_vec() {
            let (_, key) = key.into_parts();
            let name = key.name();
            let d = DESCRIPTORS
                .iter()
                .find(|d| d.name == name)
                .unwrap_or_else(|| panic!("{name} has no descriptor"));
            let instrument = match value {
                DebugValue::Counter(_) => Instrument::Counter,
                DebugValue::Gauge(_) => Instrument::Gauge,
                DebugValue::Histogram(_) => Instrument::Histogram,
            };
            let mut labels: Vec<&str> = key.labels().map(metrics::Label::key).collect();
            labels.sort_unstable();
            assert_eq!(instrument, d.instrument, "{name}");
            assert_eq!(unit, d.unit, "{name}");
            assert_eq!(description.as_deref(), Some(d.description), "{name}");
            assert_eq!(labels, d.labels, "{name}");
            seen.insert(name.to_owned());
        }
        for d in DESCRIPTORS.iter().filter(|d| LIVE.contains(&d.name)) {
            assert_eq!(d.instrument, Instrument::Gauge, "{}", d.name);
            for (labels, _) in live.series(d.name) {
                let labels: Vec<&str> = labels.iter().map(|(key, _)| *key).collect();
                assert_eq!(labels, d.labels, "{}", d.name);
                seen.insert(d.name.to_owned());
            }
        }
        let described: BTreeSet<String> = DESCRIPTORS.iter().map(|d| d.name.to_owned()).collect();
        assert_eq!(seen, described, "a descriptor is never recorded");
    }

    #[tokio::test]
    async fn a_run_whose_sink_is_not_otlp_installs_nothing_and_samples_nothing() {
        let mut export = Export::default();
        let stats = Arc::new(PipelineStats::default());
        let config = MetricsSection::default();
        for transport in ["http", "grpc", "syslog", "file", "routes"] {
            let run = Run {
                config: &config,
                transport,
                otlp: None,
                destination: None,
                cert: None,
                platform: None,
            };
            let sampling = export.run(&run, &stats, CancellationToken::new()).await;
            assert!(sampling.is_none(), "{transport} samples nothing");
        }
        assert!(export.manager.is_none() && !export.ended);
        export.finish(&stats).await;
        assert!(export.ended);
    }

    #[test]
    fn the_manifest_gives_an_annotated_description_as_its_unit() {
        let manifest: serde_json::Value = serde_json::from_str(&manifest()).unwrap();
        let metrics = manifest["metrics"].as_array().unwrap();
        // name, unit, description
        let cases = [
            (
                "system.network.errors",
                "{error}",
                "Receive and transmit errors on an interface since the host started",
            ),
            (
                "system.memory.usage",
                "bytes",
                "Memory in bytes by state: available, and used as the total less available",
            ),
            (
                "records_received_total",
                "",
                "Records read from each source, those it dropped and those read again after a reload included",
            ),
        ];
        for (name, unit, description) in cases {
            let found = metrics
                .iter()
                .find(|m| m["name"] == name)
                .unwrap_or_else(|| panic!("no {name}"));
            assert_eq!(
                (found["unit"].as_str(), found["description"].as_str()),
                (Some(unit), Some(description)),
                "{name}"
            );
        }
        for m in metrics {
            assert!(
                !m["description"].as_str().unwrap().starts_with('{'),
                "{} keeps its annotation in the text",
                m["name"]
            );
        }
    }

    /// Runs `run_passes` for `ticks` ticks of paused time and returns how many passes started.
    /// With `hang_first` the first pass blocks until `release_before` names the tick it is freed
    /// before, so a tick sees a stuck pass or a finished one, never a race between the two.
    async fn passes_started(
        hang_first: bool,
        release_before: Option<usize>,
        ticks: usize,
    ) -> usize {
        let period = Duration::from_secs(10);
        let started = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let task = {
            let (started, finished, release) = (
                Arc::clone(&started),
                Arc::clone(&finished),
                Arc::clone(&release),
            );
            let start = move || {
                let first = started.fetch_add(1, Ordering::SeqCst) == 0;
                let (finished, release) = (Arc::clone(&finished), Arc::clone(&release));
                Pass::spawn("host-metrics", move || {
                    while hang_first && first && !release.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    finished.fetch_add(1, Ordering::SeqCst);
                })
            };
            let last = LastPass::default();
            tokio::spawn(run_passes(period, stop.clone(), last, start, || {}))
        };
        // Lets the task run and every pass that is free to finish do so.
        let settle = |stuck: usize| {
            let (started, finished) = (Arc::clone(&started), Arc::clone(&finished));
            async move {
                for _ in 0..5000 {
                    tokio::task::yield_now().await;
                    if finished.load(Ordering::SeqCst) + stuck >= started.load(Ordering::SeqCst) {
                        // A pass's handle reads finished a moment after its last line runs.
                        std::thread::sleep(Duration::from_millis(20));
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                panic!("a pass that was free to finish did not");
            }
        };
        // The first tick is immediate, so a pass starts before time moves.
        while started.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        for tick in 0..ticks {
            if release_before == Some(tick) {
                release.store(true, Ordering::SeqCst);
                settle(0).await;
            }
            if tick > 0 {
                tokio::time::advance(period).await;
            }
            settle(usize::from(hang_first && !release.load(Ordering::SeqCst))).await;
        }
        stop.cancel();
        release.store(true, Ordering::SeqCst);
        task.await.unwrap();
        started.load(Ordering::SeqCst)
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_pass_that_is_stuck_is_waited_for_and_never_stacked() {
        // name, first pass hangs, tick it is freed before, ticks, passes started
        let cases = [
            ("every pass finishes", false, None, 4, 4),
            ("the first pass never finishes", true, None, 5, 1),
            (
                "the first pass is freed before the fourth tick",
                true,
                Some(3),
                5,
                3,
            ),
            (
                "the first pass is freed before the second tick",
                true,
                Some(1),
                4,
                4,
            ),
        ];
        for (name, hang_first, release_before, ticks, want) in cases {
            assert_eq!(
                passes_started(hang_first, release_before, ticks).await,
                want,
                "{name}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_stuck_since_an_earlier_run_is_never_joined_by_another() {
        let period = Duration::from_secs(10);
        let (free, hold) = std::sync::mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold));
        let last = LastPass::default();
        let started = Arc::new(AtomicUsize::new(0));
        for run in 0..3 {
            let (count, hold) = (Arc::clone(&started), Arc::clone(&hold));
            let start = move || {
                count.fetch_add(1, Ordering::SeqCst);
                let hold = Arc::clone(&hold);
                Pass::spawn("host-metrics", move || {
                    let _ = hold.lock().unwrap().recv();
                })
            };
            let stop = CancellationToken::new();
            let passes = run_passes(period, stop.clone(), Arc::clone(&last), start, || {});
            let task = tokio::spawn(passes);
            tokio::time::sleep(period * 3).await;
            stop.cancel();
            task.await.unwrap();
            assert_eq!(started.load(Ordering::SeqCst), 1, "run {run}");
        }
        drop(free);
    }

    /// What `#[tokio::main]` does at exit: the runtime drops once the agent has stopped.
    #[test]
    fn a_host_pass_that_never_returns_does_not_hold_the_runtime_at_shutdown() {
        let (free, hold) = std::sync::mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold));
        let started = Arc::new(AtomicUsize::new(0));
        let cleared = Arc::new(AtomicUsize::new(0));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stop = CancellationToken::new();
            let (count, seen) = (Arc::clone(&started), Arc::clone(&cleared));
            let cleared = Arc::clone(&cleared);
            let start = move || {
                count.fetch_add(1, Ordering::SeqCst);
                let hold = Arc::clone(&hold);
                Pass::spawn("host-metrics", move || {
                    let _ = hold.lock().unwrap().recv();
                })
            };
            let stuck = move || {
                cleared.fetch_add(1, Ordering::SeqCst);
            };
            let period = Duration::from_millis(10);
            let last = LastPass::default();
            let task = tokio::spawn(run_passes(period, stop.clone(), last, start, stuck));
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while seen.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
                tokio::time::sleep(period).await;
            }
            // Ten more periods go by with the first pass stuck.
            tokio::time::sleep(period * 10).await;
            stop.cancel();
            task.await.unwrap();
        });
        let (dropped, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(runtime);
            let _ = dropped.send(());
        });
        let in_time = wait.recv_timeout(Duration::from_secs(5));
        // Frees the stuck pass, so a failure here doesn't leave a thread behind.
        let _ = free.send(());
        assert!(in_time.is_ok(), "the runtime waited on the stuck pass");
        assert_eq!(
            started.load(Ordering::SeqCst),
            1,
            "a second pass started behind it"
        );
        assert_eq!(cleared.load(Ordering::SeqCst), 1, "cleared once");
    }

    #[test]
    fn descriptor_labels_are_sorted_and_names_are_unique() {
        let mut names = BTreeSet::new();
        for d in DESCRIPTORS {
            assert!(names.insert(d.name), "{} is described twice", d.name);
            assert!(d.labels.is_sorted(), "{} labels are not sorted", d.name);
        }
    }

    /// Readings from this host, held to what must be true anywhere and no more.
    #[test]
    fn a_read_of_this_host_stays_within_bounds() {
        let mut sampler = HostSampler::new(None).expect("sysinfo reads this OS");
        sampler.prime();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        let reading = sampler.read();
        assert!(
            reading.cpu.is_empty() && reading.drops.is_empty(),
            "no platform, no native reads"
        );
        let memory = reading.memory.expect("a memory reading");
        assert!(memory.available <= memory.total);
        assert!(reading.uptime.expect("an uptime") > 0);
        // A host with no swap reports none, so only a reading is held to its bounds.
        if let Some(paging) = reading.paging {
            assert!(paging.free <= paging.total);
        }
        for fs in &read_filesystems().expect("sysinfo lists this OS's filesystems") {
            assert_ne!(fs.mountpoint, "");
        }
        let defaults = filters(&serde_json::json!({}));
        let got = recorded(|live| record_host(&reading, &defaults, live));
        assert!(got.iter().any(|l| l.starts_with("system.memory.usage")));
        assert!(got.iter().any(|l| l.starts_with("system.uptime")));
    }

    /// `HYPERI_AGENT_WRITE_SCHEMA=1` rewrites the committed manifest from the descriptors.
    #[test]
    fn the_committed_metrics_manifest_matches_the_code() {
        let text = manifest();
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/metrics-manifest.json");
        if std::env::var_os("HYPERI_AGENT_WRITE_SCHEMA").is_some() {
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
            "docs/metrics-manifest.json is stale from line {:?}: run this test with \
             HYPERI_AGENT_WRITE_SCHEMA=1",
            first_difference.map(|n| n + 1)
        );
    }
}
