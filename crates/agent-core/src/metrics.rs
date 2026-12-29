// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics.rs
// Purpose:   Host and agent measurements, recorded through the metrics facade
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Host and agent measurements.
//!
//! The agent's own go through `metrics::gauge!`, `counter!` and `histogram!`, so collection is
//! apart from the exporter: [`Export`] installs scalo's OTLP push when there is an OTLP
//! destination, and with no recorder installed the facade discards each value. They use scalo's
//! `ServiceMetrics` names where scalo has one. The host's follow the OpenTelemetry semantic
//! conventions for system metrics and go in requests the agent builds itself, over the same
//! connection. `DESCRIPTORS` lists the names, units and attributes of both, and
//! `service_series::SERVICES` those of the services. [`manifest`] writes the two as
//! `docs/metrics-manifest.json`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use glob::{MatchOptions, Pattern, PatternError};
use metrics::Unit;
use opentelemetry::KeyValue;
use scalo::metrics::{MetricsConfig, MetricsManager, OtelMetricsConfig};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::cert_health::{CertWatch, CertWindow};
use crate::config::{
    DiscoverSection, HostMetricsSection, MIN_METRICS_INTERVAL_SECS, MetricsSection,
};
use crate::discover::Service;
use crate::host::{Extras, HostReading, Mount};
use crate::otlp_sink::{OtlpConnection, SERVICE_NAME};
use crate::pipeline::PipelineStats;
use crate::platform::Platform;

mod host_pass;
mod host_series;
pub(crate) mod request;
pub(crate) mod series;
mod service_pass;
pub(crate) mod service_series;

pub use service_pass::HELPER;

use host_pass::{HostMetrics, Kept};
use service_pass::ServiceMetrics;

const CPU_TIME: &str = "system.cpu.time";
const CPU_COUNT: &str = "system.cpu.logical.count";
const LOAD_1M: &str = "system.cpu.load_average.1m";
const LOAD_5M: &str = "system.cpu.load_average.5m";
const LOAD_15M: &str = "system.cpu.load_average.15m";
const MEMORY_USAGE: &str = "system.memory.usage";
const MEMORY_UTILIZATION: &str = "system.memory.utilization";
const PAGING_USAGE: &str = "system.paging.usage";
const DISK_IO: &str = "system.disk.io";
const DISK_OPERATIONS: &str = "system.disk.operations";
const DISK_TIME: &str = "system.disk.operation_time";
const DISK_BUSY: &str = "system.disk.io_time";
const FILESYSTEM_USAGE: &str = "system.filesystem.usage";
const FILESYSTEM_UTILIZATION: &str = "system.filesystem.utilization";
const INODES_USAGE: &str = "system.filesystem.inodes.usage";
const NETWORK_IO: &str = "system.network.io";
const NETWORK_PACKETS: &str = "system.network.packet.count";
const NETWORK_ERRORS: &str = "system.network.errors";
const NETWORK_DROPPED: &str = "system.network.packet.dropped";
const PROCESS_COUNT: &str = "system.process.count";
const UPTIME: &str = "system.uptime";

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
const SERVICE_DROPPED: &str = "agent_service_metrics_dropped_total";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Instrument {
    Counter,
    /// A sum that goes down too.
    UpDownCounter,
    Gauge,
    Histogram,
    /// Quantiles a service worked out itself.
    Summary,
    /// A count read as a total and sent as a gauge of how fast it grew since the last pass.
    Rate,
}

impl Instrument {
    /// Whether its values only ever grow, so that each has a start.
    const fn counts(self) -> bool {
        matches!(self, Self::Counter | Self::Histogram | Self::Summary)
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            // The manifest's format has no sum that goes down, which Prometheus calls a gauge.
            Self::UpDownCounter | Self::Gauge | Self::Rate => "gauge",
            Self::Histogram => "histogram",
            Self::Summary => "summary",
        }
    }
}

/// One series name with the type, unit and attribute keys every value recorded under it has.
pub(crate) struct Descriptor {
    name: &'static str,
    instrument: Instrument,
    /// None for a count, and for a fraction, which the facade has no unit for.
    unit: Option<Unit>,
    description: &'static str,
    labels: &'static [&'static str],
    /// `host` for the system conventions, `service` for the services', `platform` for scalo's
    /// names and `app` for the rest.
    group: &'static str,
}

const FILESYSTEM_LABELS: &[&str] = &[
    "system.device.name",
    "system.filesystem.mode",
    "system.filesystem.mountpoint",
    "system.filesystem.state",
    "system.filesystem.type",
];

const DISK_LABELS: &[&str] = &["disk.io.direction", "system.device.name"];

const NETWORK_LABELS: &[&str] = &["network.interface.name", "network.io.direction"];

/// A host series.
const fn host(
    name: &'static str,
    instrument: Instrument,
    unit: Option<Unit>,
    labels: &'static [&'static str],
    description: &'static str,
) -> Descriptor {
    Descriptor {
        name,
        instrument,
        unit,
        description,
        labels,
        group: "host",
    }
}

const DESCRIPTORS: &[Descriptor] = &[
    host(
        CPU_TIME,
        Instrument::Counter,
        Some(Unit::Seconds),
        &["cpu.logical_number", "cpu.mode"],
        "CPU time in each mode, over every logical CPU or by logical CPU number. The modes add up to all the time there was",
    ),
    host(
        CPU_COUNT,
        Instrument::UpDownCounter,
        None,
        &[],
        "{cpu} Logical CPUs in use",
    ),
    host(
        LOAD_1M,
        Instrument::Gauge,
        None,
        &[],
        "{thread} Threads running or waiting, averaged over 1 minute",
    ),
    host(
        LOAD_5M,
        Instrument::Gauge,
        None,
        &[],
        "{thread} Threads running or waiting, averaged over 5 minutes",
    ),
    host(
        LOAD_15M,
        Instrument::Gauge,
        None,
        &[],
        "{thread} Threads running or waiting, averaged over 15 minutes",
    ),
    host(
        MEMORY_USAGE,
        Instrument::UpDownCounter,
        Some(Unit::Bytes),
        &["system.memory.state"],
        "Memory by state: available to a program, and used as the total less available",
    ),
    host(
        MEMORY_UTILIZATION,
        Instrument::Gauge,
        None,
        &["system.memory.state"],
        "Fraction of memory by state, 0 to 1. Used and available add up to 1",
    ),
    host(
        PAGING_USAGE,
        Instrument::UpDownCounter,
        Some(Unit::Bytes),
        &["system.paging.state"],
        "Swap, or the pagefile on Windows, by state: used and free",
    ),
    host(
        DISK_IO,
        Instrument::Counter,
        Some(Unit::Bytes),
        DISK_LABELS,
        "Bytes read from and written to a disk",
    ),
    host(
        DISK_OPERATIONS,
        Instrument::Counter,
        None,
        DISK_LABELS,
        "{operation} Reads and writes a disk finished",
    ),
    host(
        DISK_TIME,
        Instrument::Counter,
        Some(Unit::Seconds),
        DISK_LABELS,
        "Time each read or write took, added up. Divided by the operations it is the average wait",
    ),
    host(
        DISK_BUSY,
        Instrument::Counter,
        Some(Unit::Seconds),
        &["system.device.name"],
        "Time a disk had work to do",
    ),
    host(
        FILESYSTEM_USAGE,
        Instrument::UpDownCounter,
        Some(Unit::Bytes),
        FILESYSTEM_LABELS,
        "Filesystem bytes by state: used, free to any account, and reserved for root",
    ),
    host(
        FILESYSTEM_UTILIZATION,
        Instrument::Gauge,
        None,
        &[
            "system.device.name",
            "system.filesystem.mode",
            "system.filesystem.mountpoint",
            "system.filesystem.type",
        ],
        "Fraction of the bytes an account can use that are used, 0 to 1, as df reckons it",
    ),
    host(
        INODES_USAGE,
        Instrument::UpDownCounter,
        None,
        FILESYSTEM_LABELS,
        "{inode} Files a filesystem holds and could still hold, by state: used and free",
    ),
    host(
        NETWORK_IO,
        Instrument::Counter,
        Some(Unit::Bytes),
        NETWORK_LABELS,
        "Bytes an interface received and transmitted",
    ),
    host(
        NETWORK_PACKETS,
        Instrument::Counter,
        None,
        &["network.io.direction", "system.device.name"],
        "{packet} Packets an interface received and transmitted",
    ),
    host(
        NETWORK_ERRORS,
        Instrument::Counter,
        None,
        NETWORK_LABELS,
        "{error} Receive and transmit errors on an interface",
    ),
    host(
        NETWORK_DROPPED,
        Instrument::Counter,
        None,
        NETWORK_LABELS,
        "{packet} Packets an interface dropped with no error. macOS has no transmit count",
    ),
    host(
        PROCESS_COUNT,
        Instrument::UpDownCounter,
        None,
        &["process.state"],
        "{process} Processes, by state on Linux",
    ),
    host(
        UPTIME,
        Instrument::Gauge,
        Some(Unit::Seconds),
        &[],
        "Time the host has been up",
    ),
    host(
        "system.cpu.linux.pressure.some_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time some work waited for a CPU",
    ),
    host(
        "system.memory.linux.pressure.some_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time some work waited for memory",
    ),
    host(
        "system.memory.linux.pressure.full_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time all work waited for memory",
    ),
    host(
        "system.io.linux.pressure.some_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time some work waited for I/O",
    ),
    host(
        "system.io.linux.pressure.full_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time all work waited for I/O",
    ),
    host(
        "system.irq.linux.pressure.full_time",
        Instrument::Counter,
        Some(Unit::Seconds),
        &[],
        "Time all work waited for interrupts",
    ),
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
        description: "Records the receiver took, or that were written for syslog and one-way UDP",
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
        description: "{record} Records a source has sent into the pipeline's channel and the pipeline has not taken out yet",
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
        description: "Unix time the sink last delivered a batch, 0 before the first",
        labels: &[],
        group: "app",
    },
    Descriptor {
        name: MEMORY_PAUSED,
        instrument: Instrument::Gauge,
        unit: None,
        description: "{state} 1 while reading is paused because process memory reached pipeline.memory_limit_mb, else 0",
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
        name: SERVICE_DROPPED,
        instrument: Instrument::Counter,
        unit: None,
        description: "Points of the services' and the host's metrics left out, by service or `host`, and why",
        labels: &["reason", "service"],
        group: "app",
    },
    Descriptor {
        name: CERT_EXPIRY,
        instrument: Instrument::Gauge,
        unit: Some(Unit::Seconds),
        description: "Unix time the first of the client certificates stops being valid, as loaded. Absent when there are none, and 0 once a reload leaves none with readable dates",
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

/// Describes the agent's series to the installed recorder, so an exporter has each one's unit and
/// description before the first value arrives. Call it before the values are recorded.
pub fn describe_all() {
    let own = |d: &&Descriptor| d.group != "host" && d.name != SOURCE_QUEUE_DEPTH;
    for d in DESCRIPTORS.iter().filter(own) {
        match (d.instrument, d.unit) {
            (Instrument::Counter, Some(unit)) => {
                metrics::describe_counter!(d.name, unit, d.description);
            }
            (Instrument::Counter, None) => metrics::describe_counter!(d.name, d.description),
            (Instrument::Gauge | Instrument::UpDownCounter | Instrument::Rate, Some(unit)) => {
                metrics::describe_gauge!(d.name, unit, d.description);
            }
            (Instrument::Gauge | Instrument::UpDownCounter | Instrument::Rate, None) => {
                metrics::describe_gauge!(d.name, d.description);
            }
            (Instrument::Histogram | Instrument::Summary, Some(unit)) => {
                metrics::describe_histogram!(d.name, unit, d.description);
            }
            (Instrument::Histogram | Instrument::Summary, None) => {
                metrics::describe_histogram!(d.name, d.description);
            }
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
        metrics: (DESCRIPTORS.iter())
            .chain(service_series::SERVICES)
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
/// unit and loses it from the text. A count needs one, as Prometheus names a gauge of unit 1 a
/// ratio.
fn manifest_unit(d: &Descriptor) -> (String, &'static str) {
    if d.unit.is_none()
        && let Some(rest) = d.description.trim_start().strip_prefix('{')
        && let Some((annotation, text)) = rest.split_once(' ')
        && annotation.contains('}')
    {
        return (format!("{{{annotation}"), text.trim());
    }
    (
        d.unit.map_or_default(|u| u.as_str()).to_owned(),
        d.description,
    )
}

/// The unit as OTLP writes it: UCUM's, or an annotation for a count.
fn otlp_unit(d: &Descriptor) -> String {
    match d.unit {
        Some(Unit::Bytes) => "By".to_owned(),
        Some(Unit::Seconds) => "s".to_owned(),
        Some(Unit::Milliseconds) => "ms".to_owned(),
        Some(Unit::Percent) => "%".to_owned(),
        _ => match manifest_unit(d).0 {
            none if none.is_empty() => "1".to_owned(),
            annotation => annotation,
        },
    }
}

/// The most disks, filesystems or interfaces reported, of each.
const MOST_OF_A_KIND: usize = 200;

const TOO_MANY: &str = "only the first 200 disks, filesystems and interfaces by name are sent, so use the filters under metrics.host to choose them";

/// The disks, filesystems and interfaces a config lets through.
#[derive(Debug)]
pub struct HostFilters {
    include_disks: Vec<Pattern>,
    exclude_disks: Vec<Pattern>,
    include_mountpoints: Vec<Pattern>,
    exclude_mountpoints: Vec<Pattern>,
    include_types: Vec<Pattern>,
    exclude_types: Vec<Pattern>,
    include_interfaces: Vec<Pattern>,
    exclude_interfaces: Vec<Pattern>,
}

fn patterns(list: &[String]) -> Result<Vec<Pattern>, PatternError> {
    list.iter().map(|p| Pattern::new(p)).collect()
}

/// Whether `name` passes both lists. An empty `include` lets everything through.
fn passes(name: &str, include: &[Pattern], exclude: &[Pattern], case_sensitive: bool) -> bool {
    let options = MatchOptions {
        case_sensitive,
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    let matches = |p: &Pattern| p.matches_with(name, options);
    (include.is_empty() || include.iter().any(matches)) && !exclude.iter().any(matches)
}

/// Leaves the first [`MOST_OF_A_KIND`] of `all` by name, so each pass has the same ones, and says
/// whether that left any out.
fn cap<T>(all: &mut Vec<T>, name: impl Fn(&T) -> &str) -> bool {
    if all.len() <= MOST_OF_A_KIND {
        return false;
    }
    all.sort_by(|a, b| name(a).cmp(name(b)));
    all.truncate(MOST_OF_A_KIND);
    true
}

impl HostFilters {
    /// Compiles the patterns of `section`.
    ///
    /// # Errors
    ///
    /// Returns the first pattern that does not compile. The config check rejects those.
    pub fn new(section: &HostMetricsSection) -> Result<Self, PatternError> {
        let (disks, interfaces) = (&section.disks, &section.interfaces);
        let filesystems = &section.filesystems;
        Ok(Self {
            include_disks: patterns(&disks.include)?,
            exclude_disks: patterns(&disks.exclude)?,
            include_mountpoints: patterns(&filesystems.include_mountpoints)?,
            exclude_mountpoints: patterns(&filesystems.exclude_mountpoints)?,
            include_types: patterns(&filesystems.include_types)?,
            exclude_types: patterns(&filesystems.exclude_types)?,
            include_interfaces: patterns(&interfaces.include)?,
            exclude_interfaces: patterns(&interfaces.exclude)?,
        })
    }

    /// Whether the disk called `name` is reported. A `layered` one, whose work the disks under it
    /// count too, is only when a pattern names it.
    #[must_use]
    pub fn disk(&self, name: &str, layered: bool) -> bool {
        !(layered && self.include_disks.is_empty())
            && passes(name, &self.include_disks, &self.exclude_disks, false)
    }

    /// Whether the filesystem at `mountpoint` of type `fs_type` is reported.
    #[must_use]
    pub fn filesystem(&self, mountpoint: &str, fs_type: &str) -> bool {
        let (include, exclude) = (&self.include_mountpoints, &self.exclude_mountpoints);
        // Windows drive letters differ in case between tools, and no other OS folds it.
        passes(mountpoint, include, exclude, !cfg!(windows))
            && passes(fs_type, &self.include_types, &self.exclude_types, false)
    }

    /// Whether the network interface called `name` is reported.
    #[must_use]
    pub fn interface(&self, name: &str) -> bool {
        let (include, exclude) = (&self.include_interfaces, &self.exclude_interfaces);
        passes(name, include, exclude, false)
    }

    /// Leaves what is reported in `reading` and `mounts`, and says whether there were too many.
    fn keep(&self, reading: &mut HostReading, mounts: &mut Vec<Mount>) -> bool {
        // Two of one name would be one series, as an administrator can name a volume `sda`.
        let mut names = HashSet::new();
        (reading.disks)
            .retain(|one| self.disk(&one.name, one.layered) && names.insert(one.name.clone()));
        (reading.interfaces).retain(|one| self.interface(&one.name) && one.is_used());
        mounts.retain(|one| self.filesystem(&one.mountpoint, &one.fs_type));
        // One mounted in several places is one filesystem, and goes by its shortest path.
        mounts.sort_by_key(|one| one.mountpoint.len());
        let mut ids = HashSet::new();
        mounts.retain(|one| ids.insert(one.id.clone()));
        // Each is cut, whatever the others were.
        cap(&mut reading.disks, |one| &one.name)
            | cap(&mut reading.interfaces, |one| &one.name)
            | cap(mounts, |one| &one.mountpoint)
    }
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

/// Has each export read how much waits in the channel from each source that runs. The facade
/// keeps a series for good, so one of a source a reload removed would stay. Call it once the push
/// is installed, as an earlier call reaches no exporter.
fn export_depths(stats: &Arc<PipelineStats>) {
    let Some(d) = DESCRIPTORS.iter().find(|d| d.name == SOURCE_QUEUE_DEPTH) else {
        return;
    };
    let stats = Arc::clone(stats);
    // The provider keeps the callback, and the handle has no other use.
    let _ = opentelemetry::global::meter(SERVICE_NAME)
        .u64_observable_gauge(d.name)
        .with_unit(otlp_unit(d))
        .with_description(manifest_unit(d).1)
        .with_callback(move |out| {
            for source in stats.sources.running() {
                out.observe(source.depth, &[KeyValue::new("source", source.name)]);
            }
        })
        .build();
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
    /// The OS crate, which reads the host. None leaves the host's series out.
    pub platform: Option<&'a Arc<dyn Platform>>,
    /// The services of the catalogue this OS can find, and the config's word on where they are.
    /// None leaves the services' metrics out.
    pub services: Option<(Vec<Arc<dyn Service>>, &'a DiscoverSection)>,
}

/// The metrics push of one agent process, over an OTLP connection.
///
/// The global recorder installs once per process, so the push is installed by the first run
/// with an OTLP destination and ends for good at the first later run with none, or at exit. A
/// reload that keeps a destination keeps the connection the push started with. The host's series
/// aren't in the push and follow each run's connection.
#[derive(Default)]
pub struct Export {
    /// Holds the recorder and the meter provider the push exports from.
    manager: Option<MetricsManager>,
    /// The connection the push exports over.
    held: Option<OtlpConnection>,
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
    /// What the host's passes leave for the next. The run that makes them holds it.
    host: Arc<tokio::sync::Mutex<Kept>>,
    /// The same for the services' passes.
    services: Arc<tokio::sync::Mutex<service_pass::Kept>>,
}

impl Export {
    /// Moves the sink's counts to the series of `transport`, each type's carrying on from where
    /// it stood, so the series add up to the agent's totals.
    fn change_transport(&mut self, transport: &'static str, stats: &PipelineStats) {
        if self.transport != transport && !self.transport.is_empty() {
            let total = SinkCounts::of(stats);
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
        // What the last run counted once its sampler had ended, by sources this one may not have.
        if self.manager.is_some() {
            record_agent_since(stats, self.transport, self.elsewhere);
        }
        self.change_transport(run.transport, stats);
        let has_cert = run.cert.is_some_and(|watch| watch.window().is_some());
        if std::mem::replace(&mut self.had_cert, has_cert) && !has_cert {
            clear_cert();
        }
        if let Some(held) = &self.held {
            held.keep_files_from(run.otlp);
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
            self.held = Some(otlp.clone());
            self.interval_secs = run.config.interval_secs;
            self.destination = run.destination.cloned();
            describe_all();
            export_depths(stats);
        } else if self.destination.as_ref() != run.destination {
            tracing::warn!(
                "the metrics destination changed: the host's and the services' go to the new one now, and the agent's own to the one it started with until it restarts"
            );
        }
        if self.interval_secs != run.config.interval_secs {
            tracing::warn!(
                running = self.interval_secs,
                configured = run.config.interval_secs,
                "metrics.interval_secs changed: the host's and the services' metrics follow it now, and the agent's own keep the interval it started with until it restarts"
            );
        }
        let period = Duration::from_secs(run.config.interval_secs.max(MIN_METRICS_INTERVAL_SECS));
        // What the last run read isn't this one's until it has read it too, and the first
        // sample can come before the pipeline has started its sources.
        stats.sources.begin_run();
        let mut samplers = tokio::task::JoinSet::new();
        if let Some(host) = host_metrics(run, otlp) {
            samplers.spawn(host.run(period, Arc::clone(&self.host), stop.clone()));
        }
        if let Some(services) = service_metrics(run, otlp) {
            samplers.spawn(services.run(period, Arc::clone(&self.services), stop.clone()));
        }
        samplers.spawn(sample_agent(
            period,
            (run.transport, self.elsewhere),
            Arc::clone(stats),
            run.cert.map(Arc::clone),
            stop,
        ));
        Some(tokio::spawn(async move {
            while let Some(ended) = samplers.join_next().await {
                if let Err(e) = ended {
                    tracing::error!(error = %e, "some metrics have stopped until the next reload");
                }
            }
        }))
    }

    /// Records the agent's last counts and flushes the push. Call it once the pipeline has
    /// stopped, before the process exits.
    pub async fn finish(&mut self, stats: &PipelineStats) {
        if self.manager.is_some() {
            record_agent_since(stats, self.transport, self.elsewhere);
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

/// The host's half of `run`, or None where it is off or there is nothing to read with.
fn host_metrics(run: &Run<'_>, otlp: &OtlpConnection) -> Option<HostMetrics> {
    let section = &run.config.host;
    if !section.enabled {
        return None;
    }
    let filters = HostFilters::new(section)
        .inspect_err(|e| tracing::warn!(error = %e, "host metrics off: a filter pattern is bad"))
        .ok()?;
    Some(HostMetrics {
        platform: Arc::clone(run.platform?),
        filters: Arc::new(filters),
        extras: Extras {
            per_cpu: section.per_cpu,
            pressure: section.pressure,
        },
        connection: otlp.clone(),
    })
}

/// The services' half of `run`, or None where it is off.
fn service_metrics(run: &Run<'_>, otlp: &OtlpConnection) -> Option<ServiceMetrics> {
    let section = &run.config.services;
    let (services, discover) = run.services.as_ref().filter(|_| section.enabled)?;
    let program = service_pass::program()
        .inspect_err(|e| tracing::warn!(error = %e, "service metrics off: this program's own path isn't known"))
        .ok()?;
    Some(ServiceMetrics {
        services: services.clone(),
        section: section.clone(),
        discover: (*discover).clone(),
        connection: otlp.clone(),
        program,
    })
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
/// other types.
async fn sample_agent(
    period: Duration,
    (transport, elsewhere): (&'static str, SinkCounts),
    stats: Arc<PipelineStats>,
    cert: Option<Arc<CertWatch>>,
    shutdown: CancellationToken,
) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            // The next run records what is counted from here on.
            () = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        record_agent_since(&stats, transport, elsewhere);
        if let Some(window) = cert.as_ref().and_then(|watch| watch.window()) {
            record_cert(&window);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::time::SystemTime;

    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::request::Attribute;
    use super::*;
    use crate::host::{CpuMode, CpuTimes, Disk, DiskWork, Interface, Space, Traffic, Used};

    /// Everything `work` records on this thread, after the series are described, one line a
    /// series: `name{attribute=value,...} unit value`, sorted.
    fn recorded(work: impl FnOnce()) -> Vec<String> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            describe_all();
            work();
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
        let mut lines: Vec<String> = lines.collect();
        lines.sort();
        lines
    }

    fn filters(section: &serde_json::Value) -> HostFilters {
        HostFilters::new(&serde_json::from_value(section.clone()).unwrap()).unwrap()
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn mount(device: &str, mountpoint: &str, fs_type: &str) -> Mount {
        Mount {
            id: device.into(),
            device: device.into(),
            mountpoint: mountpoint.into(),
            path: mountpoint.into(),
            fs_type: fs_type.into(),
            read_only: false,
        }
    }

    fn mounted() -> Vec<(Mount, Space)> {
        let space = Space {
            used: 700,
            free: 250,
            reserved: Some(50),
            inodes: Some(Used { used: 3, free: 97 }),
        };
        vec![(mount("/dev/sda1", "/", "EXT4"), space)]
    }

    /// A host that has a figure for everything.
    fn reading() -> HostReading {
        let mut cpu = CpuTimes::default();
        cpu.add(CpuMode::User, Duration::from_millis(12_500));
        cpu.add(CpuMode::Idle, Duration::from_secs(90));
        let way = |bytes, packets, errors, dropped| Traffic {
            bytes,
            packets,
            errors,
            dropped,
        };
        let work = |bytes, operations, seconds| DiskWork {
            bytes,
            operations: Some(operations),
            time: Some(Duration::from_secs(seconds)),
        };
        HostReading {
            booted: Some(at(910)),
            cpu: Some(cpu),
            cpus: Some(4),
            load: Some([0.5, 0.25, 0.125]),
            memory: Some(Used {
                used: 6000,
                free: 2000,
            }),
            paging: Some(Used {
                used: 1000,
                free: 3000,
            }),
            disks: vec![Disk {
                name: "sda".into(),
                layered: false,
                read: work(512, 1, 2),
                written: work(1024, 3, 4),
                busy: Some(Duration::from_secs(5)),
            }],
            interfaces: vec![Interface {
                name: "eth0".into(),
                received: way(5000, 50, 2, Some(7)),
                transmitted: way(3000, 30, 1, None),
            }],
            processes: vec![(Some("running"), 2), (None, 9)],
            pressure: (DESCRIPTORS.iter())
                .filter(|d| d.name.contains(".pressure."))
                .map(|d| (d.name, Duration::from_secs(1)))
                .collect(),
            ..HostReading::default()
        }
    }

    /// Each point as `name{attribute=value,...} value`.
    fn lines(reading: &HostReading, filesystems: &[(Mount, Space)]) -> Vec<String> {
        let mut out = Vec::new();
        for family in host_series::points(reading, filesystems, at(1000)) {
            for point in family.points {
                let label = |(key, value): &(std::borrow::Cow<'_, str>, Attribute)| match value {
                    Attribute::Text(text) => format!("{key}={text}"),
                    Attribute::Number(n) => format!("{key}=#{n}"),
                };
                let labels: Vec<String> = point.attributes.iter().map(label).collect();
                let value = match point.value {
                    request::Number::Whole(n) => n.to_string(),
                    request::Number::Fraction(n) => format!("{n:?}"),
                    other => panic!("{other:?}"),
                };
                out.push(format!("{}{{{}}} {value}", family.name, labels.join(",")));
            }
        }
        out
    }

    #[test]
    fn a_reading_becomes_the_conventions_series() {
        let mut want: Vec<String> = [
            "system.cpu.time{cpu.mode=user} 12.5",
            "system.cpu.time{cpu.mode=idle} 90.0",
            "system.cpu.logical.count{} 4",
            "system.cpu.load_average.1m{} 0.5",
            "system.cpu.load_average.5m{} 0.25",
            "system.cpu.load_average.15m{} 0.125",
            "system.memory.usage{system.memory.state=used} 6000",
            "system.memory.usage{system.memory.state=available} 2000",
            "system.memory.utilization{system.memory.state=used} 0.75",
            "system.memory.utilization{system.memory.state=available} 0.25",
            "system.paging.usage{system.paging.state=used} 1000",
            "system.paging.usage{system.paging.state=free} 3000",
            "system.disk.io{disk.io.direction=read,system.device.name=sda} 512",
            "system.disk.io{disk.io.direction=write,system.device.name=sda} 1024",
            "system.disk.operations{disk.io.direction=read,system.device.name=sda} 1",
            "system.disk.operations{disk.io.direction=write,system.device.name=sda} 3",
            "system.disk.operation_time{disk.io.direction=read,system.device.name=sda} 2.0",
            "system.disk.operation_time{disk.io.direction=write,system.device.name=sda} 4.0",
            "system.disk.io_time{system.device.name=sda} 5.0",
        ]
        .map(str::to_owned)
        .to_vec();
        let fs = |state: &str| {
            format!(
                "system.device.name=/dev/sda1,system.filesystem.mode=rw,\
                 system.filesystem.mountpoint=/,{state}system.filesystem.type=ext4"
            )
        };
        let of = |state: &str| fs(&format!("system.filesystem.state={state},"));
        for (state, bytes) in [("used", 700), ("free", 250), ("reserved", 50)] {
            want.push(format!("system.filesystem.usage{{{}}} {bytes}", of(state)));
        }
        let share = 700.0 / 950.0;
        want.push(format!(
            "system.filesystem.utilization{{{}}} {share:?}",
            fs("")
        ));
        for (state, files) in [("used", 3), ("free", 97)] {
            let name = "system.filesystem.inodes.usage";
            want.push(format!("{name}{{{}}} {files}", of(state)));
        }
        let ways = [("receive", 5000, 50, 2), ("transmit", 3000, 30, 1)];
        for (way, bytes, _, _) in ways {
            let net = format!("network.interface.name=eth0,network.io.direction={way}");
            want.push(format!("system.network.io{{{net}}} {bytes}"));
        }
        for (way, _, _, errors) in ways {
            let net = format!("network.interface.name=eth0,network.io.direction={way}");
            want.push(format!("system.network.errors{{{net}}} {errors}"));
        }
        for line in [
            "system.network.packet.dropped{network.interface.name=eth0,network.io.direction=receive} 7",
            "system.network.packet.count{network.io.direction=receive,system.device.name=eth0} 50",
            "system.network.packet.count{network.io.direction=transmit,system.device.name=eth0} 30",
            "system.process.count{process.state=running} 2",
            "system.process.count{} 9",
            "system.cpu.linux.pressure.some_time{} 1.0",
            "system.memory.linux.pressure.some_time{} 1.0",
            "system.memory.linux.pressure.full_time{} 1.0",
            "system.io.linux.pressure.some_time{} 1.0",
            "system.io.linux.pressure.full_time{} 1.0",
            "system.irq.linux.pressure.full_time{} 1.0",
            "system.uptime{} 90.0",
        ] {
            want.push(line.to_owned());
        }
        assert_eq!(lines(&reading(), &mounted()), want);
    }

    #[test]
    fn what_was_not_read_has_no_series() {
        assert_eq!(lines(&HostReading::default(), &[]), Vec::<String>::new());
        let unknown = (mount("files:/share", "/mnt/share", "xfs"), Space::default());
        let no_size = lines(&HostReading::default(), &[unknown]);
        assert_eq!(no_size, Vec::<String>::new());
        let odd = HostReading {
            pressure: vec![("system.no.such.metric", Duration::ZERO)],
            ..HostReading::default()
        };
        assert_eq!(lines(&odd, &[]), Vec::<String>::new());
    }

    #[test]
    fn each_cpus_time_takes_the_place_of_the_total() {
        let total = reading().cpu.unwrap();
        let mut one = CpuTimes::default();
        one.add(CpuMode::Idle, Duration::from_secs(45));
        let split = HostReading {
            cpu: Some(total),
            cpu_from: Some(at(950)),
            per_cpu: vec![(0, one.clone()), (11, one)],
            ..HostReading::default()
        };
        assert_eq!(
            lines(&split, &[]),
            [
                "system.cpu.time{cpu.logical_number=#0,cpu.mode=idle} 45.0",
                "system.cpu.time{cpu.logical_number=#11,cpu.mode=idle} 45.0",
            ]
        );
        let points = host_series::points(&split, &[], at(1000));
        let from = |point: &request::Point| point.from == Some(at(950));
        assert!(points[0].points.iter().all(from));
    }

    #[test]
    fn filters_choose_the_disks_mounts_and_interfaces() {
        use serde_json::json;
        // config, disks, mount points and interfaces reported
        type Kinds<'a> = (&'a [&'a str], &'a [&'a str], &'a [&'a str]);
        let cases: [(serde_json::Value, Kinds); 10] = [
            (json!({}), (&["sda", "sdb"], &["/", "/mnt/data"], &["eth0"])),
            (
                json!({"disks": {"include": ["vg-*"]}}),
                (&["vg-root"], &["/", "/mnt/data"], &["eth0"]),
            ),
            (
                json!({"disks": {"include": ["*"], "exclude": ["SDB"]}}),
                (&["sda", "vg-root"], &["/", "/mnt/data"], &["eth0"]),
            ),
            (
                json!({"filesystems": {"exclude_mountpoints": ["/mnt/*"]}}),
                (&["sda", "sdb"], &["/"], &["eth0"]),
            ),
            (
                json!({"filesystems": {"include_mountpoints": ["/mnt/*", "/run"]}}),
                (&["sda", "sdb"], &["/mnt/data"], &["eth0"]),
            ),
            (
                json!({"filesystems": {"include_types": ["EXT*"]}}),
                (&["sda", "sdb"], &["/"], &["eth0"]),
            ),
            (
                json!({"filesystems": {"exclude_types": []}}),
                (&["sda", "sdb"], &["/", "/run", "/mnt/data"], &["eth0"]),
            ),
            (
                json!({"interfaces": {"exclude": []}}),
                (&["sda", "sdb"], &["/", "/mnt/data"], &["eth0", "lo"]),
            ),
            (
                json!({"interfaces": {"include": ["ETH*"]}}),
                (&["sda", "sdb"], &["/", "/mnt/data"], &["eth0"]),
            ),
            (
                json!({"interfaces": {"exclude": ["eth*"]}}),
                (&["sda", "sdb"], &["/", "/mnt/data"], &["lo"]),
            ),
        ];
        for (section, (disks, places, names)) in cases {
            let disk = |name: &str, layered| Disk {
                name: name.into(),
                layered,
                ..Disk::default()
            };
            let net = |name: &str| Interface {
                name: name.into(),
                transmitted: Traffic {
                    packets: u64::from(name != "eth1"),
                    ..Traffic::default()
                },
                ..Interface::default()
            };
            let mut got = HostReading {
                disks: vec![
                    disk("sda", false),
                    disk("sdb", false),
                    disk("vg-root", true),
                ],
                interfaces: vec![net("eth0"), net("eth1"), net("lo")],
                ..HostReading::default()
            };
            let mut mounts = vec![
                mount("/dev/sda1", "/", "ext4"),
                mount("tmpfs", "/run", "tmpfs"),
                mount("/dev/sdb1", "/mnt/data", "xfs"),
            ];
            assert!(!filters(&section).keep(&mut got, &mut mounts));
            let left: Vec<&str> = got.disks.iter().map(|one| one.name.as_str()).collect();
            assert_eq!(left, disks, "disks under {section}");
            let left: Vec<&str> = mounts.iter().map(|one| one.mountpoint.as_str()).collect();
            assert_eq!(left, places, "mount points under {section}");
            let left: Vec<&str> = got.interfaces.iter().map(|one| one.name.as_str()).collect();
            assert_eq!(left, names, "interfaces under {section}");
        }
    }

    #[test]
    fn a_host_with_very_many_mounts_reports_the_first_by_name() {
        let named = |n: u32| mount(&format!("/dev/{n}"), &format!("/data/{n:04}"), "xfs");
        let mut mounts: Vec<Mount> = (0..250).rev().map(named).collect();
        let defaults = filters(&serde_json::json!({}));
        assert!(defaults.keep(&mut HostReading::default(), &mut mounts));
        assert_eq!(mounts.len(), MOST_OF_A_KIND);
        assert_eq!(mounts[0].mountpoint, "/data/0000");
        assert_eq!(mounts[199].mountpoint, "/data/0199");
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
            ("/shared", "virtiofs", false),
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
            ("veth0", false),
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
            assert_eq!(recorded(|| record_cert(&window)), want, "{not_after}");
            let cleared = recorded(|| {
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

        let mut got = recorded(|| record_agent(&stats, "http"));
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
        let got = recorded(|| {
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
        metrics::with_local_recorder(&recorder, || {
            describe_all();
            service_pass::count_dropped("nginx", [("value".to_owned(), 1)].into());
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
        for family in host_series::points(&reading(), &mounted(), at(1000)) {
            let d = (DESCRIPTORS.iter().find(|d| d.name == family.name)).unwrap();
            let sent = (family.instrument, &*family.unit);
            assert_eq!(
                sent,
                (d.instrument, &*request::Family::of(d).unit),
                "{}",
                d.name
            );
            for point in family.points {
                let labels: Vec<&str> = point.attributes.iter().map(|(key, _)| &**key).collect();
                assert!(labels.is_sorted(), "{} {labels:?}", d.name);
                assert!(
                    labels.iter().all(|key| d.labels.contains(key)),
                    "{} {labels:?}",
                    d.name
                );
            }
            seen.insert(d.name.to_owned());
        }
        // Read by each export, so it reaches no facade.
        seen.insert(SOURCE_QUEUE_DEPTH.to_owned());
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
                services: None,
            };
            let sampling = export.run(&run, &stats, CancellationToken::new()).await;
            assert!(sampling.is_none(), "{transport} samples nothing");
        }
        assert!(export.manager.is_none() && !export.ended);
        export.finish(&stats).await;
        assert!(export.ended);
    }

    #[test]
    fn a_reload_to_a_certificate_with_no_readable_dates_clears_the_last_ones_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.pem");
        crate::cert_health::tests::write_pem(&path, 1_800_000_000);
        let watch = |path| Some(Arc::new(CertWatch::new(vec![path])));
        let (good, lost) = (watch(path), watch(dir.path().join("lost.pem")));
        let config = MetricsSection::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // The certificate reloaded to, whether the expiry is cleared
        for (next, cleared) in [(&good, false), (&lost, true), (&None, true)] {
            let lines = recorded(|| {
                let (mut export, stats) = (Export::default(), Arc::default());
                for cert in [&good, next] {
                    let run = Run {
                        config: &config,
                        transport: "http",
                        otlp: None,
                        destination: None,
                        cert: cert.as_ref(),
                        platform: None,
                        services: None,
                    };
                    runtime.block_on(export.run(&run, &stats, CancellationToken::new()));
                }
            });
            let want = "agent_tls_client_cert_expiry_timestamp_seconds{} seconds 0";
            assert_eq!(lines.iter().any(|line| line == want), cleared, "{lines:?}");
        }
    }

    #[test]
    fn a_service_metric_is_sent_as_a_rate_when_its_name_says_so() {
        for one in service_series::SERVICES {
            let is_rate = one.instrument == Instrument::Rate;
            assert_eq!(
                is_rate,
                one.name.rsplit('.').next() == Some("rate"),
                "{}",
                one.name
            );
        }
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
                "Receive and transmit errors on an interface",
            ),
            (
                "system.memory.usage",
                "bytes",
                "Memory by state: available to a program, and used as the total less available",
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

    #[test]
    fn descriptor_labels_are_sorted_and_names_are_unique() {
        let mut names = BTreeSet::new();
        for d in DESCRIPTORS {
            assert!(names.insert(d.name), "{} is described twice", d.name);
            assert!(d.labels.is_sorted(), "{} labels are not sorted", d.name);
        }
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
