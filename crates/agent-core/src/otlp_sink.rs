// Project:   hyperi-agent
// File:      crates/agent-core/src/otlp_sink.rs
// Purpose:   Delivers batches to an OpenTelemetry collector as OTLP logs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Delivers batches to an OpenTelemetry collector as OTLP logs, over gRPC or HTTP/protobuf, on
//! scalo's OTLP transport.
//!
//! A batch is one export request. `Ok` from the transport means the collector took every record,
//! and a partial success that refuses some is a reject, so the pipeline narrows the batch until
//! the refused records are alone. [`transport_config`] holds the connection, trust and resource
//! settings apart from the log mapping, so a metrics stream can share them.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::resource::{EnvResourceDetector, ResourceDetector};
use reqwest::Url;
use scalo::compression::{Codec, Compression};
use scalo::env::Environment;
use scalo::sensitive::SensitiveString;
use scalo::tls::ClientTlsConfig;
pub use scalo::transport::OtlpProtocol;
pub use scalo::transport::otlp::{HeaderFile, StoredCount};
use scalo::transport::{
    Header, LinkFault, OtlpConfig, OtlpTransport, PayloadFormat, Record as LogEntry, RecordMeta,
    SendResult, TransportSender,
};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use tokio::time::Instant;

use crate::http_sink::{ProxySetting, TlsSettings, shown_url};
use crate::record::{AgentInfo, Host, Record};
use crate::route::Proven;
use crate::secret::read_secret_file;
use crate::sink::{Delivery, DeliveryFuture, Sink};

/// The `service.name` on every request's resource, metrics included.
pub const SERVICE_NAME: &str = "hyperi-agent";

/// Levels of nesting under `event` that become dotted attribute names. Deeper values are JSON text.
const MAX_ATTRIBUTE_DEPTH: usize = 6;

/// Where and how to reach the collector.
#[derive(Clone)]
pub struct OtlpSinkConfig {
    /// The collector's base URL: `https://`, or `http://` and a loopback host.
    pub endpoint: String,
    /// gRPC or HTTP/protobuf.
    pub protocol: OtlpProtocol,
    /// Sent on every request.
    pub headers: Vec<(String, String)>,
    /// Headers whose value is in a file, read again when it changes.
    pub header_files: BTreeMap<String, HeaderFile>,
    /// The headers that make an answer say how many records it stored.
    pub stored_count: Option<StoredCount>,
    /// Compress requests with gzip.
    pub gzip: bool,
    /// How long one export may take, connect included.
    pub timeout: Duration,
    /// Trust and identity for an `https://` endpoint.
    pub tls: TlsSettings,
    /// Proxy.
    pub proxy: ProxySetting,
}

impl fmt::Debug for OtlpSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<String> = self
            .headers
            .iter()
            .map(|(name, _)| format!("{name}: <redacted>"))
            .collect();
        f.debug_struct("OtlpSinkConfig")
            .field("endpoint", &shown_url(&self.endpoint))
            .field("protocol", &self.protocol)
            .field("headers", &headers)
            .field("header_files", &header_paths(&self.header_files))
            .field("stored_count", &self.stored_count)
            .field("gzip", &self.gzip)
            .field("timeout", &self.timeout)
            .field("tls", &self.tls)
            .field("proxy", &self.proxy)
            .finish()
    }
}

/// Each header's file. A prefix can hold part of a credential, so it's left out.
pub(crate) fn header_paths(files: &BTreeMap<String, HeaderFile>) -> Vec<(&str, &Path)> {
    (files.iter())
        .map(|(name, file)| (name.as_str(), file.path.as_path()))
        .collect()
}

/// An OTLP sink that cannot be built.
#[derive(Debug, thiserror::Error)]
#[error("otlp sink: {0}")]
pub struct OtlpSinkError(String);

/// The connection to an OTLP collector, and the resource it names. An OTLP sink sends its logs on
/// one, and the metrics push shares it unless `metrics.otlp` names another collector.
#[derive(Clone)]
pub struct OtlpConnection {
    /// The transport, with the endpoint, trust, proxy and headers of the collector's config.
    pub transport: Arc<OtlpTransport>,
    /// The resource attributes the sink's logs have, with those scalo adds to the logs itself, so
    /// metrics name the same host and agent.
    pub resource: BTreeMap<String, String>,
    /// Which collector it is. `localhost` with no port is another one over each protocol.
    to: (OtlpProtocol, String),
    /// Another collector has taken over, so the header files can hold its credentials.
    retired: Arc<AtomicBool>,
}

impl OtlpConnection {
    /// Stops reading the header files while metrics go anywhere else than `current`, as they can
    /// hold another collector's credentials. The values read last stay in use.
    pub(crate) fn keep_files_from(&self, current: Option<&Self>) {
        let is_other = current.is_none_or(|current| current.to != self.to);
        self.retired.store(is_other, Ordering::Release);
    }
}

impl fmt::Debug for OtlpConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpConnection")
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// Sends each batch as one OTLP logs export.
pub struct OtlpSink {
    connection: OtlpConnection,
    endpoint: String,
    host: Host,
}

impl OtlpSink {
    /// A sink for `config`, naming `host` and `agent` on the resource. The connection is made on
    /// the first batch. A gRPC sink is built inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`OtlpSinkError`] for an endpoint, header, proxy or timeout the transport rejects,
    /// a client identity others can read or change, or a trust or identity file that does not
    /// load.
    pub fn new(
        config: &OtlpSinkConfig,
        host: &Host,
        agent: &AgentInfo,
    ) -> Result<Self, OtlpSinkError> {
        Ok(Self::over(connect(config, host, agent)?, config, host))
    }

    /// A sink that connects only to `proven`'s address, keeping the endpoint's host for TLS. Each
    /// batch opens its own connection, so a new proof takes effect at once.
    ///
    /// # Errors
    ///
    /// As [`OtlpSink::new`].
    pub fn pinned(
        config: &OtlpSinkConfig,
        proven: Proven,
        host: &Host,
        agent: &AgentInfo,
    ) -> Result<Self, OtlpSinkError> {
        Ok(Self::over(
            connect_by(config, Some(proven), host, agent)?,
            config,
            host,
        ))
    }

    fn over(connection: OtlpConnection, config: &OtlpSinkConfig, host: &Host) -> Self {
        Self {
            connection,
            endpoint: shown_url(&config.endpoint),
            host: host.clone(),
        }
    }
}

/// The connection to the collector `config` names, with `host` and `agent` on its resource. A
/// gRPC connection is built inside a Tokio runtime.
///
/// # Errors
///
/// As [`OtlpSink::new`].
pub fn connect(
    config: &OtlpSinkConfig,
    host: &Host,
    agent: &AgentInfo,
) -> Result<OtlpConnection, OtlpSinkError> {
    connect_by(config, None, host, agent)
}

fn connect_by(
    config: &OtlpSinkConfig,
    proven: Option<Proven>,
    host: &Host,
    agent: &AgentInfo,
) -> Result<OtlpConnection, OtlpSinkError> {
    let settings = transport_config(config, host, agent)?;
    let retired = Arc::new(AtomicBool::new(false));
    let is_retired = Arc::clone(&retired);
    let mut builder = OtlpTransport::builder(&settings).header_reader(move |path| {
        if is_retired.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "not read, as metrics go to another collector now",
            ));
        }
        read_secret_file(path).map_err(io::Error::other)
    });
    if let Some(proven) = proven {
        builder = builder.resolver(Arc::new(proven));
    }
    let transport = builder.build().map_err(|e| OtlpSinkError(e.to_string()))?;
    let from_env = EnvResourceDetector::new().detect();
    Ok(OtlpConnection {
        transport: Arc::new(transport),
        resource: full_resource(&from_env, pod_name(), settings.resource_attributes),
        to: (settings.protocol, settings.endpoint),
        retired,
    })
}

/// The Kubernetes pod the agent runs in, as scalo names it on the logs.
fn pod_name() -> Option<String> {
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let host = || set("HOSTNAME").filter(|_| Environment::detect().is_kubernetes());
    Some(set("POD_NAME").or_else(host)?.trim().to_owned())
}

/// `own` over what scalo gives the logs' resource: `from_env`, which is
/// `OTEL_RESOURCE_ATTRIBUTES`, the `pod`, the app's environment and the host's architecture.
/// The service's name is always the agent's, as it is there.
fn full_resource(
    from_env: &Resource,
    pod: Option<String>,
    own: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut resource =
        BTreeMap::from([("host.arch".to_owned(), std::env::consts::ARCH.to_owned())]);
    resource.extend(pod.map(|pod| ("k8s.pod.name".to_owned(), pod)));
    resource.extend(
        from_env
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string())),
    );
    resource.insert(
        "deployment.environment.name".to_owned(),
        scalo::env::get_app_env(),
    );
    resource.extend(own);
    resource.insert("service.name".to_owned(), SERVICE_NAME.to_owned());
    resource
}

/// The transport settings for `config`: the connection, trust and resource, with no log mapping.
///
/// # Errors
///
/// As [`OtlpSink::new`], for the files and the TLS settings.
pub fn transport_config(
    config: &OtlpSinkConfig,
    host: &Host,
    agent: &AgentInfo,
) -> Result<OtlpConfig, OtlpSinkError> {
    let mut resource_attributes = BTreeMap::from([
        ("service.version".to_owned(), agent.version.clone()),
        ("service.instance.id".to_owned(), agent.id.clone()),
        ("host.name".to_owned(), host.name.clone()),
        ("os.type".to_owned(), os_type(&host.os).to_owned()),
    ]);
    if let Some(id) = &host.id {
        resource_attributes.insert("host.id".to_owned(), id.clone());
    }
    Ok(OtlpConfig {
        endpoint: config.endpoint.clone(),
        protocol: config.protocol,
        headers: config
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), SensitiveString::new(value.as_str())))
            .collect(),
        header_files: config.header_files.clone(),
        stored_count: config.stored_count.clone(),
        timeout_ms: u64::try_from(config.timeout.as_millis()).unwrap_or(u64::MAX),
        compression: if config.gzip {
            Compression::new(Codec::Gzip)
        } else {
            Compression::NONE
        },
        service_name: Some(SERVICE_NAME.to_owned()),
        resource_attributes,
        tls: tls_config(config)?,
        proxy: config.proxy.to_scalo(),
        ..OtlpConfig::default()
    })
}

/// The client TLS for an `https://` endpoint, and none for any other.
///
/// With no CA file, it trusts through the OS verifier, as every sink does. The client certificate
/// and its key are in one file.
fn tls_config(config: &OtlpSinkConfig) -> Result<Option<ClientTlsConfig>, OtlpSinkError> {
    let endpoint = Url::parse(&config.endpoint)
        .map_err(|e| OtlpSinkError(format!("`{}`: {e}", shown_url(&config.endpoint))))?;
    if endpoint.scheme() != "https" {
        return Ok(None);
    }
    let tls = &config.tls;
    if tls.exclusive && tls.extra_ca.is_empty() {
        return Err(OtlpSinkError(
            "`exclusive` trusts nothing without an `extra_ca` file".into(),
        ));
    }
    tls.to_scalo()
        .map(Some)
        .map_err(|e| OtlpSinkError(e.to_string()))
}

/// OpenTelemetry's `os.type` for the agent's `os`.
fn os_type(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        other => other,
    }
}

impl Sink for OtlpSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let entries: Vec<LogEntry> = batch
                .iter()
                .map(|record| log_entry(record, &self.host))
                .collect();
            let sent = self
                .connection
                .transport
                .send_batch_by(&entries, deadline)
                .await;
            let fault = self.connection.transport.link_fault();
            classify(&self.endpoint, sent, fault)
        })
    }

    fn otlp_connection(&self) -> Option<OtlpConnection> {
        Some(self.connection.clone())
    }
}

/// What the transport's answer means for the batch.
///
/// A collector that took every record is delivered. One that is busy or unreachable is a retry,
/// and one that refused records for good is a reject, which the pipeline narrows to the refused
/// records. A wrong address, credential or certificate is a hold, which says nothing about the
/// records.
fn classify(endpoint: &str, sent: SendResult, fault: Option<LinkFault>) -> Delivery {
    match sent {
        SendResult::Ok => Delivery::Delivered,
        SendResult::Backpressured => Delivery::Retry {
            after: None,
            reason: fault.map_or_else(
                || format!("{endpoint}: not taken, or no answer by the deadline"),
                |fault| format!("{endpoint}: not taken. The connection's last fault: {fault}"),
            ),
        },
        SendResult::RetryAfter(wait) => Delivery::Retry {
            after: Some(wait),
            reason: format!("{endpoint}: the collector asked for a wait"),
        },
        SendResult::Reject(error) => Delivery::Reject {
            reason: format!("{endpoint}: {error}"),
        },
        SendResult::FilteredDlq => Delivery::Reject {
            reason: format!("{endpoint}: the transport set the batch aside"),
        },
        SendResult::Fatal(error) => Delivery::Hold {
            reason: format!("{endpoint}: {error}"),
        },
    }
}

/// `record` as the transport's log entry: the message as the body, the time, the level as the
/// severity, and the record's other fields as attributes.
///
/// `own` is the host the resource names. A record from another host, such as a forwarded event,
/// carries its own `host.*` attributes.
pub(crate) fn log_entry(record: &Record, own: &Host) -> LogEntry {
    let (body, message_key) = body(&record.event);
    let names = &*NAMES;
    let mut attributes: Vec<Header> = Vec::new();
    let mut put = |name: &Arc<str>, value: &str| {
        attributes.push((Arc::clone(name), Bytes::copy_from_slice(value.as_bytes())));
    };
    if let Some(level) = severity(&record.event) {
        put(&names.severity, &level);
    }
    put(&names.uid, &record.id);
    if let Ok(collected) = record.collected.format(&Rfc3339) {
        put(&names.collected, &collected);
    }
    // A record queued before an upgrade was written by another version than the resource names.
    let version = &record.stamp.agent.version;
    if version != crate::VERSION {
        put(&names.agent_version, version);
    }
    put(&names.source_type, &record.stamp.source.kind);
    put(&names.source_name, &record.stamp.source.name);
    if let Some(sequence) = &record.sequence {
        put(&names.stream, &sequence.stream);
        put(&names.seq, &sequence.seq.to_string());
    }
    if !record.labels.tags.is_empty() {
        put(&names.tags, &record.labels.tags.join(","));
    }
    if let Some(threat) = &record.threat {
        let (technique, sub) = (&threat.technique, &threat.technique.subtechnique);
        put(&names.threat_framework, &threat.framework);
        for (name, values) in [
            (&names.technique_id, &technique.id),
            (&names.technique_name, &technique.name),
            (&names.subtechnique_id, &sub.id),
            (&names.subtechnique_name, &sub.name),
            (&names.tactic_id, &threat.tactic.id),
            (&names.tactic_name, &threat.tactic.name),
        ] {
            if !values.is_empty() {
                put(name, &values.join(","));
            }
        }
    }
    if let Some(dataset) = &record.tags.dataset {
        put(&names.product, crate::product::NAME);
        put(&names.dataset, dataset.as_str());
    }
    if let Some(detail) = &record.tags.detail {
        let [ip, mac] = [&detail.ip, &detail.mac].map(|all| Some(all.join(",")));
        for (name, value) in [
            (&names.os_version, &detail.os_version),
            (&names.arch, &detail.arch),
            (&names.ip, &ip),
            (&names.mac, &mac),
        ] {
            if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
                put(name, value);
            }
        }
    }
    if record.stamp.host != *own {
        put(&names.host_name, &record.stamp.host.name);
        if let Some(id) = &record.stamp.host.id {
            put(&names.host_id, id);
        }
        put(&names.os_type, os_type(&record.stamp.host.os));
        if let Some(via) = &record.stamp.host.via {
            put(&names.host_via, via);
        }
    }
    for (name, value) in &record.labels.fields {
        flatten(&format!("fields.{name}"), value, 0, &mut attributes);
    }
    if let Value::Object(fields) = &record.event {
        for (name, value) in fields {
            if Some(name.as_str()) != message_key {
                flatten(&format!("event.{name}"), value, 0, &mut attributes);
            }
        }
    }
    let when = record.time.unwrap_or(record.collected);
    LogEntry {
        payload: Bytes::from(body),
        key: None,
        headers: attributes,
        metadata: RecordMeta {
            timestamp_ms: i64::try_from(when.unix_timestamp_nanos() / 1_000_000).ok(),
            format: PayloadFormat::Auto,
        },
    }
}

/// The body, and the key of `event` it came from: the message, or the whole event as JSON.
fn body(event: &Value) -> (String, Option<&'static str>) {
    for key in ["message", "MESSAGE"] {
        if let Some(text) = event.get(key).and_then(Value::as_str) {
            return (text.to_owned(), Some(key));
        }
    }
    (event.to_string(), None)
}

/// The level of an event as a name OTLP's severity mapping reads: `level`, journald's syslog
/// `PRIORITY`, or a Windows event's numeric level.
///
/// `None` where an event has none, which leaves the severity unspecified. The macOS unified log's
/// `Default` and `Fault` are not names OTLP has.
fn severity(event: &Value) -> Option<String> {
    if let Some(level) = event.get("level").and_then(Value::as_str)
        && !level.is_empty()
    {
        let level = level.to_ascii_lowercase();
        return Some(match level.as_str() {
            "default" => "notice".to_owned(),
            "fault" => "crit".to_owned(),
            _ => level,
        });
    }
    let number = |value: Option<&Value>| match value? {
        Value::String(text) => text.trim().parse::<u64>().ok(),
        other => other.as_u64(),
    };
    let name = match number(event.get("PRIORITY")) {
        Some(0) => Some("emerg"),
        Some(1) => Some("alert"),
        Some(2) => Some("crit"),
        Some(3) => Some("err"),
        Some(4) => Some("warning"),
        Some(5) => Some("notice"),
        Some(6) => Some("info"),
        Some(7) => Some("debug"),
        _ => None,
    };
    name.or_else(|| match number(event.pointer("/system/level")) {
        Some(1) => Some("crit"),
        Some(2) => Some("error"),
        Some(3) => Some("warning"),
        Some(4) => Some("info"),
        Some(5) => Some("debug"),
        _ => None,
    })
    .map(str::to_owned)
}

/// `value` under `name` as attributes: an object becomes one attribute per leaf under a dotted
/// name, a string is itself, and anything else is its JSON text. Null is left out.
fn flatten(name: &str, value: &Value, depth: usize, out: &mut Vec<Header>) {
    match value {
        Value::Null => {}
        Value::String(text) => out.push((name.into(), Bytes::copy_from_slice(text.as_bytes()))),
        Value::Object(fields) if depth < MAX_ATTRIBUTE_DEPTH => {
            for (key, inner) in fields {
                flatten(&format!("{name}.{key}"), inner, depth + 1, out);
            }
        }
        other => out.push((name.into(), Bytes::from(other.to_string()))),
    }
}

/// The attribute names `log_entry` writes on most entries.
struct Names {
    severity: Arc<str>,
    uid: Arc<str>,
    collected: Arc<str>,
    agent_version: Arc<str>,
    source_type: Arc<str>,
    source_name: Arc<str>,
    stream: Arc<str>,
    seq: Arc<str>,
    tags: Arc<str>,
    threat_framework: Arc<str>,
    technique_id: Arc<str>,
    technique_name: Arc<str>,
    subtechnique_id: Arc<str>,
    subtechnique_name: Arc<str>,
    tactic_id: Arc<str>,
    tactic_name: Arc<str>,
    product: Arc<str>,
    dataset: Arc<str>,
    os_version: Arc<str>,
    arch: Arc<str>,
    ip: Arc<str>,
    mac: Arc<str>,
    host_name: Arc<str>,
    host_id: Arc<str>,
    os_type: Arc<str>,
    host_via: Arc<str>,
}

/// Built once, so an entry shares each name rather than allocating it.
static NAMES: LazyLock<Names> = LazyLock::new(|| Names {
    severity: scalo::transport::otlp::SEVERITY_HEADER.into(),
    uid: "log.record.uid".into(),
    collected: "hyperi.collected".into(),
    agent_version: "hyperi.agent.version".into(),
    source_type: "hyperi.source.type".into(),
    source_name: "hyperi.source.name".into(),
    stream: "hyperi.stream".into(),
    seq: "hyperi.seq".into(),
    tags: "hyperi.tags".into(),
    threat_framework: "threat.framework".into(),
    technique_id: "threat.technique.id".into(),
    technique_name: "threat.technique.name".into(),
    subtechnique_id: "threat.technique.subtechnique.id".into(),
    subtechnique_name: "threat.technique.subtechnique.name".into(),
    tactic_id: "threat.tactic.id".into(),
    tactic_name: "threat.tactic.name".into(),
    product: "hyperi_product".into(),
    dataset: "hyperi_dataset".into(),
    os_version: "hyperi_os_version".into(),
    arch: "hyperi_arch".into(),
    ip: "hyperi_ip".into(),
    mac: "hyperi_mac".into(),
    host_name: "host.name".into(),
    host_id: "host.id".into(),
    os_type: "os.type".into(),
    host_via: "hyperi.host.via".into(),
});

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use scalo::tls::TrustChoice;
    use scalo::transport::TransportError;
    use serde_json::json;
    use time::OffsetDateTime;

    use super::*;
    use crate::record::{Interned, Labels, Sequence, SourceInfo, tests_support};
    use crate::tags;

    fn config(endpoint: &str, protocol: OtlpProtocol) -> OtlpSinkConfig {
        OtlpSinkConfig {
            endpoint: endpoint.into(),
            protocol,
            header_files: BTreeMap::new(),
            stored_count: None,
            headers: vec![("x-api-key".into(), "key-456".into())],
            gzip: true,
            timeout: Duration::from_secs(5),
            tls: TlsSettings::default(),
            proxy: ProxySetting::Url("http://pu:pp-proxy@proxy.example:3128".into()),
        }
    }

    fn own() -> Host {
        Host {
            id: Some("machine-1".into()),
            name: "web1".into(),
            os: "macos".into(),
            via: None,
        }
    }

    fn attribute<'a>(entry: &'a LogEntry, name: &str) -> Option<&'a str> {
        entry
            .header(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    #[test]
    fn a_record_maps_onto_a_log_entry() {
        let mut record = tests_support::record("session closed");
        record.id = "abc".into();
        record.time = Some(OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap());
        record.collected = OffsetDateTime::from_unix_timestamp(1_700_000_060).unwrap();
        record.stamp = record.stamp.with(|s| {
            s.host = own();
            s.source = SourceInfo {
                kind: "file".into(),
                name: "logs".into(),
            };
        });
        record.sequence = Some(Sequence {
            stream: "file:logs:1-3".into(),
            seq: 7,
        });
        record.threat = Some(
            serde_json::from_value(json!({
                "framework": "MITRE ATT&CK",
                "technique": {
                    "id": ["T1053", "T1078"],
                    "name": ["Scheduled Task/Job", "Valid Accounts"],
                    "subtechnique": { "id": ["T1053.003"], "name": ["Cron"] },
                },
                "tactic": { "id": ["TA0002"], "name": ["Execution"] },
            }))
            .unwrap(),
        );
        record.labels = Interned::new(Labels {
            tags: vec!["site-a".into(), "soc".into()],
            fields: BTreeMap::from([("team".to_owned(), json!("data"))]),
        });
        record.tags = tags::Tags {
            dataset: tags::service("nginx", "access"),
            detail: Some(Interned::new(tags::HostDetail {
                os_version: Some("24.04".into()),
                arch: None,
                ip: vec!["192.0.2.7".into(), "2001:db8::7".into()],
                mac: Vec::new(),
            })),
        };
        record.event = json!({
            "message": "session closed",
            "level": "WARN",
            "path": "/var/log/app.log",
            "fields": { "status": 500, "ok": false, "gone": null },
        });

        let entry = log_entry(&record, &own());
        assert_eq!(entry.payload, "session closed");
        assert_eq!(entry.metadata.timestamp_ms, Some(1_700_000_000_000));
        let seen: Vec<(&str, &str)> = entry
            .headers
            .iter()
            .map(|(k, v)| (&**k, std::str::from_utf8(v).unwrap()))
            .collect();
        let mut want = [
            ("severity", "warn"),
            ("log.record.uid", "abc"),
            ("hyperi.collected", "2023-11-14T22:14:20Z"),
            ("hyperi.agent.version", "0.0.0"),
            ("hyperi.source.type", "file"),
            ("hyperi.source.name", "logs"),
            ("hyperi.stream", "file:logs:1-3"),
            ("hyperi.seq", "7"),
            ("hyperi.tags", "site-a,soc"),
            ("threat.framework", "MITRE ATT&CK"),
            ("threat.technique.id", "T1053,T1078"),
            ("threat.technique.name", "Scheduled Task/Job,Valid Accounts"),
            ("threat.technique.subtechnique.id", "T1053.003"),
            ("threat.technique.subtechnique.name", "Cron"),
            ("threat.tactic.id", "TA0002"),
            ("threat.tactic.name", "Execution"),
            ("hyperi_product", "hyperi-agent"),
            ("hyperi_dataset", "nginx.access"),
            ("hyperi_os_version", "24.04"),
            ("hyperi_ip", "192.0.2.7,2001:db8::7"),
            ("fields.team", "data"),
            ("event.fields.ok", "false"),
            ("event.fields.status", "500"),
            ("event.level", "WARN"),
            ("event.path", "/var/log/app.log"),
        ];
        let mut seen = seen;
        seen.sort_unstable();
        want.sort_unstable();
        assert_eq!(seen, want);
    }

    #[test]
    fn a_body_is_the_message_else_the_whole_event() {
        let cases = [
            (json!({ "message": "m", "x": 1 }), "m", vec!["event.x"]),
            (
                json!({ "MESSAGE": "j", "PRIORITY": "3" }),
                "j",
                vec!["event.PRIORITY"],
            ),
            (json!({ "x": 1 }), r#"{"x":1}"#, vec!["event.x"]),
            (
                json!({ "message": 5 }),
                r#"{"message":5}"#,
                vec!["event.message"],
            ),
        ];
        for (event, body, want) in cases {
            let mut record = tests_support::record("m");
            record.event = event.clone();
            let entry = log_entry(&record, &record.stamp.host.clone());
            assert_eq!(entry.payload, body, "{event}");
            let mut names: Vec<&str> = entry
                .headers
                .iter()
                .map(|(k, _)| &**k)
                .filter(|k| k.starts_with("event."))
                .collect();
            names.sort_unstable();
            assert_eq!(names, want, "{event}");
        }
    }

    #[test]
    fn a_level_comes_from_the_agent_journald_or_a_windows_event() {
        let cases = [
            (json!({ "level": "Error" }), Some("error")),
            (json!({ "level": "" }), None),
            (json!({ "level": "Default" }), Some("notice")),
            (json!({ "level": "Fault" }), Some("crit")),
            (json!({ "PRIORITY": "0" }), Some("emerg")),
            (json!({ "PRIORITY": "3" }), Some("err")),
            (json!({ "PRIORITY": 6 }), Some("info")),
            (json!({ "PRIORITY": "7" }), Some("debug")),
            (json!({ "PRIORITY": "8" }), None),
            (json!({ "PRIORITY": "loud" }), None),
            (json!({ "system": { "level": 1 } }), Some("crit")),
            (json!({ "system": { "level": 2 } }), Some("error")),
            (json!({ "system": { "level": 3 } }), Some("warning")),
            (json!({ "system": { "level": 4 } }), Some("info")),
            (json!({ "system": { "level": 5 } }), Some("debug")),
            (json!({ "system": { "level": 0 } }), None),
            (json!({ "message": "no level" }), None),
            (json!("not an object"), None),
            (json!({ "level": "warn", "PRIORITY": "3" }), Some("warn")),
        ];
        for (event, want) in cases {
            assert_eq!(severity(&event).as_deref(), want, "{event}");
        }
    }

    #[test]
    fn another_hosts_record_names_its_host_and_the_agents_own_does_not() {
        let mut record = tests_support::record("m");
        record.stamp = record.stamp.with(|s| s.host = own());
        assert_eq!(attribute(&log_entry(&record, &own()), "host.name"), None);

        record.stamp = record.stamp.with(|s| {
            s.host = Host {
                id: Some("dc1-id".into()),
                name: "dc1".into(),
                os: "windows".into(),
                via: Some("wec1".into()),
            };
        });
        let entry = log_entry(&record, &own());
        assert_eq!(attribute(&entry, "host.name"), Some("dc1"));
        assert_eq!(attribute(&entry, "host.id"), Some("dc1-id"));
        assert_eq!(attribute(&entry, "os.type"), Some("windows"));
        assert_eq!(attribute(&entry, "hyperi.host.via"), Some("wec1"));
    }

    #[test]
    fn a_time_before_the_epoch_is_not_lost_and_a_missing_one_is_the_collection_time() {
        let mut record = tests_support::record("m");
        record.collected = OffsetDateTime::from_unix_timestamp(10).unwrap();
        assert_eq!(
            log_entry(&record, &record.stamp.host.clone())
                .metadata
                .timestamp_ms,
            Some(10_000)
        );
        // The resource has this version already.
        record.stamp = record
            .stamp
            .with(|s| s.agent.version = crate::VERSION.into());
        let entry = log_entry(&record, &own());
        assert_eq!(attribute(&entry, "hyperi.agent.version"), None);
        record.time = Some(OffsetDateTime::from_unix_timestamp(-5).unwrap());
        assert_eq!(
            log_entry(&record, &record.stamp.host.clone())
                .metadata
                .timestamp_ms,
            Some(-5_000)
        );
    }

    #[test]
    fn nesting_past_the_depth_limit_is_json_text() {
        let mut event = json!({ "leaf": "v" });
        for _ in 0..8 {
            event = json!({ "n": event });
        }
        let mut out = Vec::new();
        flatten("event", &event, 0, &mut out);
        let [(name, value)] = out.as_slice() else {
            panic!("one attribute expected: {out:?}");
        };
        assert_eq!(&**name, "event.n.n.n.n.n.n");
        assert_eq!(
            std::str::from_utf8(value).unwrap(),
            r#"{"n":{"n":{"leaf":"v"}}}"#
        );
    }

    #[test]
    fn the_transports_answers_map_to_deliveries() {
        let wait = Duration::from_secs(7);
        let cases = [
            (SendResult::Ok, "delivered"),
            (SendResult::Backpressured, "retry"),
            (SendResult::RetryAfter(wait), "retry"),
            (
                SendResult::Reject(TransportError::Send("2 of 5 rejected".into())),
                "reject",
            ),
            (SendResult::FilteredDlq, "reject"),
            (
                SendResult::Fatal(TransportError::Config("401".into())),
                "hold",
            ),
        ];
        for (sent, want) in cases {
            let label = format!("{sent:?}");
            let got = match classify("https://c.example", sent, None) {
                Delivery::Delivered => "delivered",
                Delivery::Retry { after, .. } => {
                    assert_eq!(after.is_some(), label.starts_with("RetryAfter"), "{label}");
                    "retry"
                }
                Delivery::Reject { reason } => {
                    assert!(reason.starts_with("https://c.example: "), "{reason}");
                    "reject"
                }
                Delivery::Hold { .. } => "hold",
                Delivery::Unconfirmed { .. } => "unconfirmed",
            };
            assert_eq!(got, want, "{label}");
        }
    }

    #[test]
    fn the_resource_names_the_agent_and_its_host() {
        let agent = AgentInfo {
            version: "1.2.3".into(),
            id: "agent-9".into(),
        };
        let built = transport_config(
            &config("http://127.0.0.1:4318", OtlpProtocol::Http),
            &own(),
            &agent,
        )
        .unwrap();
        assert_eq!(built.service_name.as_deref(), Some("hyperi-agent"));
        // scalo adds `deployment.environment.name` to the logs and metrics resources itself.
        let attributes: Vec<(&str, &str)> = built
            .resource_attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            attributes,
            [
                ("host.id", "machine-1"),
                ("host.name", "web1"),
                ("os.type", "darwin"),
                ("service.instance.id", "agent-9"),
                ("service.version", "1.2.3"),
            ]
        );
        assert!(built.tls.is_none(), "plain http takes no TLS settings");
        assert_eq!(built.compression, Compression::new(Codec::Gzip));
    }

    #[test]
    fn metrics_have_the_resource_the_logs_have() {
        use opentelemetry::KeyValue;
        let own = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            (pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())))
            .collect()
        };
        let from_env = Resource::builder_empty()
            .with_attributes([
                KeyValue::new("team", "data"),
                KeyValue::new("host.name", "pinned"),
                KeyValue::new("host.arch", "z80"),
                KeyValue::new("service.name", "shop"),
            ])
            .build();
        let got = full_resource(
            &from_env,
            Some("agent-7".into()),
            own(&[("host.name", "web1")]),
        );
        let env = scalo::env::get_app_env();
        let want = [
            ("deployment.environment.name", env.as_str()),
            ("host.arch", "z80"),
            ("host.name", "web1"),
            ("k8s.pod.name", "agent-7"),
            ("service.name", SERVICE_NAME),
            ("team", "data"),
        ];
        assert_eq!(got, own(&want));
        let got = full_resource(&Resource::builder_empty().build(), None, BTreeMap::new());
        assert_eq!(got["host.arch"], std::env::consts::ARCH);
    }

    #[test]
    fn secrets_never_reach_debug_output() {
        let mut config = config("https://u:hunter2@c.example:4317", OtlpProtocol::Grpc);
        let file = HeaderFile {
            path: "/etc/token".into(),
            prefix: "part-789".into(),
        };
        config.header_files.insert("x-file".into(), file);
        let shown = format!("{config:?}");
        for fake in ["hunter2", "key-456", "pp-proxy", "part-789"] {
            assert!(!shown.contains(fake), "{fake} in {shown}");
        }
        assert!(shown.contains("x-api-key"), "{shown}");
    }

    #[test]
    fn tls_settings_map_onto_the_transports_trust() {
        let dir = tempfile::tempdir().unwrap();
        let pem = |name: &str| -> PathBuf {
            let path = dir.path().join(name);
            std::fs::write(&path, "x").unwrap();
            path
        };
        let (ca, other) = (pem("ca.pem"), pem("other.pem"));
        let tls = |extra_ca: Vec<&Path>, exclusive: bool| TlsSettings {
            extra_ca: extra_ca.into_iter().map(Path::to_path_buf).collect(),
            exclusive,
            client_identity: None,
            ..TlsSettings::default()
        };
        let trust = |protocol, tls: TlsSettings| {
            let mut c = config("https://c.example:4317", protocol);
            c.tls = tls;
            tls_config(&c).map(|t| t.map(|t| (t.trust, t.ca_paths.len())))
        };
        let got =
            |r: Result<Option<(TrustChoice, usize)>, OtlpSinkError>| r.map_err(|e| e.to_string());
        assert_eq!(
            got(trust(OtlpProtocol::Grpc, tls(vec![], false))),
            Ok(Some((TrustChoice::Platform, 0)))
        );
        assert_eq!(
            got(trust(OtlpProtocol::Http, tls(vec![], false))),
            Ok(Some((TrustChoice::Platform, 0)))
        );
        assert_eq!(
            got(trust(OtlpProtocol::Grpc, tls(vec![&ca, &other], false))),
            Ok(Some((TrustChoice::Platform, 2)))
        );
        assert_eq!(
            got(trust(OtlpProtocol::Http, tls(vec![&ca], true))),
            Ok(Some((TrustChoice::Bundle, 1)))
        );
        for (settings, text) in [
            (tls(vec![], true), "trusts nothing"),
            (tls(vec![Path::new("/no/such/ca.pem")], false), "ca.pem"),
        ] {
            let error = trust(OtlpProtocol::Grpc, settings).unwrap_err().to_string();
            assert!(error.contains(text), "{error}");
        }
        let mut c = config("http://127.0.0.1:4317", OtlpProtocol::Grpc);
        c.tls = tls(vec![&ca], false);
        assert!(tls_config(&c).unwrap().is_none(), "no TLS over plain http");
    }
}
