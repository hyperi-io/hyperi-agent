// Project:   hyperi-agent
// File:      crates/agent-core/src/heartbeat.rs
// Purpose:   A source that reports the agent's own health on a fixed interval
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A source that reports the agent's own health on a fixed interval.
//!
//! Heartbeats are not replayed after a restart: each one describes the moment it was sent.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::cert_health::{CertWatch, ClockWatch};
use crate::cursor::{Cursor, StreamId};
use crate::pipeline::PipelineStats;
use crate::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use crate::sink::Sink;
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// This install's own id, set once at start, in the start record and every heartbeat. It
/// tells apart hosts that share a machine id, such as VMs cloned from one image.
pub static INSTANCE: OnceLock<String> = OnceLock::new();

const STREAM: &str = "agent:heartbeat";

/// Reads one field each time a heartbeat is built.
type Reader = Arc<dyn Fn() -> Option<serde_json::Value> + Send + Sync>;

/// Sends a heartbeat record every `interval`.
#[derive(Clone)]
pub struct HeartbeatSource {
    interval: Duration,
    stats: Arc<PipelineStats>,
    host: Host,
    agent: AgentInfo,
    started: Instant,
    audit: Option<Reader>,
    collection: Option<Reader>,
    cert: Option<Arc<CertWatch>>,
    clock_steps: Arc<AtomicU64>,
    sink: Option<Arc<dyn Sink>>,
}

impl HeartbeatSource {
    /// A heartbeat for the pipeline that owns `stats`.
    #[must_use]
    pub fn new(
        interval: Duration,
        stats: Arc<PipelineStats>,
        host: Host,
        agent: AgentInfo,
    ) -> Self {
        Self {
            interval,
            stats,
            host,
            agent,
            started: Instant::now(),
            audit: None,
            collection: None,
            cert: None,
            clock_steps: Arc::new(AtomicU64::new(0)),
            sink: None,
        }
    }

    /// Adds the host's audit settings to each heartbeat as `audit`, when `read` has them.
    #[must_use]
    pub fn with_audit(
        mut self,
        read: impl Fn() -> Option<serde_json::Value> + Send + Sync + 'static,
    ) -> Self {
        self.audit = Some(Arc::new(read));
        self
    }

    /// Adds the collection level and the load budget to each heartbeat as `collection`.
    #[must_use]
    pub fn with_collection(
        mut self,
        read: impl Fn() -> Option<serde_json::Value> + Send + Sync + 'static,
    ) -> Self {
        self.collection = Some(Arc::new(read));
        self
    }

    /// Reports the client certificate's `not_after` and days left in each heartbeat, and logs
    /// as it runs out.
    #[must_use]
    pub fn with_cert_watch(mut self, cert: Arc<CertWatch>) -> Self {
        self.cert = Some(cert);
        self
    }

    fn add_health(&self, event: &mut serde_json::Value, now: OffsetDateTime) {
        event["clock_steps"] = self.clock_steps.load(Ordering::Relaxed).into();
        if let Some(cert) = self.cert.as_ref().and_then(|c| c.fields(now)) {
            event["client_cert"] = cert;
        }
    }

    /// Logs a wall-clock step since the last beat and counts it, and checks the certificate.
    fn check_health(&self, clock: &mut ClockWatch) {
        let now = OffsetDateTime::now_utc();
        if let Some(step) = clock.look(Instant::now(), now) {
            self.clock_steps.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                step_secs = step.whole_seconds(),
                "the wall clock stepped by more than 5 minutes since the last heartbeat"
            );
        }
        if let Some(cert) = &self.cert {
            cert.report_daily(now);
        }
    }

    /// Also reports `sink`'s state, under `sink`.
    #[must_use]
    pub fn reporting(mut self, sink: Arc<dyn Sink>) -> Self {
        self.sink = Some(sink);
        self
    }

    fn record(&self, sequence: u64) -> Record {
        let now = OffsetDateTime::now_utc();
        let mut event = serde_json::json!({
            "message": "heartbeat",
            "uptime_secs": self.started.elapsed().as_secs(),
            "version": self.agent.version,
        });
        if let (Some(fields), Some(instance)) = (event.as_object_mut(), INSTANCE.get()) {
            fields.insert("instance".into(), instance.as_str().into());
        }
        if let (Some(fields), Ok(serde_json::Value::Object(counts))) = (
            event.as_object_mut(),
            serde_json::to_value(self.stats.snapshot()),
        ) {
            fields.extend(counts);
        }
        self.add_health(&mut event, now);
        if let (Some(fields), Some(audit)) = (
            event.as_object_mut(),
            self.audit.as_ref().and_then(|read| read()),
        ) {
            fields.insert("audit".into(), audit);
        }
        if let (Some(fields), Some(collection)) = (
            event.as_object_mut(),
            self.collection.as_ref().and_then(|read| read()),
        ) {
            fields.insert("collection".into(), collection);
        }
        if let (Some(fields), Some(state)) = (
            event.as_object_mut(),
            self.sink.as_ref().and_then(|s| s.state()),
        ) {
            fields.insert("sink".into(), state);
        }
        let nanos = now.unix_timestamp_nanos().to_le_bytes();
        Record {
            id: derive_id(&[
                self.host.name.as_bytes(),
                STREAM.as_bytes(),
                &nanos,
                &sequence.to_le_bytes(),
            ]),
            time: Some(now),
            collected: now,
            host: self.host.clone(),
            agent: self.agent.clone(),
            source: SourceInfo {
                kind: "agent".into(),
                name: "heartbeat".into(),
            },
            labels: Labels::default(),
            sequence: None,
            event,
        }
    }
}

impl Source for HeartbeatSource {
    fn name(&self) -> &'static str {
        "heartbeat"
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == STREAM
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(me.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut sequence: u64 = 0;
            let mut clock = ClockWatch::new();
            loop {
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    _ = ticker.tick() => {}
                }
                me.check_health(&mut clock);
                sequence += 1;
                let envelope = Envelope {
                    stream: StreamId(STREAM.into()),
                    record: Some(me.record(sequence)),
                    cursor: Cursor(Bytes::copy_from_slice(&sequence.to_le_bytes())),
                    start_no: ctx.start_no,
                };
                if ctx.out.send(envelope).await.is_err() {
                    return Ok(());
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;

    fn source(stats: Arc<PipelineStats>) -> HeartbeatSource {
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "9.9.9".into(),
            id: "a".into(),
        };
        HeartbeatSource::new(Duration::from_secs(60), stats, host, agent)
    }

    #[test]
    fn a_heartbeat_carries_the_counts_and_the_version() {
        let stats = Arc::new(PipelineStats::default());
        stats.delivered.store(42, Ordering::Relaxed);
        stats.rejected.store(2, Ordering::Relaxed);
        let beat = source(stats).record(1);
        assert_eq!(beat.source.kind, "agent");
        assert_eq!(beat.event["delivered"], 42);
        assert_eq!(beat.event["rejected"], 2);
        assert_eq!(beat.event["restarts"], 0);
        assert_eq!(beat.event["memory_pauses"], 0);
        assert_eq!(beat.event["memory_paused"], false);
        assert_eq!(beat.event["version"], "9.9.9");
        assert_eq!(beat.event["clock_steps"], 0);
        assert!(beat.event.get("client_cert").is_none());
        assert!(beat.event.get("audit").is_none());
    }

    #[test]
    fn a_heartbeat_carries_audit_only_when_the_host_reports_it() {
        let reported = serde_json::json!({"command_line": false, "script_blocks": true});
        let with = {
            let reported = reported.clone();
            source(Arc::default()).with_audit(move || Some(reported.clone()))
        };
        assert_eq!(with.record(1).event["audit"], reported);
        let without = source(Arc::default()).with_audit(|| None);
        assert!(without.record(1).event.get("audit").is_none());
    }
}
