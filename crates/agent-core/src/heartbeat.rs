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

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::cert_health::{CertWatch, ClockWatch};
use crate::cursor::{Cursor, StreamId};
use crate::hashes::Hashes;
use crate::pipeline::PipelineStats;
use crate::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use crate::sink::{Delivery, Sink};
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// This install's own id, set once at start, in the start record and every heartbeat. It
/// tells apart hosts that share a machine id, such as VMs cloned from one image.
pub static INSTANCE: OnceLock<String> = OnceLock::new();

const STREAM: &str = "agent:heartbeat";
/// How long a heartbeat sent past a hold has to arrive.
const PAST_HOLD_LIMIT: Duration = Duration::from_secs(10);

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
    latest_version_file: Option<PathBuf>,
    hashes: Hashes,
}

/// Longest version string reported, so a damaged file cannot fill a heartbeat.
const MAX_VERSION_LEN: usize = 64;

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
            latest_version_file: None,
            hashes: Hashes::default(),
        }
    }

    /// Adds the config's and the binary's hashes to each heartbeat.
    #[must_use]
    pub fn with_hashes(mut self, hashes: Hashes) -> Self {
        self.hashes = hashes;
        self
    }

    /// Counts uptime from `started`, so a pipeline restarted in place keeps the process's.
    #[must_use]
    pub const fn since(mut self, started: Instant) -> Self {
        self.started = started;
        self
    }

    /// Reports the newest release the update task has seen, as `latest_version`. `file` holds
    /// the version on its first line. A missing or unreadable file leaves the field out.
    #[must_use]
    pub fn latest_version_file(mut self, file: PathBuf) -> Self {
        self.latest_version_file = Some(file);
        self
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

    /// Adds each running source's counts, up to `REPORTED_SOURCES` of them, and the bytes held
    /// in deleted files. `sources_omitted` says how many the list leaves out.
    fn add_sources(&self, event: &mut serde_json::Value) {
        let sources = &self.stats.sources;
        let report = sources.report();
        event["held_deleted_bytes"] = sources.held_deleted_bytes().into();
        event["sources"] = serde_json::to_value(&report.sources).unwrap_or_default();
        event["sources_omitted"] = report.omitted.into();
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

    /// Sends `record` past a hold the sink keeps on bulk records. True once it is delivered.
    async fn sent_past_hold(&self, record: &Record) -> bool {
        let deadline = Instant::now() + PAST_HOLD_LIMIT;
        let Some(sending) = self
            .sink
            .as_ref()
            .and_then(|s| s.deliver_past_hold(std::slice::from_ref(record), deadline))
        else {
            return false;
        };
        matches!(
            tokio::time::timeout_at(deadline, sending).await,
            Ok(Delivery::Delivered)
        )
    }

    fn record(&self, sequence: u64, latest_version: Option<String>) -> Record {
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
        if let Some(fields) = event.as_object_mut() {
            fields.insert(
                "last_delivered".into(),
                self.stats
                    .last_delivered()
                    .and_then(|at| at.format(&Rfc3339).ok())
                    .into(),
            );
            let waiting = self.stats.oldest_unread().map_or(0, |at| {
                u64::try_from((now - at).whole_seconds()).unwrap_or(0)
            });
            fields.insert("oldest_unread_age_secs".into(), waiting.into());
            if let Some(latest) = latest_version {
                fields.insert("latest_version".into(), latest.into());
            }
        }
        self.add_health(&mut event, now);
        self.add_sources(&mut event);
        self.hashes.add_to(&mut event);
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
                crate::record::id_scope(&self.host).as_bytes(),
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

    /// What the latest-version file holds now.
    async fn latest_version(&self) -> Option<String> {
        let text = tokio::fs::read_to_string(self.latest_version_file.as_ref()?)
            .await
            .ok()?;
        version_line(&text)
    }
}

/// The first line of `text`, when it looks like a version.
fn version_line(text: &str) -> Option<String> {
    let version = text.lines().next()?.trim();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+');
    (!version.is_empty() && version.len() <= MAX_VERSION_LEN && version.chars().all(plain))
        .then(|| version.to_owned())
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
            let mut due = false;
            loop {
                if !due {
                    tokio::select! {
                        () = ctx.shutdown.cancelled() => return Ok(()),
                        _ = ticker.tick() => {}
                    }
                }
                due = false;
                me.check_health(&mut clock);
                sequence += 1;
                let latest = me.latest_version().await;
                let record = me.record(sequence, latest);
                if me.sent_past_hold(&record).await {
                    continue;
                }
                let envelope = Envelope {
                    stream: StreamId(STREAM.into()),
                    record: Some(record),
                    cursor: Cursor(Bytes::copy_from_slice(&sequence.to_le_bytes())),
                    start_no: ctx.start_no,
                };
                // A beat still waiting for room at the next tick is replaced by a fresh one,
                // which can go past a hold that began meanwhile.
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    permit = ctx.out.reserve() => match permit {
                        Ok(permit) => permit.send(envelope),
                        Err(_) => return Ok(()),
                    },
                    _ = ticker.tick() => due = true,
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
        let beat = source(stats).record(1, None);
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
        assert_eq!(
            beat.event["last_delivered"],
            serde_json::Value::Null,
            "reported as null before the first delivery"
        );
        assert_eq!(beat.event["oldest_unread_age_secs"], 0);
        assert!(
            beat.event.get("latest_version").is_none(),
            "no version file, no field"
        );
    }

    #[test]
    fn a_heartbeat_lists_the_running_sources_and_what_it_leaves_out() {
        let stats = Arc::new(PipelineStats::default());
        assert_eq!(
            source(Arc::clone(&stats)).record(1, None).event["sources"],
            serde_json::json!([]),
            "no source has started"
        );
        let logs = stats.sources.source("logs");
        for _ in 0..3 {
            logs.note_read();
        }
        logs.note_dropped();
        logs.note_error("cannot open file: denied: /x.log");
        logs.set_held_deleted_bytes(4096);
        stats.sources.source("quiet");
        let beat = source(Arc::clone(&stats)).record(1, None);
        assert_eq!(beat.event["held_deleted_bytes"], 4096);
        assert_eq!(beat.event["sources_omitted"], 0);
        assert_eq!(
            beat.event["sources"],
            serde_json::json!([
                {"name": "logs", "read": 3, "dropped": 1, "errors": 1, "gaps": 0, "depth": 0,
                 "last_error": "cannot open file: denied: /x.log"},
                {"name": "quiet", "read": 0, "dropped": 0, "errors": 0, "gaps": 0, "depth": 0},
            ])
        );

        for n in 0..crate::source_stats::REPORTED_SOURCES {
            stats.sources.source(&format!("more-{n}"));
        }
        let beat = source(stats).record(2, None);
        let listed = beat.event["sources"].as_array().map(Vec::len);
        assert_eq!(listed, Some(crate::source_stats::REPORTED_SOURCES));
        assert_eq!(beat.event["sources_omitted"], 2);
    }

    #[test]
    fn a_heartbeat_has_the_hashes_it_was_given() {
        let plain = source(Arc::default()).record(1, None);
        assert!(plain.event.get("config_hash").is_none());
        assert!(plain.event.get("binary_hash").is_none());
        for (config, binary) in [(Some("c1"), Some("b1")), (Some("c2"), None), (None, None)] {
            let hashes = Hashes::new(config.map(Into::into), binary.map(Into::into));
            let beat = source(Arc::default()).with_hashes(hashes).record(1, None);
            assert_eq!(
                beat.event.get("config_hash"),
                config.map(Into::into).as_ref()
            );
            assert_eq!(
                beat.event.get("binary_hash"),
                binary.map(Into::into).as_ref()
            );
        }
    }

    #[test]
    fn a_heartbeat_says_when_the_last_batch_was_stored() {
        let stats = Arc::new(PipelineStats::default());
        stats.record_delivery(5);
        let beat = source(stats).record(1, None);
        let at = beat.event["last_delivered"].as_str().expect("a timestamp");
        let stored = OffsetDateTime::parse(at, &Rfc3339).expect("RFC 3339");
        assert!(
            (OffsetDateTime::now_utc() - stored).whole_seconds() < 5,
            "{at}"
        );
        assert_eq!(beat.event["delivered"], 5);
    }

    #[test]
    fn the_latest_version_is_the_first_line_of_the_file_when_it_looks_like_a_version() {
        let longest = "9".repeat(MAX_VERSION_LEN);
        let too_long = "9".repeat(MAX_VERSION_LEN + 1);
        for (text, want) in [
            ("1.4.2\n", Some("1.4.2")),
            (
                "  2.0.0-rc.1+build5  \nignored\n",
                Some("2.0.0-rc.1+build5"),
            ),
            ("", None),
            ("\n1.0.0\n", None),
            ("1.0.0 and more", None),
            ("<script>alert(1)</script>", None),
            (too_long.as_str(), None),
            (longest.as_str(), Some(longest.as_str())),
        ] {
            assert_eq!(version_line(text).as_deref(), want, "{text:?}");
        }
    }

    #[tokio::test]
    async fn the_heartbeat_reads_the_latest_version_from_its_file_each_time() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("latest-version");
        let beat = source(Arc::default()).latest_version_file(file.clone());
        assert_eq!(beat.latest_version().await, None, "no file yet");
        std::fs::write(&file, "1.1.0\n").unwrap();
        let latest = beat.latest_version().await;
        assert_eq!(latest.as_deref(), Some("1.1.0"));
        assert_eq!(beat.record(1, latest).event["latest_version"], "1.1.0");
        std::fs::write(&file, "1.2.0\n").unwrap();
        assert_eq!(beat.latest_version().await.as_deref(), Some("1.2.0"));
    }

    #[test]
    fn a_heartbeat_carries_audit_only_when_the_host_reports_it() {
        let reported = serde_json::json!({"command_line": false, "script_blocks": true});
        let with = {
            let reported = reported.clone();
            source(Arc::default()).with_audit(move || Some(reported.clone()))
        };
        assert_eq!(with.record(1, None).event["audit"], reported);
        let without = source(Arc::default()).with_audit(|| None);
        assert!(without.record(1, None).event.get("audit").is_none());
    }

    /// A sink holding bulk records, which takes beats past the hold while `holding`.
    #[derive(Default)]
    struct Held {
        holding: std::sync::atomic::AtomicBool,
        past: std::sync::atomic::AtomicUsize,
    }

    impl Sink for Held {
        fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> crate::sink::DeliveryFuture<'a> {
            Box::pin(async { Delivery::Delivered })
        }

        fn deliver_past_hold<'a>(
            &'a self,
            _: &'a [Record],
            _: Instant,
        ) -> Option<crate::sink::DeliveryFuture<'a>> {
            self.holding.load(Ordering::SeqCst).then(|| {
                self.past.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Delivery::Delivered }) as crate::sink::DeliveryFuture<'a>
            })
        }
    }

    #[tokio::test]
    async fn beats_go_past_a_hold_even_when_the_pipeline_is_full() {
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "1".into(),
            id: "a".into(),
        };
        let sink = Arc::new(Held::default());
        let stats = Arc::new(PipelineStats::default());
        let beat = HeartbeatSource::new(Duration::from_millis(20), stats, host, agent)
            .reporting(Arc::clone(&sink) as Arc<dyn Sink>);
        let (out, mut rx) = tokio::sync::mpsc::channel(1);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let ctx = SourceCtx {
            cursors: crate::cursor::Cursors::new(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::default(),
        };
        let task = beat.spawn(ctx);
        // The first beat fills the channel and the next waits for room.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.holding.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        shutdown.cancel();
        let _ = task.await;
        assert!(
            sink.past.load(Ordering::SeqCst) >= 3,
            "beats stopped behind the full channel"
        );
        assert!(rx.try_recv().is_ok(), "the first beat took the pipeline");
    }
}
