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

use crate::cert_health::{CertWatch, ClockWatch, monotonic_with_sleep};
use crate::cursor::{Cursor, StreamId};
use crate::filter::RecordFilter;
use crate::hashes::Hashes;
use crate::pipeline::{PipelineConfig, PipelineStats};
use crate::record::{AgentInfo, Host, Interned, Labels, Record, SourceInfo, Stamp, derive_id};
use crate::sink::{Delivery, Sink};
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::tags::{self, Tagging};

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
    stamp: Interned<Stamp>,
    started: Instant,
    audit: Option<Reader>,
    collection: Option<Reader>,
    /// `noise_filter` and its exceptions, as the config has them.
    noise: (bool, Vec<String>),
    cert: Option<Arc<CertWatch>>,
    clock_steps: Arc<AtomicU64>,
    sink: Option<Arc<dyn Sink>>,
    labels: Interned<Labels>,
    tagging: Tagging,
    sink_filter: Option<Arc<RecordFilter>>,
    update_status_file: Option<PathBuf>,
    hashes: Hashes,
}

/// Longest version string reported, so a damaged file cannot fill a heartbeat.
const MAX_VERSION_LEN: usize = 64;

/// Largest update status file read. The update task writes about 200 bytes.
const MAX_STATUS_BYTES: u64 = 4096;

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
            stamp: Interned::new(Stamp {
                host,
                agent,
                source: SourceInfo {
                    kind: "agent".into(),
                    name: "heartbeat".into(),
                },
            }),
            started: Instant::now(),
            audit: None,
            collection: None,
            noise: (true, Vec::new()),
            cert: None,
            clock_steps: Arc::new(AtomicU64::new(0)),
            sink: None,
            labels: Interned::default(),
            tagging: Tagging::default(),
            sink_filter: None,
            update_status_file: None,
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

    /// Reports what the update task last found, as `update`, from the JSON it writes to
    /// `file`. A missing, unreadable or malformed file leaves the field out.
    #[must_use]
    pub fn update_status_file(mut self, file: PathBuf) -> Self {
        self.update_status_file = Some(file);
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

    /// Names what the config leaves out of the noise filter in each heartbeat.
    #[must_use]
    pub fn with_noise_filter(mut self, on: bool, except: Vec<String>) -> Self {
        self.noise = (on, except);
        self
    }

    /// Reports `not_after` and the days left of the client certificate that ends first.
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
        // The rules are built in, so the agent's version is theirs.
        event["rules"] = serde_json::json!({
            "version": crate::VERSION,
            "noise_filter": self.noise.0,
            "noise_filter_except": self.noise.1,
            "noise_drops": sources.noise_drops(),
        });
    }

    fn add_health(&self, event: &mut serde_json::Value, now: OffsetDateTime) {
        event["clock_steps"] = self.clock_steps.load(Ordering::Relaxed).into();
        if let Some(cert) = self.cert.as_ref().and_then(|c| c.fields(now)) {
            event["client_cert"] = cert;
        }
    }

    /// Logs a system clock step since the last beat and counts it.
    fn check_health(&self, clock: &mut ClockWatch) {
        let now = OffsetDateTime::now_utc();
        if let Some(step) = clock.look(monotonic_with_sleep(), now) {
            self.clock_steps.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                step_secs = step.whole_seconds(),
                "the system clock stepped by more than 5 minutes since the last heartbeat"
            );
        }
    }

    /// Also reports `sink`'s state, under `sink`.
    #[must_use]
    pub fn reporting(mut self, sink: Arc<dyn Sink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Labels, tags and filters a beat sent past a hold as the pipeline of `config` does every
    /// other record.
    #[must_use]
    pub fn with_sink_rules(mut self, config: &PipelineConfig) -> Self {
        self.labels = config.labels;
        self.tagging = config.tagging.clone();
        self.sink_filter.clone_from(&config.sink_filter);
        self
    }

    /// Sends `record` past a hold the sink keeps on bulk records. True once it is delivered, or
    /// dropped by the sink's rules.
    async fn sent_past_hold(&self, record: &Record) -> bool {
        let deadline = Instant::now() + PAST_HOLD_LIMIT;
        let Some(sink) = &self.sink else {
            return false;
        };
        // Asked first, as a beat that takes the pipeline meets the rules there.
        if sink.deliver_past_hold(&[], deadline).is_none() {
            return false;
        }
        let mut record = record.clone();
        record.labels = self.labels;
        record.tags = self.tagging.of(record.tags);
        if let Some(filter) = &self.sink_filter
            && !filter.apply(&mut record)
        {
            return true;
        }
        let Some(sending) = sink.deliver_past_hold(std::slice::from_ref(&record), deadline) else {
            return false;
        };
        matches!(
            tokio::time::timeout_at(deadline, sending).await,
            Ok(Delivery::Delivered)
        )
    }

    fn record(&self, sequence: u64, update: Option<serde_json::Value>) -> Record {
        let now = OffsetDateTime::now_utc();
        let mut event = serde_json::json!({
            "message": "heartbeat",
            "uptime_secs": self.started.elapsed().as_secs(),
            "version": self.stamp.agent.version,
            "product": crate::product::product(),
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
            let waiting = self
                .stats
                .oldest_unread()
                .map_or_default(|at| u64::try_from((now - at).whole_seconds()).unwrap_or(0));
            fields.insert("oldest_unread_age_secs".into(), waiting.into());
            fields.insert("scrub".into(), self.stats.scrub.summary());
            if let Some(update) = update {
                fields.insert("update".into(), update);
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
                crate::record::id_scope(&self.stamp.host).as_bytes(),
                STREAM.as_bytes(),
                &nanos,
                &sequence.to_le_bytes(),
            ]),
            time: Some(now),
            collected: now,
            stamp: self.stamp,
            labels: Interned::default(),
            tags: tags::sources().agent_status.into(),
            sequence: None,
            threat: None,
            event,
        }
    }

    /// What the update status file holds now.
    async fn update_status(&self) -> Option<serde_json::Value> {
        use tokio::io::AsyncReadExt;
        let file = tokio::fs::File::open(self.update_status_file.as_ref()?)
            .await
            .ok()?;
        let mut text = String::new();
        file.take(MAX_STATUS_BYTES + 1)
            .read_to_string(&mut text)
            .await
            .ok()?;
        (text.len() as u64 <= MAX_STATUS_BYTES)
            .then(|| update_fields(&text))
            .flatten()
    }
}

/// The update task's status fields the heartbeat passes on, each checked, or `None` when the
/// text isn't a status with a known `state`.
fn update_fields(text: &str) -> Option<serde_json::Value> {
    use serde_json::Value;
    let Value::Object(read) = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?
    else {
        return None;
    };
    let state = read
        .get("state")?
        .as_str()
        .filter(|s| matches!(*s, "current" | "waiting" | "held" | "rolled_back"))?;
    let mut update = serde_json::Map::new();
    update.insert("state".into(), state.into());
    for key in ["latest", "minimum_safe", "rolled_back_from"] {
        if let Some(version) = read.get(key).and_then(Value::as_str).and_then(version_line) {
            update.insert(key.into(), version.into());
        }
    }
    if let Some(below) = read.get("below_minimum_safe").and_then(Value::as_bool) {
        update.insert("below_minimum_safe".into(), below.into());
    }
    if let Some(checked) = read
        .get("checked")
        .and_then(Value::as_str)
        .filter(|t| OffsetDateTime::parse(t, &Rfc3339).is_ok())
    {
        update.insert("checked".into(), checked.into());
    }
    Some(Value::Object(update))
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
                let update = me.update_status().await;
                let record = me.record(sequence, update);
                let past_hold = tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    sent = me.sent_past_hold(&record) => sent,
                };
                if past_hold {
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
        let beat = source(Arc::clone(&stats)).record(1, None);
        assert_eq!(&*beat.stamp.source.kind, "agent");
        assert_eq!(beat.event["delivered"], 42);
        assert_eq!(beat.event["rejected"], 2);
        assert_eq!(beat.event["restarts"], 0);
        assert_eq!(beat.event["memory_pauses"], 0);
        assert_eq!(beat.event["memory_paused"], false);
        assert_eq!(beat.event["version"], "9.9.9");
        assert_eq!(beat.event["product"], crate::product::product());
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
            beat.event.get("update").is_none(),
            "no status file, no field"
        );
        assert!(beat.event.get("spool").is_none(), "no spool, no field");
        let scrub = |redacted: u64, allowlisted: u64| {
            serde_json::json!({ "records_changed": 0, "redacted": redacted, "observed": 0,
                "allowlisted_value": allowlisted, "low_entropy": 0, "excepted_field": 0, "log_fp": 0,
                "malformed": 0, "skipped_rules": 0 })
        };
        assert_eq!(beat.event["scrub"], scrub(0, 0));

        stats.note_spool(Some(scalo::tiered_sink::SpoolState {
            entries: 7,
            bytes: 4096,
            oldest_age: Some(std::time::Duration::from_secs(90)),
        }));
        stats.scrub.note("github-pat", "secret", "redacted", 2);
        stats.scrub.note("email", "pii", "redacted", 1);
        stats
            .scrub
            .note("github-pat", "secret", "allowlisted_value", 1);
        let beat = source(stats).record(2, None);
        assert_eq!(
            beat.event["spool"],
            serde_json::json!({ "available": true, "records": 7, "bytes": 4096, "oldest_age_secs": 90 })
        );
        let oldest = beat.event["oldest_unread_age_secs"].as_u64().unwrap();
        assert!(
            (90..180).contains(&oldest),
            "queued records wait too: {oldest}"
        );
        assert_eq!(beat.event["scrub"], scrub(3, 1), "totals by kind");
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
        logs.set_noise_drops(vec!["one-drop".to_owned()]);
        stats.sources.source("quiet");
        let beat = source(Arc::clone(&stats))
            .with_noise_filter(true, vec!["another".to_owned()])
            .record(1, None);
        assert_eq!(
            beat.event["rules"],
            serde_json::json!({
                "version": crate::VERSION,
                "noise_filter": true,
                "noise_filter_except": ["another"],
                "noise_drops": ["one-drop"],
            })
        );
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
    fn a_version_is_the_first_line_of_the_text_when_it_looks_like_one() {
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

    #[test]
    fn the_update_status_passes_on_known_fields_that_check_out() {
        let full = r#"{"state":"rolled_back","latest":"1.3.0","minimum_safe":"1.2.0",
            "below_minimum_safe":false,"rolled_back_from":"1.3.0","checked":"2026-11-24T03:00:00Z"}"#;
        for (text, want) in [
            (
                full,
                Some(
                    serde_json::json!({"state": "rolled_back", "latest": "1.3.0",
                    "minimum_safe": "1.2.0", "below_minimum_safe": false,
                    "rolled_back_from": "1.3.0", "checked": "2026-11-24T03:00:00Z"}),
                ),
            ),
            // Windows PowerShell may write a byte order mark. Nulls and unknown keys are dropped.
            (
                "\u{feff}{\"state\":\"current\",\"latest\":\"1.3.0\",\"minimum_safe\":null,\"extra\":1}",
                Some(serde_json::json!({"state": "current", "latest": "1.3.0"})),
            ),
            (
                r#"{"state":"waiting","latest":"<b>","below_minimum_safe":"yes","checked":"today"}"#,
                Some(serde_json::json!({"state": "waiting"})),
            ),
            (r#"{"state":"installing","latest":"1.3.0"}"#, None),
            (r#"{"latest":"1.3.0"}"#, None),
            (r#"["current"]"#, None),
            ("1.3.0\n", None),
            ("", None),
        ] {
            assert_eq!(update_fields(text), want, "{text:?}");
        }
    }

    #[tokio::test]
    async fn the_heartbeat_reads_the_update_status_each_time_and_skips_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("update-status.json");
        let beat = source(Arc::default()).update_status_file(file.clone());
        assert_eq!(beat.update_status().await, None, "no file yet");
        std::fs::write(&file, r#"{"state":"waiting","latest":"1.1.0"}"#).unwrap();
        let update = beat.update_status().await;
        assert_eq!(beat.record(1, update).event["update"]["latest"], "1.1.0");
        std::fs::write(&file, r#"{"state":"current","latest":"1.2.0"}"#).unwrap();
        assert_eq!(beat.update_status().await.unwrap()["state"], "current");
        let padding = " ".repeat(usize::try_from(MAX_STATUS_BYTES).unwrap());
        std::fs::write(&file, format!(r#"{{"state":"current"}}{padding}"#)).unwrap();
        assert_eq!(
            beat.update_status().await,
            None,
            "over {MAX_STATUS_BYTES} bytes"
        );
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
                Box::pin(async {
                    self.past.fetch_add(1, Ordering::SeqCst);
                    Delivery::Delivered
                }) as crate::sink::DeliveryFuture<'a>
            })
        }
    }

    /// A sink on a metered network that keeps what goes past the hold, or never answers.
    #[derive(Default)]
    struct Metered {
        sent: std::sync::Mutex<Vec<Record>>,
        answers: bool,
        asked: tokio::sync::Notify,
    }

    impl Sink for Metered {
        fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> crate::sink::DeliveryFuture<'a> {
            Box::pin(async { Delivery::Delivered })
        }

        fn deliver_past_hold<'a>(
            &'a self,
            batch: &'a [Record],
            _: Instant,
        ) -> Option<crate::sink::DeliveryFuture<'a>> {
            Some(Box::pin(async move {
                self.asked.notify_one();
                if !self.answers {
                    std::future::pending::<()>().await;
                }
                self.sent.lock().unwrap().extend_from_slice(batch);
                Delivery::Delivered
            }))
        }
    }

    #[tokio::test]
    async fn a_beat_past_a_hold_has_the_labels_and_meets_the_sinks_rules() {
        let rules = |rule: serde_json::Value| -> Option<Arc<RecordFilter>> {
            let rule = serde_json::from_value(rule).unwrap();
            RecordFilter::new(&[rule], false, Arc::new(|| {})).unwrap()
        };
        let every = r#"source.name == "heartbeat""#;
        let mask = serde_json::json!({"expression": every, "action": "mask",
            "field": "event.version", "pattern": "9", "replace": "x"});
        let drop = serde_json::json!({ "expression": every });
        let labels = Interned::new(Labels {
            tags: vec!["site-a".into()],
            ..Labels::default()
        });
        for (rule, want) in [(mask, Some("x.x.x")), (drop, None)] {
            let sink = Arc::new(Metered {
                answers: true,
                ..Metered::default()
            });
            let beat = source(Arc::default())
                .reporting(Arc::clone(&sink) as Arc<dyn Sink>)
                .with_sink_rules(&PipelineConfig {
                    labels,
                    sink_filter: rules(rule),
                    ..PipelineConfig::default()
                });
            assert!(beat.sent_past_hold(&beat.record(1, None)).await);
            let sent = sink.sent.lock().unwrap();
            assert_eq!(sent.len(), usize::from(want.is_some()));
            for record in sent.iter() {
                assert_eq!(record.event["version"].as_str(), want);
                assert_eq!(record.labels.tags, ["site-a"]);
                assert_eq!(record.tags, tags::sources().agent_status.into());
            }
        }
    }

    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_beat_the_sink_never_answers() {
        let sink = Arc::new(Metered::default());
        let beat = source(Arc::default()).reporting(Arc::clone(&sink) as Arc<dyn Sink>);
        let (out, _rx) = tokio::sync::mpsc::channel(1);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let task = beat.spawn(SourceCtx {
            cursors: crate::cursor::Cursors::new(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::default(),
        });
        sink.asked.notified().await;
        shutdown.cancel();
        let ended = tokio::time::timeout(PAST_HOLD_LIMIT / 2, task).await;
        ended
            .expect("the stop waits for the beat")
            .unwrap()
            .unwrap();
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
        let full = out.clone();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let ctx = SourceCtx {
            cursors: crate::cursor::Cursors::new(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::default(),
        };
        let task = beat.spawn(ctx);
        // The first beat fills the channel and the next waits for room.
        let limit = Instant::now() + Duration::from_secs(30);
        while full.capacity() > 0 && Instant::now() < limit {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        sink.holding.store(true, Ordering::SeqCst);
        while sink.past.load(Ordering::SeqCst) < 3 && Instant::now() < limit {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown.cancel();
        let _ = task.await;
        assert!(
            sink.past.load(Ordering::SeqCst) >= 3,
            "beats stopped behind the full channel"
        );
        assert!(rx.try_recv().is_ok(), "the first beat took the pipeline");
    }
}
