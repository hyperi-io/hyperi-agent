// Project:   hyperi-agent
// File:      crates/agent-core/src/own_events.rs
// Purpose:   The agent's own warnings and errors, as records and as events in the host's log
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's own warnings and errors, as records and as events in the host's log.
//!
//! A tracing layer takes every event at WARN and above, rate-caps it per call site, and queues
//! it as a record with `source.type: agent` for [`OwnEventsSource`] to send down the pipeline.
//! An event tagged with a [`Kind`] is also handed to the host's own log, which on Windows is the
//! Application log under the id the kind has.
//!
//! An event that reports a failed delivery carries `local_only = true`, so a sink that is down
//! doesn't fill the queue with records about itself. The warning that the sink has been down
//! for a while is a separate event, raised once per interval, and it ships: it waits in the
//! queue until the sink is back.

use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::callsite::Identifier;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::cursor::{Cursor, StreamId};
use crate::record::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id, id_scope};
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::tags;

/// The tracing field that names an event's [`Kind`]: `tracing::warn!(agent_event = "gap", ...)`.
pub const KIND_FIELD: &str = "agent_event";

/// The tracing field that keeps an event out of the records: `local_only = true`.
pub const LOCAL_ONLY_FIELD: &str = "local_only";

/// Events one call site may pass in a window.
const PER_SITE: u32 = 5;

/// Events all call sites together may pass in a window.
const TOTAL: u32 = 60;

/// How long a rate-cap window lasts.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Events waiting for the source, at most.
const QUEUE_MAX: usize = 256;

const STREAM: &str = "agent:log";

/// What kind of local-health event this is. Each has its own Windows Application log event id,
/// all under 1000 because the registered message file (`EventCreate.exe`) has text for 1 to 1000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The service started.
    ServiceStarted,
    /// The service stopped cleanly.
    ServiceStopped,
    /// The service could not start, or stopped with an error.
    ServiceFailed,
    /// The agent's own log file can't be written.
    LogUnwritable,
    /// The sink has been failing for longer than `pipeline.sink_failing_secs`.
    SinkFailing,
    /// The sink works again after a [`Kind::SinkFailing`] warning.
    SinkRecovered,
    /// An Event Log channel refuses the agent.
    ChannelDenied,
    /// Events were lost, or may have been, between two reads of a source.
    Gap,
    /// The config was refused at start.
    ConfigRefused,
    /// A reload was refused, so the agent runs on its current config.
    ReloadRefused,
    /// The update task stopped. Written by its script, not by the agent.
    UpdateFailed,
}

impl Kind {
    /// Every kind, in id order.
    pub const ALL: [Self; 11] = [
        Self::ServiceStarted,
        Self::ServiceStopped,
        Self::ServiceFailed,
        Self::LogUnwritable,
        Self::SinkFailing,
        Self::SinkRecovered,
        Self::ChannelDenied,
        Self::Gap,
        Self::ConfigRefused,
        Self::ReloadRefused,
        Self::UpdateFailed,
    ];

    /// The event id.
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::ServiceStarted => 1,
            Self::ServiceStopped => 2,
            Self::ServiceFailed => 3,
            Self::LogUnwritable => 4,
            Self::SinkFailing => 10,
            Self::SinkRecovered => 11,
            Self::ChannelDenied => 20,
            Self::Gap => 21,
            Self::ConfigRefused => 30,
            Self::ReloadRefused => 31,
            Self::UpdateFailed => 40,
        }
    }

    /// The name used in the [`KIND_FIELD`] field and in a record's `kind`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ServiceStarted => "service_started",
            Self::ServiceStopped => "service_stopped",
            Self::ServiceFailed => "service_failed",
            Self::LogUnwritable => "log_unwritable",
            Self::SinkFailing => "sink_failing",
            Self::SinkRecovered => "sink_recovered",
            Self::ChannelDenied => "channel_denied",
            Self::Gap => "gap",
            Self::ConfigRefused => "config_refused",
            Self::ReloadRefused => "reload_refused",
            Self::UpdateFailed => "update_failed",
        }
    }

    /// The kind a [`Kind::name`] names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// How serious an event is, as the host's log records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Something happened.
    Information,
    /// Something needs a look.
    Warning,
    /// Something failed.
    Error,
}

impl Severity {
    /// The severity of a tracing level: ERROR is an error, WARN a warning, anything below it
    /// information.
    #[must_use]
    pub fn of(level: Level) -> Self {
        if level == Level::ERROR {
            Self::Error
        } else if level == Level::WARN {
            Self::Warning
        } else {
            Self::Information
        }
    }
}

/// Writes a tagged event to the host's own log.
pub type LocalWriter = Box<dyn Fn(Kind, Severity, &str) + Send + Sync>;

/// A record waiting for [`OwnEventsSource`].
struct Queued {
    time: OffsetDateTime,
    level: Level,
    target: String,
    kind: Option<Kind>,
    message: String,
    fields: Map<String, Value>,
    dropped: Option<u64>,
}

/// What one call site has passed in the current window.
struct Site {
    started: Instant,
    passed: u32,
    dropped: u64,
    message: String,
}

/// A call site that dropped events in a window that has ended.
struct Summary {
    message: String,
    dropped: u64,
}

impl Site {
    fn new(message: &str, now: Instant) -> Self {
        Self {
            started: now,
            passed: 0,
            dropped: 0,
            message: message.to_owned(),
        }
    }

    /// Ends the window if it is over, and says what it dropped.
    fn roll(&mut self, now: Instant) -> Option<Summary> {
        if now.saturating_duration_since(self.started) < WINDOW {
            return None;
        }
        let dropped = std::mem::take(&mut self.dropped);
        self.started = now;
        self.passed = 0;
        (dropped > 0).then(|| Summary {
            message: self.message.clone(),
            dropped,
        })
    }

    /// Passes one event, or counts it as dropped once `cap` have passed.
    fn take(&mut self, cap: u32, now: Instant, summaries: &mut Vec<Summary>) -> bool {
        summaries.extend(self.roll(now));
        if self.passed < cap {
            self.passed += 1;
            true
        } else {
            self.dropped += 1;
            false
        }
    }
}

/// Per-call-site and total caps on events per window, counting what each dropped.
struct RateCap {
    sites: HashMap<Identifier, Site>,
    total: Site,
    summaries: Vec<Summary>,
}

impl RateCap {
    fn new(now: Instant) -> Self {
        Self {
            sites: HashMap::new(),
            total: Site::new("agent events", now),
            summaries: Vec::new(),
        }
    }

    fn admit(&mut self, site: Identifier, message: &str, now: Instant) -> bool {
        let passed = self
            .sites
            .entry(site)
            .or_insert_with(|| Site::new(message, now))
            .take(PER_SITE, now, &mut self.summaries);
        passed && self.total.take(TOTAL, now, &mut self.summaries)
    }

    /// What windows that have ended dropped, so a burst that stops is still reported.
    fn flush(&mut self, now: Instant) -> Vec<Summary> {
        for site in self.sites.values_mut().chain(Some(&mut self.total)) {
            self.summaries.extend(site.roll(now));
        }
        std::mem::take(&mut self.summaries)
    }
}

/// Where the layer leaves events, and the source takes them from.
pub struct Outbox {
    queue: Mutex<VecDeque<Queued>>,
    wake: Notify,
    cap: Mutex<RateCap>,
    overflow: AtomicU64,
    local: OnceLock<LocalWriter>,
}

impl Default for Outbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Outbox {
    /// An empty outbox.
    #[must_use]
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            cap: Mutex::new(RateCap::new(Instant::now())),
            overflow: AtomicU64::new(0),
            local: OnceLock::new(),
        }
    }

    /// Sets where tagged events go in the host's own log. Returns false when one is set.
    pub fn set_local(&self, writer: LocalWriter) -> bool {
        self.local.set(writer).is_ok()
    }

    fn admit(&self, site: Identifier, message: &str, now: Instant) -> bool {
        self.cap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(site, message, now)
    }

    fn push(&self, queued: Queued) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.len() >= QUEUE_MAX {
            // A note stands for the events it counts, so its count carries to the next note.
            self.overflow
                .fetch_add(queued.dropped.unwrap_or(1), Ordering::Relaxed);
            return;
        }
        queue.push_back(queued);
        drop(queue);
        self.wake.notify_one();
    }

    fn take_all(&self) -> Vec<Queued> {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.drain(..).collect()
    }

    /// Queues a note of what the caps and the full queue dropped, for windows that have ended.
    fn flush(&self, now: Instant) {
        let summaries = self
            .cap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush(now);
        for summary in summaries {
            self.push(Queued {
                time: OffsetDateTime::now_utc(),
                level: Level::WARN,
                target: module_path!().to_owned(),
                kind: None,
                message: format!("{} (repeated, not sent)", summary.message),
                fields: Map::new(),
                dropped: Some(summary.dropped),
            });
        }
        let overflow = self.overflow.swap(0, Ordering::Relaxed);
        if overflow > 0 {
            self.push(Queued {
                time: OffsetDateTime::now_utc(),
                level: Level::WARN,
                target: module_path!().to_owned(),
                kind: None,
                message: "the agent's own events were dropped: the queue was full".to_owned(),
                fields: Map::new(),
                dropped: Some(overflow),
            });
        }
    }
}

/// The outbox the running agent uses.
#[must_use]
pub fn global() -> Arc<Outbox> {
    static GLOBAL: OnceLock<Arc<Outbox>> = OnceLock::new();
    Arc::clone(GLOBAL.get_or_init(|| Arc::new(Outbox::new())))
}

/// What an event's fields say, read as the layer sees the event.
#[derive(Default)]
struct Seen {
    message: String,
    kind: Option<String>,
    local_only: bool,
    fields: Map<String, Value>,
}

impl Seen {
    fn put(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if name == KIND_FIELD {
            self.kind = value.as_str().map(str::to_owned);
        } else if name == LOCAL_ONLY_FIELD {
            self.local_only = value.as_bool().unwrap_or(false);
        } else if scalo::logger::is_credential_name(name, "") {
            self.fields.insert(name.to_owned(), "[REDACTED]".into());
        } else {
            self.fields.insert(name.to_owned(), value);
        }
    }
}

impl Visit for Seen {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = mask(value);
        } else {
            self.put(field, mask(value).into());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let text = mask(&format!("{value:?}"));
        if field.name() == "message" {
            self.message = text;
        } else {
            self.put(field, text.into());
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }
}

/// `text` with the values of credential-named keys in it hidden, as the log's own output has.
pub(crate) fn mask(text: &str) -> String {
    static PATTERNS: OnceLock<Vec<String>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(scalo::logger::default_sensitive_fields);
    let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
    scalo::logger::mask_sensitive_string(text, &patterns)
}

/// The text a host's own log shows for an event: the message, then its fields.
fn local_text(message: &str, fields: &Map<String, Value>) -> String {
    let mut text = message.to_owned();
    let mut separator = " (";
    for (name, value) in fields {
        let shown = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        let _ = write!(text, "{separator}{name}={shown}");
        separator = ", ";
    }
    if !fields.is_empty() {
        text.push(')');
    }
    text
}

/// Takes the agent's own events from the tracing subscriber. Put it behind a filter of INFO,
/// so call sites below that stay disabled.
pub struct OwnEventsLayer {
    outbox: Arc<Outbox>,
}

impl OwnEventsLayer {
    /// A layer queueing into `outbox`.
    #[must_use]
    pub const fn new(outbox: Arc<Outbox>) -> Self {
        Self { outbox }
    }
}

impl<S: Subscriber> Layer<S> for OwnEventsLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let level = *meta.level();
        let shipped = level <= Level::WARN;
        let tagged = meta.fields().field(KIND_FIELD).is_some();
        if !shipped && !tagged {
            return;
        }
        let mut seen = Seen::default();
        event.record(&mut seen);
        let kind = seen.kind.as_deref().and_then(Kind::from_name);
        let ships = shipped && !seen.local_only;
        if !ships && kind.is_none() {
            return;
        }
        if !self
            .outbox
            .admit(meta.callsite(), &seen.message, Instant::now())
        {
            return;
        }
        if let (Some(kind), Some(local)) = (kind, self.outbox.local.get()) {
            local(
                kind,
                Severity::of(level),
                &local_text(&seen.message, &seen.fields),
            );
        }
        if ships {
            self.outbox.push(Queued {
                time: OffsetDateTime::now_utc(),
                level,
                target: meta.target().to_owned(),
                kind,
                message: seen.message,
                fields: seen.fields,
                dropped: None,
            });
        }
    }
}

/// Sends what the layer queued as records, one stream, `source.type: agent`.
///
/// Records are not replayed after a restart: each one describes the moment it was written.
#[derive(Clone)]
pub struct OwnEventsSource {
    outbox: Arc<Outbox>,
    stamp: Interned<Stamp>,
}

impl OwnEventsSource {
    /// A source for `outbox`, stamping `host` and `agent` on its records.
    #[must_use]
    pub fn new(outbox: Arc<Outbox>, host: Host, agent: AgentInfo) -> Self {
        Self {
            outbox,
            stamp: Interned::new(Stamp {
                host,
                agent,
                source: SourceInfo {
                    kind: "agent".into(),
                    name: "log".into(),
                },
            }),
        }
    }

    fn record(&self, queued: Queued, sequence: u64) -> Record {
        let nanos = queued.time.unix_timestamp_nanos().to_le_bytes();
        let mut event = serde_json::json!({
            "message": queued.message,
            "level": queued.level.as_str().to_lowercase(),
            "target": queued.target,
        });
        if let Some(fields) = event.as_object_mut() {
            if let Some(kind) = queued.kind {
                fields.insert("kind".into(), kind.name().into());
                fields.insert("event_id".into(), kind.id().into());
            }
            if let Some(dropped) = queued.dropped {
                fields.insert("dropped".into(), dropped.into());
            }
            if !queued.fields.is_empty() {
                fields.insert("fields".into(), Value::Object(queued.fields));
            }
        }
        Record {
            id: derive_id(&[
                id_scope(&self.stamp.host).as_bytes(),
                STREAM.as_bytes(),
                &nanos,
                &sequence.to_le_bytes(),
            ]),
            time: Some(queued.time),
            collected: OffsetDateTime::now_utc(),
            stamp: self.stamp,
            labels: Interned::default(),
            threat: None,
            tags: tags::sources().agent_log.into(),
            sequence: None,
            event,
        }
    }
}

impl Source for OwnEventsSource {
    fn name(&self) -> &'static str {
        "agent-log"
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == STREAM
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(WINDOW);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut sequence: u64 = 0;
            loop {
                for queued in me.outbox.take_all() {
                    sequence += 1;
                    let envelope = Envelope {
                        stream: StreamId(STREAM.into()),
                        record: Some(me.record(queued, sequence)),
                        cursor: Cursor(Bytes::copy_from_slice(&sequence.to_le_bytes())),
                        start_no: ctx.start_no,
                    };
                    if ctx.out.send(envelope).await.is_err() {
                        return Ok(());
                    }
                }
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    () = me.outbox.wake.notified() => {}
                    _ = ticker.tick() => me.outbox.flush(Instant::now()),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    /// Runs `emit` with a layer over a fresh outbox, and returns the outbox.
    fn emitting(emit: impl FnOnce()) -> Arc<Outbox> {
        let outbox = Arc::new(Outbox::new());
        let subscriber =
            tracing_subscriber::registry().with(OwnEventsLayer::new(Arc::clone(&outbox)));
        tracing::subscriber::with_default(subscriber, emit);
        outbox
    }

    fn source(outbox: &Arc<Outbox>) -> OwnEventsSource {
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
        OwnEventsSource::new(Arc::clone(outbox), host, agent)
    }

    fn records(outbox: &Arc<Outbox>) -> Vec<Record> {
        let source = source(outbox);
        outbox
            .take_all()
            .into_iter()
            .enumerate()
            .map(|(n, queued)| source.record(queued, n as u64))
            .collect()
    }

    #[test]
    fn warn_and_above_become_agent_records_and_nothing_below() {
        let outbox = emitting(|| {
            tracing::error!(error = "boom", "an error");
            tracing::warn!(count = 3_u64, "a warning");
            tracing::info!("not shipped");
            tracing::debug!("not shipped either");
        });
        let records = records(&outbox);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| &*r.stamp.source.kind == "agent"));
        assert_eq!(&*records[0].stamp.source.name, "log");
        assert_eq!(records[0].event["message"], "an error");
        assert_eq!(records[0].event["level"], "error");
        assert_eq!(records[0].event["fields"]["error"], "boom");
        assert_eq!(records[1].event["level"], "warn");
        assert_eq!(records[1].event["fields"]["count"], 3);
    }

    #[test]
    fn a_local_only_event_is_not_shipped() {
        let outbox = emitting(|| {
            tracing::warn!(local_only = true, "delivery failed; retrying");
            tracing::warn!("a warning that ships");
        });
        let records = records(&outbox);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event["message"], "a warning that ships");
    }

    #[test]
    fn a_tagged_event_goes_to_the_local_log_under_its_id_and_ships_at_warn() {
        let outbox = Arc::new(Outbox::new());
        let written = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&written);
        assert!(outbox.set_local(Box::new(move |kind, severity, text| {
            sink.lock()
                .unwrap()
                .push((kind.id(), severity, text.to_owned()));
        })));
        let subscriber =
            tracing_subscriber::registry().with(OwnEventsLayer::new(Arc::clone(&outbox)));
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(agent_event = Kind::Gap.name(), channel = "Security", "gap");
            tracing::info!(agent_event = Kind::SinkRecovered.name(), "the sink is back");
            tracing::info!("untagged info is dropped");
            tracing::warn!(
                agent_event = Kind::SinkFailing.name(),
                local_only = true,
                "tagged but not shipped"
            );
        });
        assert_eq!(
            *written.lock().unwrap(),
            vec![
                (21, Severity::Warning, "gap (channel=Security)".to_owned()),
                (11, Severity::Information, "the sink is back".to_owned()),
                (10, Severity::Warning, "tagged but not shipped".to_owned()),
            ]
        );
        let records = records(&outbox);
        assert_eq!(
            records.len(),
            1,
            "only the warn that isn't local_only ships"
        );
        assert_eq!(records[0].event["kind"], "gap");
        assert_eq!(records[0].event["event_id"], 21);
    }

    #[test]
    fn one_call_site_passes_five_a_window_and_the_rest_are_counted() {
        let outbox = emitting(|| {
            for n in 0..20 {
                tracing::warn!(n, "the same warning");
            }
        });
        assert_eq!(outbox.take_all().len(), 5);
        let before = Instant::now();
        outbox.flush(before);
        assert!(outbox.take_all().is_empty(), "the window is still open");
        outbox.flush(before + WINDOW + Duration::from_secs(1));
        let summary = records(&outbox);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].event["dropped"], 15);
        assert_eq!(
            summary[0].event["message"],
            "the same warning (repeated, not sent)"
        );
    }

    #[test]
    fn the_total_is_capped_across_call_sites() {
        macro_rules! many {
            ($($n:literal)*) => { $(for _ in 0..5 { tracing::warn!(site = $n, "w"); })* };
        }
        let outbox = emitting(|| {
            many!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        });
        assert_eq!(outbox.take_all().len(), 60);
    }

    #[test]
    fn a_full_queue_drops_and_says_so() {
        let outbox = Arc::new(Outbox::new());
        for n in 0..QUEUE_MAX + 3 {
            outbox.push(Queued {
                time: OffsetDateTime::now_utc(),
                level: Level::WARN,
                target: String::new(),
                kind: None,
                message: format!("m{n}"),
                fields: Map::new(),
                dropped: None,
            });
        }
        outbox.flush(Instant::now());
        assert_eq!(
            outbox.take_all().len(),
            QUEUE_MAX,
            "no room for the note yet"
        );
        outbox.flush(Instant::now());
        let note = records(&outbox);
        assert_eq!(note.len(), 1);
        assert_eq!(note[0].event["dropped"], 3);
    }

    #[test]
    fn a_parser_panic_keeps_the_events_text_and_names_the_panic() {
        let outbox = emitting(|| {
            let parsed: Result<(), String> =
                crate::parse_guard::catch_parse("dns", || panic!("bad length"));
            assert!(parsed.is_err());
        });
        let sent = records(&outbox);
        assert_eq!(
            sent[0].event["message"],
            "parser panicked; the record is sent unparsed"
        );
        assert_eq!(sent[0].event["fields"]["panic"], "bad length");
    }

    #[test]
    fn a_credential_in_an_event_is_hidden() {
        let outbox = emitting(|| {
            tracing::warn!(
                token = "abc123",
                url = "https://h/x",
                "sending with password=hunter2"
            );
        });
        let record = &records(&outbox)[0];
        let text = record.event.to_string();
        assert!(!text.contains("abc123"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(record.event["fields"]["url"], "https://h/x");
    }

    #[test]
    fn every_kind_has_its_own_id_and_name_under_1000() {
        for (n, kind) in Kind::ALL.into_iter().enumerate() {
            assert!((1..=1000).contains(&kind.id()), "{kind:?}");
            assert_eq!(Kind::from_name(kind.name()), Some(kind));
            for other in &Kind::ALL[n + 1..] {
                assert_ne!(kind.id(), other.id(), "{kind:?} and {other:?}");
                assert_ne!(kind.name(), other.name());
            }
        }
        assert_eq!(Kind::from_name("nothing"), None);
    }
}
