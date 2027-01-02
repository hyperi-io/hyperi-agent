// Project:   hyperi-agent
// File:      crates/agent-windows/src/eventlog.rs
// Purpose:   The Event Log source: one strict subscription per channel, read on one thread
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Event Log source: one strict subscription per channel, read on one thread.
//!
//! A stream's cursor is its bookmark's XML, or `oldest`. A stream resumes strictly from its
//! bookmark, and when that event is gone, or the log is cleared or wraps under the reader, it
//! sends a gap record and starts again at the oldest event the channel holds.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use agent_core::config::{StartSection, WindowsEventLogSection};
use agent_core::cursor::{Cursor, StreamId};
use agent_core::own_events::Kind;
use agent_core::parse_guard::catch_parse;
use agent_core::platform::BuildError;
use agent_core::record::{AgentInfo, Host, Interned, Record, Stamp};
use agent_core::rules::NoiseFilter;
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::source_stats::{PipelineClosed, SourceStats};
use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::mpsc::Sender;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;

use crate::defender::{Said, Watch};
use crate::event;
use crate::ffi::{self, Code, EvtHandle, Signal, StartAt};
use crate::query::{self, ChannelQuery};

/// The cursor of a stream that resumes at the oldest event its channel holds.
const OLDEST: &[u8] = b"oldest";
/// How long the reader waits for a signal before reading every stream anyway.
const WAIT: Duration = Duration::from_millis(500);
/// How often a missing optional channel, one that refused the agent or one switched off is
/// tried again.
const RETRY: Duration = Duration::from_secs(60);
/// Events taken per `EvtNext`, at most. Above 31 the call can fail with error 1734, and large
/// events can make it fail below that, so a stream halves its batch on 1734.
pub(crate) const BATCH: usize = 31;
/// Kinds of event whose provider's message tables are kept open, more than a host reads. An event
/// names its own provider, so any account that can write one can name another.
const MAX_PUBLISHERS: usize = 512;
/// How long a provider with no message tables is left before they are looked for again, as one
/// can be installed or repaired while the agent runs.
const PUBLISHER_RETRY: Duration = Duration::from_secs(600);
/// How long a provider's tables stay open. Open ones hold its message file, so the product can't
/// replace or remove that file.
const PUBLISHER_OPEN: Duration = Duration::from_secs(1);
/// Events a provider's en-US tables give no text for, before any they do, until the host's own
/// language is all that is tried. A host in another language has no en-US text of most providers.
const ENGLISH_TRIES: u8 = 8;

/// Writes the key of the tables that give an event of `provider` its text over `key`. Windows Server 2025 and
/// Windows 11 24H2 give each event of one open provider the task and opcode text of the first, so
/// each task and opcode has tables of its own.
fn tables_key(key: &mut String, provider: &str, xml: &str) {
    let number = |open: &str| {
        let (_, rest) = xml.split_once(open).unwrap_or_default();
        rest.split_once('<').map_or("", |(number, _)| number)
    };
    key.clear();
    for part in [number("<Task>"), " ", number("<Opcode>"), " ", provider] {
        key.push_str(part);
    }
}

/// The `Name` of the `Provider` element in an event's XML.
fn provider_name(xml: &str) -> Option<&str> {
    let rest = xml.get(xml.find("<Provider Name=")? + "<Provider Name=".len()..)?;
    let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let rest = rest.get(1..)?;
    rest.get(..rest.find(quote)?)
}

/// The batch after a read: halved on a 1734, then one more a good read up to [`BATCH`], so a
/// backlog of large events fails a read now and then and not every other one.
fn next_batch(batch: usize, too_many: bool) -> usize {
    if too_many {
        (batch / 2).max(1)
    } else {
        batch.saturating_add(1).min(BATCH)
    }
}

/// What one Event Log source reads.
#[derive(Debug)]
pub struct EventLogConfig {
    /// The configured name.
    pub name: String,
    /// The host, agent and source every local record carries.
    pub stamp: Interned<Stamp>,
    /// One structured query per channel.
    pub channels: Vec<ChannelQuery>,
    /// Channels this host may lack.
    pub optional: Vec<String>,
    /// Where a stream with no cursor starts.
    pub start: StartSection,
}

/// Builds the source for `section`, checking each channel's query against this host first. A list's
/// queries have the drops of `noise`, or none on a channel whose query the Event Log refuses with
/// them.
///
/// # Errors
///
/// Returns [`BuildError::Invalid`] for a query list that cannot be read or parsed, a channel
/// the host lacks that is not in `optional_channels`, an Analytic or Debug channel, or an
/// `XPath` the Event Log refuses.
pub fn build(
    section: &WindowsEventLogSection,
    host: &Host,
    agent: &AgentInfo,
    noise: &NoiseFilter,
) -> Result<Arc<dyn Source>, BuildError> {
    let invalid = |message: String| BuildError::Invalid {
        name: section.name.clone(),
        message,
    };
    let parse = |text: &str| {
        let unread = query::unread_elements(text);
        if !unread.is_empty() {
            tracing::warn!(
                source = %section.name,
                elements = %unread.join(", "),
                "query list elements passed over: only Query, Select and Suppress are read"
            );
        }
        query::filtered_query_list(text, noise)
    };
    let mut channels = if let Some(text) = &section.query_list_text {
        parse(text).map_err(|e| invalid(e.to_string()))?
    } else if let Some(path) = &section.query_list {
        let text = crate::read_query_list(path).map_err(|e| invalid(format!("query_list {e}")))?;
        parse(&text).map_err(|e| invalid(format!("query_list {}: {e}", path.display())))?
    } else if let Some(channel) = &section.channel {
        vec![query::from_xpath(channel, section.query.as_deref())]
    } else {
        return Err(invalid(
            "give exactly one of `channel` and `query_list`".into(),
        ));
    };
    for q in &mut channels {
        if let Some(why) = undelivered(&q.channel) {
            return Err(invalid(why));
        }
        let mut probed = ffi::probe(&q.xml);
        if let Err(code) = probed
            && code.may_be_the_query()
            && let Some(plain) = q.plain()
        {
            probed = ffi::probe(&plain.xml);
            if probed.is_ok() {
                unfiltered(&section.name, &q.channel, code);
                *q = plain;
            }
        }
        match probed {
            Ok(()) => {}
            Err(code) if code.is_missing_channel() => {
                if !is_optional(&section.optional_channels, &q.channel) {
                    return Err(invalid(format!(
                        "channel {} is not on this host. List it in `optional_channels` if \
                         that is expected",
                        q.channel
                    )));
                }
            }
            Err(code) if code.is_bad_query() => {
                return Err(invalid(refused_by_the_log(q, code)));
            }
            // A channel that refuses the agent is reported at run time, and the others carry on.
            Err(code) if code.is_denied() => {}
            Err(code) => return Err(invalid(format!("channel {}: {code}", q.channel))),
        }
    }
    Ok(Arc::new(EventLogSource::new(EventLogConfig {
        name: section.name.clone(),
        stamp: event::stamp(&section.name, host, agent),
        channels,
        optional: section.optional_channels.clone(),
        start: section.start,
    })))
}

/// Says why no subscriber gets what `channel` holds, where that is so.
pub(crate) fn undelivered(channel: &str) -> Option<String> {
    let kind = ffi::unsubscribable(channel).ok()??;
    Some(format!(
        "channel {channel} is of type {kind}, which the Event Log delivers to no subscriber"
    ))
}

/// Says which query of a list the Event Log refused.
pub(crate) fn refused_by_the_log(q: &ChannelQuery, code: Code) -> String {
    format!(
        "query {} for channel {}: the Event Log refused the XPath ({code})",
        q.query_ids.join(", "),
        q.channel
    )
}

/// Says that `channel` is read without the noise drops.
fn unfiltered(source: &str, channel: &str, code: Code) {
    tracing::warn!(
        %source,
        %channel,
        error = %code,
        "the Event Log refused the query with the noise drops in it, so the channel is read without them"
    );
}

/// Whether `channel` is known to be on.
fn is_on(channel: &str) -> bool {
    matches!(ffi::is_off(channel), Ok(false))
}

/// Whether a bookmark's XML names an event, which one that has read none doesn't.
fn is_positioned(bookmark: &str) -> bool {
    bookmark.contains("RecordId")
}

fn is_optional(optional: &[String], channel: &str) -> bool {
    optional.iter().any(|c| c.eq_ignore_ascii_case(channel))
}

/// Reads Windows Event Log channels.
#[derive(Debug)]
pub struct EventLogSource {
    config: Arc<EventLogConfig>,
    prefix: String,
    /// Channels whose query was refused with its noise drops, so a restart asks without them.
    refused: Arc<Mutex<HashSet<String>>>,
}

impl EventLogSource {
    /// A source for `config`. Its streams are named after the source and the channel.
    #[must_use]
    pub fn new(config: EventLogConfig) -> Self {
        let prefix = format!("{}:{}:", event::KIND, config.name);
        Self {
            config: Arc::new(config),
            prefix,
            refused: Arc::default(),
        }
    }
}

impl Source for EventLogSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0.starts_with(&self.prefix)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let config = Arc::clone(&self.config);
        let prefix = self.prefix.clone();
        let refused = Arc::clone(&self.refused);
        tokio::task::spawn_blocking(
            move || match Reader::new(config, prefix, ctx, refused).run() {
                Ok(()) | Err(Stop::Shutdown) => Ok(()),
                Err(Stop::Failed(e)) => Err(e),
            },
        )
    }
}

/// Why the reader stopped.
enum Stop {
    /// Shutdown, or the pipeline closed the channel.
    Shutdown,
    /// Something only a fresh start can recover from.
    Failed(SourceError),
}

/// Why a channel is not being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    Missing,
    Denied,
    /// It was missing first.
    DeniedSinceMissing,
}

struct Pending {
    query: ChannelQuery,
    why: Waiting,
    next_try: Instant,
}

/// Fields close in order: the subscription before its signal.
struct Stream {
    subscription: EvtHandle,
    bookmark: EvtHandle,
    signal: Signal,
    id: StreamId,
    query: ChannelQuery,
    /// The last read found nothing, so a 4317 means no new event rather than a gap.
    drained: bool,
    /// The most events a read asks for.
    batch: usize,
    /// A read of fewer has been logged at warn, and the next ones go to debug.
    warned: bool,
    /// Not known to be on when it was subscribed to. A channel that has never been on has no log
    /// file, and a subscription made before the file exists gets no event.
    off: bool,
    /// When the channel was last registered, as of just before it was subscribed to. A product's
    /// update registers its channel again, and an older subscription then gets no event or error.
    registered: Option<u64>,
    /// When to look at both again.
    look_at: Instant,
}

struct Reader {
    config: Arc<EventLogConfig>,
    prefix: String,
    subscriber: Subscriber,
    /// What the source reports to the heartbeat.
    stats: Arc<SourceStats>,
    ctx: SourceCtx,
    streams: Vec<Stream>,
    pending: Vec<Pending>,
    buffer: Vec<u16>,
    publishers: HashMap<String, Publisher>,
    /// The last event's key in `publishers`.
    key: String,
    defender: Watch,
    stamps: event::Stamps,
}

/// A provider's message tables in en-US, so every host ships the same text, and in the host's
/// own language for an event the en-US tables lack. `None` where it has none here.
struct Publisher {
    english: Option<EvtHandle>,
    /// Events the en-US tables gave no text for, or `None` once they gave one.
    english_misses: Option<u8>,
    /// Opened the first time the en-US tables give no text.
    local: Option<EvtHandle>,
    local_tried: bool,
    opened: Instant,
    used: Instant,
}

impl Publisher {
    /// Whether it has no table, so holds no message file.
    const fn is_empty(&self) -> bool {
        self.english.is_none() && self.local.is_none()
    }
}

/// Drops the entry `key` when it found no tables long enough ago to look again, and the entry
/// not used for longest when there is no room for a new one.
fn make_room(publishers: &mut HashMap<String, Publisher>, key: &str, now: Instant) {
    if let Some(known) = publishers.get(key) {
        if known.is_empty() && now.saturating_duration_since(known.opened) >= PUBLISHER_RETRY {
            publishers.remove(key);
        }
    } else if publishers.len() >= MAX_PUBLISHERS {
        let idle = publishers.iter().min_by_key(|(_, known)| known.used);
        if let Some(idle) = idle.map(|(key, _)| key.clone()) {
            publishers.remove(&idle);
        }
    }
}

/// Closes the tables open for [`PUBLISHER_OPEN`] or longer. One with none stays, so it isn't looked for again
/// at each event.
fn close_tables(publishers: &mut HashMap<String, Publisher>, now: Instant) {
    publishers.retain(|_, known| {
        known.is_empty() || now.saturating_duration_since(known.opened) < PUBLISHER_OPEN
    });
}

/// Sends `envelope`. Where `out` is full it closes the tables open for long, and every one after
/// [`PUBLISHER_OPEN`] without room. Open ones hold message files, which a program's reinstall has
/// to replace.
fn send_or_close(
    out: &Sender<Envelope>,
    envelope: Envelope,
    publishers: &mut HashMap<String, Publisher>,
) -> Result<(), PipelineClosed> {
    let envelope = match out.try_send(envelope) {
        Err(TrySendError::Full(envelope)) => envelope,
        sent => return sent.map_err(|_| PipelineClosed),
    };
    close_tables(publishers, Instant::now());
    let room = tokio::time::timeout(PUBLISHER_OPEN, out.reserve());
    if let Ok(room) = Handle::current().block_on(room) {
        return room.map_or(Err(PipelineClosed), |room| {
            room.send(envelope);
            Ok(())
        });
    }
    publishers.retain(|_, known| known.is_empty());
    out.blocking_send(envelope).map_err(|_| PipelineClosed)
}

fn open_publisher(provider: &str, locale: u32) -> Option<EvtHandle> {
    ffi::open_publisher(provider, locale)
        .inspect_err(|code| {
            tracing::debug!(provider, locale, error = %code, "no message tables for this provider");
        })
        .ok()
}

impl Reader {
    fn new(
        config: Arc<EventLogConfig>,
        prefix: String,
        ctx: SourceCtx,
        refused: Arc<Mutex<HashSet<String>>>,
    ) -> Self {
        Self {
            subscriber: Subscriber {
                source: config.name.clone(),
                refused,
            },
            stats: ctx.registry.source(&config.name),
            stamps: event::Stamps::new(config.stamp),
            config,
            prefix,
            ctx,
            streams: Vec::new(),
            pending: Vec::new(),
            buffer: Vec::new(),
            publishers: HashMap::new(),
            key: String::new(),
            defender: Watch::default(),
        }
    }

    fn run(mut self) -> Result<(), Stop> {
        self.stats.set_noise_drops(Vec::new());
        for mut query in self.config.channels.clone() {
            if self.subscriber.refused().contains(&query.channel) {
                query.without_noise();
            }
            self.open(query, None)?;
        }
        loop {
            if self.ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            self.look_around()?;
            let signals: Vec<&Signal> = self.streams.iter().map(|s| &s.signal).collect();
            ffi::wait_any(&signals, WAIT).map_err(|c| self.failed(&format!("wait: {c}")))?;
            // One batch per stream per pass, so a busy channel cannot hold the others back.
            loop {
                let mut read_any = false;
                for i in 0..self.streams.len() {
                    read_any |= self.read_batch(i)?;
                }
                if !read_any {
                    break;
                }
                if self.ctx.shutdown.is_cancelled() {
                    return Err(Stop::Shutdown);
                }
                self.look_around()?;
            }
        }
    }

    /// Subscribes to one channel from its stored cursor. `retried` says why an earlier try
    /// did not read it: a channel that appears later starts at its oldest event.
    fn open(&mut self, mut query: ChannelQuery, retried: Option<Waiting>) -> Result<(), Stop> {
        let id = StreamId(format!("{}{}", self.prefix, query.channel));
        let stored: Option<Bytes> = self
            .ctx
            .cursors
            .get(&id)
            .filter(|c| !c.is_forget())
            .map(|c| c.0.clone());
        let signal = Signal::new().map_err(|c| self.failed(&format!("signal: {c}")))?;
        let (was_on, registered) = (is_on(&query.channel), ffi::registered(&query.channel));

        let mut gap: Option<(String, String)> = None;
        let mut marker: Option<Bytes> = None;
        let opened = match stored {
            Some(cursor) if cursor.as_ref() != OLDEST => {
                let xml = String::from_utf8_lossy(&cursor).into_owned();
                let (opened, reason) = self.subscriber.resume(&signal, &mut query, &xml);
                if let Some(reason) = reason {
                    gap = Some((reason, xml));
                }
                opened
            }
            Some(_) => self.subscriber.oldest(&signal, &mut query),
            None if self.config.start == StartSection::Now
                && !matches!(
                    retried,
                    Some(Waiting::Missing | Waiting::DeniedSinceMissing)
                ) =>
            {
                self.after_newest(&signal, &mut query)
                    .map(|(subscription, bookmark, cursor)| {
                        marker = Some(cursor);
                        (subscription, bookmark)
                    })
            }
            None => {
                marker = Some(Bytes::from_static(OLDEST));
                self.subscriber.oldest(&signal, &mut query)
            }
        };
        let (subscription, bookmark) = match opened {
            Ok(pair) => pair,
            Err(code) => return self.refused(query, code, retried),
        };
        if retried.is_some() {
            self.publishers.clear();
        }
        if let Some((reason, lost)) = gap {
            tracing::warn!(
                agent_event = Kind::Gap.name(),
                source = %self.config.name,
                channel = %query.channel,
                %reason,
                "events may have been lost between two reads of a channel"
            );
            let record = self.gap(&query.channel, &reason, &lost);
            self.send(id.clone(), Some(record), Bytes::from_static(OLDEST))?;
        }
        if let Some(cursor) = marker {
            self.send(id.clone(), None, cursor)?;
        }
        let (source, channel) = (&self.config.name, &query.channel);
        let is_off = ffi::is_off(channel);
        let is_on = was_on && is_off == Ok(false);
        if is_off == Ok(true) {
            tracing::info!(%source, %channel, "channel is off; looking again every {}s", RETRY.as_secs());
        } else if retried.is_some() {
            tracing::info!(%source, %channel, "channel now read");
        }
        self.streams.push(Stream {
            subscription,
            bookmark,
            signal,
            id,
            query,
            drained: false,
            batch: BATCH,
            warned: false,
            off: !is_on,
            registered,
            look_at: Instant::now() + RETRY,
        });
        self.note_drops();
        Ok(())
    }

    /// Reports the drops the open streams' queries hold.
    fn note_drops(&self) {
        let drops = self.streams.iter().flat_map(|s| s.query.drops.clone());
        self.stats.set_noise_drops(drops.collect());
    }

    /// Subscribes after the channel's newest event, returning that event's bookmark as the
    /// position marker. An empty channel starts at its oldest event.
    fn after_newest(
        &mut self,
        signal: &Signal,
        query: &mut ChannelQuery,
    ) -> Result<(EvtHandle, EvtHandle, Bytes), Code> {
        let Some(bookmark) = ffi::newest_bookmark(&query.channel)? else {
            let (subscription, bookmark) = self.subscriber.oldest(signal, query)?;
            return Ok((subscription, bookmark, Bytes::from_static(OLDEST)));
        };
        let cursor = Bytes::from(ffi::render_bookmark(&bookmark, &mut self.buffer)?);
        let start = StartAt::After(&bookmark);
        match self.subscriber.subscribe(signal, query, start) {
            Ok(subscription) => Ok((subscription, bookmark, cursor)),
            // Cleared between the two calls: nothing older than now is left to skip.
            Err(code) if code.is_gap() => {
                let (subscription, bookmark) = self.subscriber.oldest(signal, query)?;
                Ok((subscription, bookmark, Bytes::from_static(OLDEST)))
            }
            Err(code) => Err(code),
        }
    }

    /// A channel the host lacks, or that refuses the agent, waits for a retry when it may.
    fn refused(
        &mut self,
        query: ChannelQuery,
        code: Code,
        retried: Option<Waiting>,
    ) -> Result<(), Stop> {
        let why = if code.is_missing_channel() && is_optional(&self.config.optional, &query.channel)
        {
            Waiting::Missing
        } else if code.is_denied() {
            // A channel that was missing starts at its oldest event, whatever it answers since.
            if retried == Some(Waiting::Missing) {
                Waiting::DeniedSinceMissing
            } else {
                retried.unwrap_or(Waiting::Denied)
            }
        } else if code.is_bad_query() {
            return Err(self.failed(&format!(
                "query {} for channel {}: the Event Log refused the XPath ({code})",
                query.query_ids.join(", "),
                query.channel
            )));
        } else {
            return Err(self.failed(&format!("channel {}: {code}", query.channel)));
        };
        // A host lacking an optional channel is normal, while a refusal needs an administrator.
        match (retried == Some(why), why) {
            (true, _) => {}
            (false, Waiting::Missing) => tracing::info!(
                source = %self.config.name,
                channel = %query.channel,
                error = %code,
                "optional channel not on this host; looking again every {}s",
                RETRY.as_secs()
            ),
            (false, Waiting::Denied | Waiting::DeniedSinceMissing) => tracing::warn!(
                agent_event = Kind::ChannelDenied.name(),
                source = %self.config.name,
                channel = %query.channel,
                error = %code,
                "channel refuses the agent; trying again every {}s",
                RETRY.as_secs()
            ),
        }
        self.pending.push(Pending {
            query,
            why,
            next_try: Instant::now() + RETRY,
        });
        Ok(())
    }

    /// Tries the pending channels that are due, looks at the open ones that are, and closes
    /// message tables.
    fn look_around(&mut self) -> Result<(), Stop> {
        let now = Instant::now();
        close_tables(&mut self.publishers, now);
        let (due, waiting): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.next_try <= now);
        self.pending = waiting;
        for p in due {
            self.open(p.query, Some(p.why))?;
        }
        for i in 0..self.streams.len() {
            self.look_at(i, now)?;
        }
        Ok(())
    }

    /// Subscribes again to a channel that was off and is now on, or that was registered again.
    fn look_at(&mut self, i: usize, now: Instant) -> Result<(), Stop> {
        let Some(stream) = self.streams.get_mut(i) else {
            return Ok(());
        };
        if stream.look_at > now {
            return Ok(());
        }
        stream.look_at = now + RETRY;
        let (source, channel) = (&self.config.name, &stream.query.channel);
        match self.defender.look(channel) {
            None => {}
            Some(Said::Silent) => {
                let text = "Defender has logged nothing since its last platform update, so what it \
                            finds isn't sent: restart the host";
                self.stats.note_error(text);
                tracing::warn!(%source, %channel, "{text}");
            }
            Some(Said::LogsAgain) => tracing::info!(%source, %channel, "Defender logs again"),
        }
        let registered = ffi::registered(channel);
        if stream.off && is_on(channel) {
            tracing::info!(%source, %channel, "channel turned on; now read");
        } else if registered == stream.registered {
            return Ok(());
        } else if registered.is_some() {
            tracing::info!(%source, %channel, "channel registered again or changed; reading on from its place");
        }
        self.resubscribe(i)
    }

    /// Moves a stream that can no longer be read to the channels waiting for a retry, which reads on
    /// from its place. An update of its product takes an optional channel off the host for a while.
    fn park(&mut self, i: usize, code: Code) -> Result<(), Stop> {
        let stream = self.streams.remove(i);
        let bookmark = ffi::render_bookmark(&stream.bookmark, &mut self.buffer).map_err(|c| {
            self.failed(&format!("channel {}: bookmark: {c}", stream.query.channel))
        })?;
        let place = if is_positioned(&bookmark) {
            Bytes::from(bookmark)
        } else {
            Bytes::from_static(OLDEST)
        };
        self.ctx.cursors.insert(stream.id, Cursor(place));
        tracing::warn!(
            source = %self.config.name,
            channel = %stream.query.channel,
            error = %code,
            "a channel being read can't be any more"
        );
        self.note_drops();
        self.refused(stream.query, code, None)
    }

    /// Reads one batch from one stream. Returns whether there was anything to read.
    fn read_batch(&mut self, i: usize) -> Result<bool, Stop> {
        let Some(stream) = self.streams.get_mut(i) else {
            return Ok(false);
        };
        let events = match ffi::next(&stream.subscription, stream.batch) {
            Ok(events) => {
                stream.batch = next_batch(stream.batch, false);
                events
            }
            Err(code) if code.is_too_many() && stream.batch > 1 => {
                self.read_fewer(i, code)?;
                return Ok(true);
            }
            Err(code) if stream.drained && code.is_caught_up() => Vec::new(),
            Err(code) if code.is_gap() => {
                self.restart_at_oldest(i, code)?;
                return Ok(true);
            }
            Err(code) => {
                self.park(i, code)?;
                return Ok(true);
            }
        };
        stream.drained = events.is_empty();
        if events.is_empty() {
            stream.signal.reset();
            return Ok(false);
        }
        for event in events {
            self.send_event(i, &event)?;
        }
        Ok(true)
    }

    /// Subscribes again after the stream's bookmark, or at the oldest event before it has read
    /// one. A log cleared since the bookmark is a gap.
    fn resubscribe(&mut self, i: usize) -> Result<(), Stop> {
        let Some(stream) = self.streams.get_mut(i) else {
            return Ok(());
        };
        // A restart reads on from the stored cursor, and the oldest event would send all again.
        let positioned = ffi::render_bookmark(&stream.bookmark, &mut self.buffer)
            .map_err(|c| {
                Stop::Failed(error(
                    &self.config.name,
                    &format!("channel {}: bookmark: {c}", stream.query.channel),
                ))
            })
            .map(|xml| is_positioned(&xml))?;
        let start = if positioned {
            StartAt::After(&stream.bookmark)
        } else {
            StartAt::Oldest
        };
        stream.registered = ffi::registered(&stream.query.channel);
        // A provider that had no tables may have them now.
        self.publishers.clear();
        let opened = self
            .subscriber
            .subscribe(&stream.signal, &mut stream.query, start);
        match opened {
            Ok(subscription) => stream.subscription = subscription,
            Err(code) if code.is_gap() => return self.restart_at_oldest(i, code),
            Err(code) => return self.park(i, code),
        }
        stream.drained = false;
        stream.off = !is_on(&stream.query.channel);
        self.note_drops();
        Ok(())
    }

    /// Halves the stream's batch and subscribes again, since a failed read moves past the events
    /// it did not return.
    fn read_fewer(&mut self, i: usize, code: Code) -> Result<(), Stop> {
        let Some(stream) = self.streams.get_mut(i) else {
            return Ok(());
        };
        stream.batch = next_batch(stream.batch, true);
        let (source, channel, batch) = (&self.config.name, &stream.query.channel, stream.batch);
        if std::mem::replace(&mut stream.warned, true) {
            tracing::debug!(%source, %channel, batch, error = %code, "reading fewer events at a time");
        } else {
            tracing::warn!(%source, %channel, batch, error = %code, "events too large for one read; reading fewer at a time");
        }
        self.resubscribe(i)
    }

    /// The log was cleared or wrapped under the reader: report it and start again at the
    /// oldest event still held.
    fn restart_at_oldest(&mut self, i: usize, code: Code) -> Result<(), Stop> {
        let Some(stream) = self.streams.get_mut(i) else {
            return Ok(());
        };
        let lost = ffi::render_bookmark(&stream.bookmark, &mut self.buffer).unwrap_or_default();
        stream.registered = ffi::registered(&stream.query.channel);
        let opened = self.subscriber.oldest(&stream.signal, &mut stream.query);
        let (subscription, bookmark) = match opened {
            Ok(opened) => opened,
            Err(code) => return self.park(i, code),
        };
        stream.subscription = subscription;
        stream.bookmark = bookmark;
        stream.drained = false;
        stream.off = !is_on(&stream.query.channel);
        let id = stream.id.clone();
        let channel = stream.query.channel.clone();
        self.note_drops();
        let reason = format!("the log was cleared or wrapped while being read ({code})");
        tracing::warn!(
            agent_event = Kind::Gap.name(),
            source = %self.config.name,
            %channel,
            %reason,
            "events may have been lost between two reads of a channel"
        );
        let record = self.gap(&channel, &reason, &lost);
        self.send(id, Some(record), Bytes::from_static(OLDEST))
    }

    /// The event with its message, level, task and opcode text where its provider's message
    /// tables give them. A forwarded event has them already, and a failure keeps `xml`.
    fn with_text(&mut self, event: &EvtHandle, xml: String) -> String {
        if xml.contains("<RenderingInfo") {
            return xml;
        }
        let Some(provider) = provider_name(&xml) else {
            return xml;
        };
        let now = Instant::now();
        tables_key(&mut self.key, provider, &xml);
        make_room(&mut self.publishers, &self.key, now);
        if !self.publishers.contains_key(&self.key) {
            let publisher = Publisher {
                english: open_publisher(provider, ffi::EN_US),
                english_misses: Some(0),
                local: None,
                local_tried: false,
                opened: now,
                used: now,
            };
            self.publishers.insert(self.key.clone(), publisher);
        }
        let Some(publisher) = self.publishers.get_mut(&self.key) else {
            return xml;
        };
        publisher.used = now;
        if let Some(english) = &publisher.english
            && let Ok(text) = ffi::render_event_text(english, event, &mut self.buffer)
        {
            publisher.english_misses = None;
            return text;
        }
        if !publisher.local_tried {
            publisher.local_tried = true;
            publisher.local = open_publisher(provider, ffi::HOST_LOCALE);
        }
        let Some(local) = &publisher.local else {
            return xml;
        };
        match ffi::render_event_text(local, event, &mut self.buffer) {
            Ok(text) => {
                publisher.english_misses = publisher.english_misses.map(|n| n.saturating_add(1));
                if publisher.english_misses >= Some(ENGLISH_TRIES) {
                    publisher.english = None;
                }
                text
            }
            Err(_) => xml,
        }
    }

    fn send_event(&mut self, i: usize, event: &EvtHandle) -> Result<(), Stop> {
        let Some(stream) = self.streams.get(i) else {
            return Ok(());
        };
        let channel = stream.query.channel.clone();
        let id = stream.id.clone();
        ffi::update_bookmark(&stream.bookmark, event)
            .map_err(|c| self.failed(&format!("channel {channel}: bookmark: {c}")))?;
        let cursor = ffi::render_bookmark(&stream.bookmark, &mut self.buffer)
            .map_err(|c| self.failed(&format!("channel {channel}: bookmark: {c}")))?;
        let rendered =
            ffi::render_event(event, &mut self.buffer).map(|xml| self.with_text(event, xml));
        let local = self.stamps.local();
        let stamps = &mut self.stamps;
        let record = match rendered {
            Ok(xml) => Some(
                match catch_parse("event XML", || {
                    event::parse(&xml).map(|parsed| event::to_record(parsed, &channel, stamps))
                }) {
                    Ok(Ok(record)) => record,
                    Ok(Err(e)) => event::unparsed_record(&xml, &e.to_string(), &channel, local),
                    Err(reason) => event::unparsed_record(&xml, &reason, &channel, local),
                },
            ),
            // Sent as a record naming the event, so the cursor never passes it unreported.
            Err(code) => {
                tracing::warn!(source = %self.config.name, %channel, error = %code, "event not rendered");
                self.stats
                    .note_error(&format!("{channel}: event not rendered: {code}"));
                Some(event::unrendered_record(
                    &cursor,
                    &code.to_string(),
                    &channel,
                    local,
                ))
            }
        };
        self.stats.note_read();
        self.send(id, record, Bytes::from(cursor))
    }

    fn gap(&self, channel: &str, reason: &str, lost: &str) -> Record {
        event::gap_record(channel, reason, lost, self.stamps.local())
    }

    fn send(
        &mut self,
        stream: StreamId,
        record: Option<Record>,
        cursor: Bytes,
    ) -> Result<(), Stop> {
        let envelope = Envelope {
            stream,
            record,
            cursor: Cursor(cursor),
            start_no: self.ctx.start_no,
        };
        let out = &self.ctx.out;
        self.stats
            .count_send(envelope, |envelope| {
                send_or_close(out, envelope, &mut self.publishers)
            })
            .map_err(|_| Stop::Shutdown)
    }

    fn failed(&self, message: &str) -> Stop {
        Stop::Failed(error(&self.config.name, message))
    }
}

fn error(source_name: &str, message: &str) -> SourceError {
    SourceError {
        source_name: source_name.to_owned(),
        message: message.to_owned(),
    }
}

type Opened = Result<(EvtHandle, EvtHandle), Code>;

/// Opens a source's subscriptions, each without its noise drops where the Event Log refuses them.
struct Subscriber {
    source: String,
    /// As [`EventLogSource::refused`].
    refused: Arc<Mutex<HashSet<String>>>,
}

impl Subscriber {
    fn refused(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Subscribes from `start`. A query refused with its drops is tried from the same `start`
    /// without them, so an event written between the two is read.
    fn subscribe(
        &self,
        signal: &Signal,
        query: &mut ChannelQuery,
        start: StartAt<'_>,
    ) -> Result<EvtHandle, Code> {
        let opened = ffi::subscribe(signal, &query.xml, start);
        if let Err(code) = opened
            && code.may_be_the_query()
            && let Some(plain) = query.plain()
        {
            let opened = ffi::subscribe(signal, &plain.xml, start);
            // A gap comes only after the query is taken. Refused both ways, it wasn't the drops.
            if opened.as_ref().map_or_else(|code| code.is_gap(), |_| true) {
                unfiltered(&self.source, &query.channel, code);
                self.refused().insert(query.channel.clone());
                *query = plain;
            }
            return opened;
        }
        opened
    }

    fn oldest(&self, signal: &Signal, query: &mut ChannelQuery) -> Opened {
        let subscription = self.subscribe(signal, query, StartAt::Oldest)?;
        Ok((subscription, ffi::bookmark(None)?))
    }

    /// Subscribes after the stored bookmark `xml`, or from the oldest event with the reason
    /// when that cannot be done.
    fn resume(
        &self,
        signal: &Signal,
        query: &mut ChannelQuery,
        xml: &str,
    ) -> (Opened, Option<String>) {
        // The API takes some XML that is not a bookmark, then fails every read after it.
        let bookmark = xml
            .contains("<BookmarkList")
            .then(|| ffi::bookmark(Some(xml)).ok())
            .flatten();
        let Some(bookmark) = bookmark else {
            let reason = "the stored cursor is not a bookmark".to_owned();
            return (self.oldest(signal, query), Some(reason));
        };
        match self.subscribe(signal, query, StartAt::After(&bookmark)) {
            Ok(subscription) => (Ok((subscription, bookmark)), None),
            Err(code) if code.is_gap() => {
                let reason = format!("the bookmarked event is gone ({code})");
                (self.oldest(signal, query), Some(reason))
            }
            Err(code) => (Err(code), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_name_is_read_from_either_quote_and_a_bad_element_gives_none() {
        let cases = [
            (
                "<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{1}'/>",
                Some("Microsoft-Windows-Security-Auditing"),
            ),
            (r#"<Provider Name="EventCreate"/>"#, Some("EventCreate")),
            ("<Provider Guid='{1}'/>", None),
            ("<Provider Name=EventCreate/>", None),
            ("<Provider Name='unterminated", None),
        ];
        for (xml, want) in cases {
            assert_eq!(provider_name(xml), want, "{xml}");
        }
    }

    #[test]
    fn a_1734_halves_the_batch_to_one_and_each_good_read_adds_one() {
        let cases = [
            (31, true, 15),
            (15, true, 7),
            (2, true, 1),
            (1, true, 1),
            (1, false, 2),
            (15, false, 16),
            (30, false, 31),
            (31, false, 31),
        ];
        for (batch, too_many, want) in cases {
            assert_eq!(next_batch(batch, too_many), want, "{batch} {too_many}");
        }
    }

    #[test]
    fn each_task_and_opcode_of_a_provider_has_its_own_tables() {
        for (xml, want) in [
            ("<Task>1</Task><Opcode>0</Opcode><Data>x</Data>", "1 0 A"),
            ("<Task>5</Task><Opcode>0</Opcode>", "5 0 A"),
            ("<Task>1</Task>", "1  A"),
            ("<Task>1", "  A"),
        ] {
            let mut key = "the last one".to_owned();
            tables_key(&mut key, "A", xml);
            assert_eq!(key, want, "{xml}");
        }
    }

    fn no_tables(opened: Instant) -> Publisher {
        Publisher {
            english: None,
            english_misses: Some(0),
            local: None,
            local_tried: true,
            opened,
            used: opened,
        }
    }

    #[test]
    fn a_missing_provider_is_looked_for_again_and_unknown_ones_do_not_pile_up() {
        let start = Instant::now();
        let mut known = HashMap::from([("Later".to_owned(), no_tables(start))]);
        make_room(&mut known, "Later", start + PUBLISHER_RETRY / 2);
        assert!(known.contains_key("Later"), "tried again too soon");
        make_room(&mut known, "Later", start + PUBLISHER_RETRY);
        assert!(!known.contains_key("Later"), "never tried again");

        known.insert("Busy".to_owned(), no_tables(start));
        for n in 0..MAX_PUBLISHERS * 3 {
            let name = format!("unknown-{n}");
            let now = start + Duration::from_millis(n as u64);
            known.get_mut("Busy").unwrap().used = now + Duration::from_millis(1);
            make_room(&mut known, &name, start);
            known.insert(name, no_tables(now));
            assert_eq!(known.len(), MAX_PUBLISHERS.min(n + 2));
        }
        assert!(known.contains_key("Busy"), "dropped while in use");
    }

    #[test]
    fn a_providers_message_file_is_let_go_however_busy_it_is() {
        let now = Instant::now();
        let read = |opened: Instant| Publisher {
            english: open_publisher("Microsoft-Windows-Security-Auditing", ffi::EN_US),
            opened,
            ..no_tables(now + PUBLISHER_OPEN)
        };
        let mut known = HashMap::from([
            ("Old".to_owned(), read(now)),
            ("New".to_owned(), read(now + PUBLISHER_OPEN)),
            ("None".to_owned(), no_tables(now)),
        ]);
        assert!(known["Old"].english.is_some());
        close_tables(&mut known, now + PUBLISHER_OPEN);
        let mut left: Vec<&str> = known.keys().map(String::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["New", "None"]);
    }

    #[test]
    fn a_reader_held_back_by_the_pipeline_holds_no_message_file() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        let (mut reader, mut received) = system_reader(query::from_xpath("System", None));
        let stream = StreamId("s".into());
        let provider = "Microsoft-Windows-Security-Auditing";
        let tables = || Publisher {
            english: open_publisher(provider, ffi::EN_US),
            ..no_tables(Instant::now())
        };
        assert!(tables().english.is_some());
        reader
            .publishers
            .insert("None".into(), no_tables(Instant::now()));
        // Opening the reader took a place.
        for left in (0..reader.ctx.out.capacity()).rev() {
            reader.publishers.insert(provider.to_owned(), tables());
            let cursor = Bytes::from(left.to_string());
            assert!(reader.send(stream.clone(), None, cursor).is_ok());
            assert_eq!(reader.publishers.len(), 2, "{left} places left");
        }
        let full = Instant::now();
        let last = Publisher {
            english: open_publisher(provider, ffi::EN_US),
            ..no_tables(full)
        };
        reader.publishers.insert(provider.to_owned(), last);
        let closed = || ffi::CLOSED.load(std::sync::atomic::Ordering::Relaxed);
        let before = closed();
        let (waited, now_closed) = std::thread::scope(|scope| {
            let room = scope.spawn(|| {
                while closed() == before && full.elapsed() < PUBLISHER_OPEN * 30 {
                    std::thread::sleep(PUBLISHER_OPEN / 100);
                }
                let seen = (full.elapsed(), closed());
                received.blocking_recv();
                seen
            });
            assert!(reader.send(stream, None, Bytes::from("last")).is_ok());
            room.join().unwrap()
        });
        assert_eq!(now_closed, before + 1, "open until the pipeline had room");
        assert!(waited >= PUBLISHER_OPEN, "closed after {waited:?}");
        let sent = std::iter::from_fn(|| received.try_recv().ok());
        let sent: Vec<Bytes> = sent.map(|envelope| envelope.cursor.0).collect();
        let each = (0..sent.len() - 1).rev().map(|left| left.to_string());
        assert_eq!(sent, each.chain(["last".to_owned()]).collect::<Vec<_>>());
        assert!(!reader.publishers.contains_key(provider));
        assert!(reader.publishers.contains_key("None"));
    }

    /// A reader of the System log, which always holds events, and which no test clears.
    fn system_reader(query: ChannelQuery) -> (Reader, tokio::sync::mpsc::Receiver<Envelope>) {
        let (out, received) = tokio::sync::mpsc::channel(16);
        let host = Host {
            id: None,
            name: "h".into(),
            os: "windows".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let config = EventLogConfig {
            name: "test".into(),
            stamp: event::stamp("test", &host, &agent),
            channels: Vec::new(),
            optional: Vec::new(),
            start: StartSection::Oldest,
        };
        let ctx = SourceCtx {
            cursors: agent_core::cursor::Cursors::new(),
            stored: agent_core::cursor::StoredCursors::default(),
            out,
            shutdown: tokio_util::sync::CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        let mut reader = Reader::new(Arc::new(config), "test:".into(), ctx, Arc::default());
        assert!(
            reader.open(query, None).is_ok(),
            "the System log did not open"
        );
        (reader, received)
    }

    /// Server 2025 and Windows 11 24H2 alone give an event another's text from one open provider.
    #[test]
    fn each_event_has_the_text_new_tables_give_it() {
        let (mut reader, _received) = system_reader(query::from_xpath("System", None));
        let mut events = Vec::new();
        let mut batch = BATCH;
        while events.len() < 500 {
            match ffi::next(&reader.streams[0].subscription, batch) {
                Ok(more) if more.is_empty() => break,
                Ok(more) => events.extend(more),
                Err(code) => {
                    assert!(batch > 1, "{code}");
                    batch = next_batch(batch, true);
                }
            }
        }
        let mut compared = 0;
        for event in &events {
            let xml = ffi::render_event(event, &mut reader.buffer).unwrap();
            let provider = provider_name(&xml).unwrap().to_owned();
            let given = reader.with_text(event, xml);
            let Ok(tables) = ffi::open_publisher(&provider, ffi::EN_US) else {
                continue;
            };
            if let Ok(text) = ffi::render_event_text(&tables, event, &mut reader.buffer) {
                assert_eq!(given, text);
                compared += 1;
            }
        }
        assert!(
            compared > 0,
            "none of {} events had a text to compare",
            events.len()
        );
    }

    /// The next event of the first stream, taken without keeping it, as a failed read does.
    fn take(reader: &mut Reader) -> (EvtHandle, String) {
        let events = ffi::next(&reader.streams[0].subscription, 1).unwrap();
        let event = events.into_iter().next().expect("the System log is empty");
        let xml = ffi::render_event(&event, &mut reader.buffer).unwrap();
        (event, xml)
    }

    #[test]
    fn a_1734_before_the_first_event_or_after_one_passes_nothing_over() {
        let (mut reader, _received) = system_reader(query::from_xpath("System", None));
        let (_, first) = take(&mut reader);
        assert!(reader.read_fewer(0, Code(1734)).is_ok());
        let (event, again) = take(&mut reader);
        assert_eq!(again, first, "the first event was passed over");

        ffi::update_bookmark(&reader.streams[0].bookmark, &event).unwrap();
        let (_, second) = take(&mut reader);
        assert!(reader.read_fewer(0, Code(1734)).is_ok());
        let (_, again) = take(&mut reader);
        assert_eq!(again, second, "the second event was passed over");
        assert_eq!(reader.streams[0].batch, 7);
    }

    #[test]
    fn a_channel_gone_or_closed_while_read_is_read_on_from_its_place_once_back() {
        let (mut reader, _received) = system_reader(query::from_xpath("System", None));
        let config = Arc::get_mut(&mut reader.config).unwrap();
        config.optional = vec!["System".into()];
        let (_, first) = take(&mut reader);
        let back = |reader: &mut Reader, code: u32| {
            assert!(reader.park(0, Code(code)).is_ok());
            assert!(reader.look_around().is_ok());
            assert!(reader.streams.is_empty(), "read before its time");
            reader.pending[0].next_try = Instant::now();
            assert!(reader.look_around().is_ok());
            assert!(reader.pending.is_empty());
            take(reader)
        };
        let (event, again) = back(&mut reader, 15007);
        assert_eq!(again, first, "gone before its first event was kept");

        ffi::update_bookmark(&reader.streams[0].bookmark, &event).unwrap();
        let (_, second) = take(&mut reader);
        assert_eq!(back(&mut reader, 15007).1, second, "gone after one");
        assert_eq!(back(&mut reader, 5).1, second, "closed to the agent");
        assert!(reader.park(0, Code(15001)).is_err(), "a bad query");
    }

    #[test]
    fn a_channel_registered_again_is_subscribed_to_again_from_its_place() {
        let written = ffi::registered("Microsoft-Windows-PowerShell/Operational");
        assert!(written.is_some());
        assert_eq!(ffi::registered("No-Such/Channel"), None);

        let (mut reader, _received) = system_reader(query::from_xpath("System", None));
        let (event, _) = take(&mut reader);
        ffi::update_bookmark(&reader.streams[0].bookmark, &event).unwrap();
        let (_, second) = take(&mut reader);
        let as_read = reader.streams[0].registered;
        reader.streams[0].registered = written;
        assert!(reader.look_around().is_ok());
        assert_eq!(
            reader.streams[0].registered, written,
            "looked before its time"
        );
        reader.streams[0].look_at = Instant::now();
        assert!(reader.look_around().is_ok());
        assert_eq!(reader.streams[0].registered, as_read);
        assert_eq!(take(&mut reader).1, second);
    }

    /// 41 values break the Event Log's limit of 21 comparisons in one `XPath`.
    #[test]
    fn a_query_refused_with_its_drops_starts_again_from_the_same_place_without_them() {
        let sids: Vec<String> = (0..41).map(|n| format!("\"S-1-5-21-1-1-1-{n}\"")).collect();
        let noise = NoiseFilter::from_text(&format!(
            r#"{{"format": 1, "rules": [{{"id": "test-drop", "source": "windows-event", "channel": "System", "event_ids": [100], "match": [{{"field": "UserID", "equals": [{}]}}]}}]}}"#,
            sids.join(", ")
        ))
        .unwrap();
        let with_drops = |xpath: &str| {
            let list = format!(
                "<QueryList><Query Path=\"System\"><Select>{xpath}</Select></Query></QueryList>"
            );
            let query = query::filtered_query_list(&list, &noise).unwrap().remove(0);
            assert_eq!(query.drops, ["test-drop"]);
            query
        };
        let refused = with_drops("*");
        let lone = |reader: &Reader| {
            assert!(reader.streams[0].query.drops.is_empty(), "drops still held");
            assert!(reader.subscriber.refused().contains("System"));
        };

        let (mut reader, _received) = system_reader(refused.clone());
        lone(&reader);
        let (event, first) = take(&mut reader);
        ffi::update_bookmark(&reader.streams[0].bookmark, &event).unwrap();
        let (_, second) = take(&mut reader);

        reader.streams[0].query = refused.clone();
        assert!(reader.read_fewer(0, Code(1734)).is_ok());
        lone(&reader);
        assert_eq!(take(&mut reader).1, second, "after an oversized read");

        let cursor = ffi::render_bookmark(&reader.streams[0].bookmark, &mut reader.buffer).unwrap();
        let mut query = refused.clone();
        let signal = Signal::new().unwrap();
        let (opened, gap) = reader.subscriber.resume(&signal, &mut query, &cursor);
        assert!(query.drops.is_empty() && gap.is_none(), "{gap:?}");
        reader.streams[0].subscription = opened.unwrap().0;
        assert_eq!(take(&mut reader).1, second, "after a stored cursor");

        reader.streams[0].query = refused;
        assert!(reader.restart_at_oldest(0, Code(4317)).is_ok());
        lone(&reader);
        assert_eq!(take(&mut reader).1, first, "after a gap");

        let subscriber = |refused: &Arc<Mutex<HashSet<String>>>| Subscriber {
            source: "test".into(),
            refused: Arc::clone(refused),
        };
        let gone = "<BookmarkList><Bookmark Channel='System' RecordId='999999999999' IsCurrent='true'/></BookmarkList>";
        let told = Arc::default();
        let mut query = with_drops("*");
        let (opened, gap) = subscriber(&told).resume(&signal, &mut query, gone);
        assert!(opened.is_ok() && gap.is_some(), "{gap:?}");
        assert!(query.drops.is_empty() && told.lock().unwrap().contains("System"));

        let told = Arc::default();
        let mut query = with_drops("*[");
        assert!(subscriber(&told).oldest(&signal, &mut query).is_err());
        assert_eq!(query.drops, ["test-drop"], "refused both ways");
        assert!(told.lock().unwrap().is_empty());
    }
}
