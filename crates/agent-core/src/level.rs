// Project:   hyperi-agent
// File:      crates/agent-core/src/level.rs
// Purpose:   The collection level at run time, stepped by the load budget
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The collection level at run time, stepped by the load budget.
//!
//! [`LevelControl`] measures what the default selection sends and decides the level. It
//! publishes the level on a watch channel, and [`LeveledSource`] rebuilds the default selection
//! when it changes. A level change keeps every stream's position: the next sources resume from
//! the last cursor the previous ones sent.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::{CollectionSection, Level, LevelSetting};
use crate::cursor::{Cursor, Cursors, StoredCursors, StreamId};
use crate::pipeline::Backoff;
use crate::record::Record;
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::source_stats::SourceRegistry;
use crate::unit_journals::{UnitJournals, WHOLE_JOURNAL};

/// How far back the measured rate looks.
pub const WINDOW: Duration = Duration::from_mins(5);
/// How often the rate is measured.
pub const SAMPLE: Duration = Duration::from_secs(10);
/// How long the rate stays over budget before the level steps down.
pub const STEP_DOWN_AFTER: Duration = Duration::from_mins(10);
/// How long the rate stays under [`HEADROOM_PERCENT`] of the budget before the level steps up.
pub const STEP_UP_AFTER: Duration = Duration::from_hours(1);
/// The share of the budget the rate must stay under to step up. Stepping up can double the
/// rate, so it waits until the higher level would fit.
pub const HEADROOM_PERCENT: u64 = 50;
/// The highest level the budget steps up to: the level `auto` starts at.
const CEILING: Level = LevelSetting::Auto.start();
/// Streams the heartbeat lists, busiest first.
const TOP_STREAMS: usize = 10;
/// Envelopes buffered between the default selection's sources and the pipeline.
const CHILD_CHANNEL: usize = 64;

/// What one measurement changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The rate went over the budget.
    Over,
    /// The rate stayed over the budget, and the level stepped down.
    Down {
        /// The level before.
        from: Level,
        /// The level now.
        to: Level,
    },
    /// The rate stayed over the budget at `low`, with no level left to step to.
    AtLowest,
    /// The rate stayed well under the budget, and the level stepped up.
    Up {
        /// The level before.
        from: Level,
        /// The level now.
        to: Level,
    },
}

/// Whether this platform's default selection changes with the level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Each level detects different sources, so the budget can step.
    ByLevel,
    /// Every level detects the same sources, so the budget only reports.
    Fixed,
}

/// When the level steps, decided from one measured rate after another.
#[derive(Debug, Clone)]
pub struct Steps {
    level: Level,
    pinned: bool,
    selection: Selection,
    budget: Option<u64>,
    over_since: Option<Instant>,
    told: bool,
    told_lowest: bool,
    headroom_since: Option<Instant>,
}

impl Steps {
    /// Steps for `setting` under `budget` events per second. No budget, or a [`Selection::Fixed`]
    /// selection, never steps.
    #[must_use]
    pub const fn new(setting: LevelSetting, budget: Option<u64>, selection: Selection) -> Self {
        Self {
            level: setting.start(),
            pinned: !matches!(setting, LevelSetting::Auto),
            selection,
            budget,
            over_since: None,
            told: false,
            told_lowest: false,
            headroom_since: None,
        }
    }

    /// The level in force.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// Goes back to `level` after a step whose sources could not run, and starts both holds again.
    pub const fn keep(&mut self, level: Level) {
        self.level = level;
        self.over_since = None;
        self.headroom_since = None;
    }

    /// Takes the rate measured at `now`, and says what changed.
    pub fn observe(&mut self, now: Instant, eps: u64) -> Option<Change> {
        let budget = self.budget?;
        if self.pinned || self.selection == Selection::Fixed {
            return None;
        }
        if eps > budget {
            self.headroom_since = None;
            let since = *self.over_since.get_or_insert(now);
            if !self.told {
                self.told = true;
                return Some(Change::Over);
            }
            if now.duration_since(since) < STEP_DOWN_AFTER {
                return None;
            }
            let Some(to) = self.level.lower() else {
                let first = !self.told_lowest;
                self.told_lowest = true;
                return first.then_some(Change::AtLowest);
            };
            let from = std::mem::replace(&mut self.level, to);
            self.over_since = Some(now);
            return Some(Change::Down { from, to });
        }
        self.over_since = None;
        self.told = false;
        self.told_lowest = false;
        let roomy = eps.saturating_mul(100) < budget.saturating_mul(HEADROOM_PERCENT);
        if !roomy || self.level >= CEILING {
            self.headroom_since = None;
            return None;
        }
        let since = *self.headroom_since.get_or_insert(now);
        if now.duration_since(since) < STEP_UP_AFTER {
            return None;
        }
        let to = self.level.higher()?;
        let from = std::mem::replace(&mut self.level, to);
        self.headroom_since = Some(now);
        Some(Change::Up { from, to })
    }
}

/// Records the default selection sent, per stream, since start.
#[derive(Debug, Default)]
pub struct Meter {
    counts: Mutex<HashMap<StreamId, u64>>,
}

impl Meter {
    /// Counts one record on `stream`.
    pub fn add(&self, stream: &StreamId) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(stream) {
            *count += 1;
        } else {
            counts.insert(stream.clone(), 1);
        }
    }

    /// Stops counting a stream whose file is gone.
    fn forget(&self, stream: &StreamId) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.remove(stream);
    }

    fn snapshot(&self) -> HashMap<StreamId, u64> {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Counts taken over the last [`WINDOW`].
#[derive(Debug, Default)]
struct Window {
    samples: VecDeque<(Instant, HashMap<StreamId, u64>)>,
}

impl Window {
    /// Adds the counts at `now`, and returns the total rate and the busiest streams' rates.
    fn push(&mut self, now: Instant, counts: HashMap<StreamId, u64>) -> (u64, Vec<(String, u64)>) {
        self.samples.push_back((now, counts));
        while self
            .samples
            .get(1)
            .is_some_and(|(at, _)| now.duration_since(*at) >= WINDOW)
        {
            self.samples.pop_front();
        }
        let (Some((first_at, first)), Some((_, last))) =
            (self.samples.front(), self.samples.back())
        else {
            return (0, Vec::new());
        };
        let millis = u64::try_from(now.duration_since(*first_at).as_millis()).unwrap_or(u64::MAX);
        if millis == 0 {
            return (0, Vec::new());
        }
        let rate = |sent: u64| sent.saturating_mul(1000) / millis;
        let mut streams: Vec<(String, u64)> = last
            .iter()
            .map(|(stream, n)| {
                let sent = n.saturating_sub(first.get(stream).copied().unwrap_or(0));
                (stream.0.clone(), sent)
            })
            .collect();
        let total = rate(streams.iter().map(|(_, sent)| sent).sum());
        streams.retain(|(_, sent)| *sent > 0);
        streams.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        streams.truncate(TOP_STREAMS);
        let streams = streams
            .into_iter()
            .map(|(stream, sent)| (stream, rate(sent)))
            .collect();
        (total, streams)
    }
}

/// The last level step, for the heartbeat.
#[derive(Debug, Clone, Serialize)]
struct LastStep {
    from: String,
    to: String,
    at: String,
    reason: String,
}

/// The heartbeat's `collection` field.
#[derive(Debug, Clone, Serialize)]
struct Report {
    level: String,
    pinned: bool,
    budget_eps: Option<u64>,
    eps: u64,
    over_budget: bool,
    streams: BTreeMap<String, u64>,
    last_step: Option<LastStep>,
}

/// Measures the default selection and decides its level.
pub struct LevelControl {
    level: watch::Sender<Level>,
    meter: Arc<Meter>,
    report: Mutex<Report>,
    steps: Mutex<Steps>,
}

impl LevelControl {
    /// The control for `collection` on a platform whose default selection is `selection`, at its
    /// start level.
    #[must_use]
    pub fn new(collection: &CollectionSection, selection: Selection) -> Arc<Self> {
        let steps = Steps::new(collection.level, collection.budget.eps, selection);
        if selection == Selection::Fixed && collection.budget.eps.is_some() {
            tracing::warn!(
                "collection.budget cannot step the level here: this platform detects the same sources at every level, so the heartbeat only reports the volume"
            );
        }
        let report = Report {
            level: steps.level().to_string(),
            pinned: steps.pinned,
            budget_eps: collection.budget.eps,
            eps: 0,
            over_budget: false,
            streams: BTreeMap::new(),
            last_step: None,
        };
        Arc::new(Self {
            level: watch::Sender::new(steps.level()),
            meter: Arc::default(),
            report: Mutex::new(report),
            steps: Mutex::new(steps),
        })
    }

    /// Follows the level in force.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Level> {
        self.level.subscribe()
    }

    /// Where the default selection's records are counted.
    #[must_use]
    pub fn meter(&self) -> Arc<Meter> {
        Arc::clone(&self.meter)
    }

    /// The level, whether it is pinned, the budget, the measured rates and the last step.
    #[must_use]
    pub fn report(&self) -> serde_json::Value {
        let report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        serde_json::to_value(&*report).unwrap_or_default()
    }

    /// Puts back `level` after a step to another level failed to build its sources, so the
    /// heartbeat reports the level running.
    fn keep(&self, level: Level) {
        self.steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keep(level);
        let mut report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        report.level = level.to_string();
        if let Some(step) = &mut report.last_step {
            step.reason
                .push_str(", not applied: its sources could not be built");
        }
        drop(report);
        self.level.send_replace(level);
    }

    /// Measures every [`SAMPLE`] and steps the level until `shutdown`.
    pub fn spawn(self: &Arc<Self>, shutdown: CancellationToken) -> JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut window = Window::default();
            let mut ticker = tokio::time::interval(SAMPLE);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    now = ticker.tick() => me.measure(&mut window, now),
                }
            }
        })
    }

    fn measure(&self, window: &mut Window, now: Instant) {
        let (eps, streams) = window.push(now, self.meter.snapshot());
        let mut steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        let change = steps.observe(now, eps);
        let level = steps.level();
        let budget = steps.budget;
        drop(steps);
        let mut report = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        report.eps = eps;
        report.over_budget = budget.is_some_and(|b| eps > b);
        report.streams = streams.into_iter().collect();
        report.level = level.to_string();
        let budget = budget.unwrap_or_default();
        let reason = match change {
            None => return,
            Some(Change::Over) => {
                tracing::warn!(eps, budget_eps = budget, %level, "collection is over its load budget; the level steps down if it stays over for 10 minutes");
                return;
            }
            Some(Change::AtLowest) => {
                tracing::warn!(
                    eps,
                    budget_eps = budget,
                    "collection is over its load budget at level low, the lowest"
                );
                return;
            }
            Some(Change::Down { from, to }) => {
                tracing::warn!(%from, %to, eps, budget_eps = budget, "collection level stepped down: over the load budget for 10 minutes");
                (
                    from,
                    to,
                    format!("{eps} eps over the budget of {budget} for 10 minutes"),
                )
            }
            Some(Change::Up { from, to }) => {
                tracing::info!(%from, %to, eps, budget_eps = budget, "collection level stepped up: under half the load budget for 1 hour");
                (
                    from,
                    to,
                    format!("{eps} eps under half the budget of {budget} for 1 hour"),
                )
            }
        };
        let (from, to, reason) = reason;
        report.last_step = Some(LastStep {
            from: from.to_string(),
            to: to.to_string(),
            at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            reason,
        });
        drop(report);
        self.level.send_replace(to);
    }
}

/// Builds the default selection's sources at a level.
pub type BuildLevel = Arc<dyn Fn(Level) -> Result<Vec<Arc<dyn Source>>, String> + Send + Sync>;

/// The sources of each level run so far.
type Built = Arc<Mutex<BTreeMap<Level, Vec<Arc<dyn Source>>>>>;

/// The default selection, rebuilt at each level [`LevelControl`] sets.
pub struct LeveledSource {
    control: Arc<LevelControl>,
    build: BuildLevel,
    /// The sources of each level run so far. A stream none of them owns starts fresh.
    built: Built,
    /// Told which sources run.
    journals: UnitJournals,
}

impl LeveledSource {
    /// The default selection under `control`, given its sources at the start level.
    #[must_use]
    pub fn new(control: Arc<LevelControl>, build: BuildLevel, start: Vec<Arc<dyn Source>>) -> Self {
        let level = *control.subscribe().borrow();
        Self {
            control,
            build,
            built: Arc::new(Mutex::new(BTreeMap::from([(level, start)]))),
            journals: UnitJournals::default(),
        }
    }

    /// Tells `journals` which sources run, from the start and at each change of level.
    #[must_use]
    pub fn telling(mut self, journals: UnitJournals) -> Self {
        let built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(start) = built.values().next() {
            journals.running(start);
        }
        drop(built);
        self.journals = journals;
        self
    }
}

impl Source for LeveledSource {
    fn name(&self) -> &'static str {
        "default"
    }

    fn owns(&self, stream: &StreamId) -> bool {
        self.built
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .flatten()
            .any(|s| s.owns(stream))
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run {
            build: Arc::clone(&self.build),
            built: Arc::clone(&self.built),
            journals: self.journals.clone(),
            control: Arc::clone(&self.control),
            meter: self.control.meter(),
            cursors: ctx.cursors,
            stored: ctx.stored,
            out: ctx.out,
            start_no: ctx.start_no,
            shutdown: ctx.shutdown,
            registry: ctx.registry,
        };
        let level = self.control.subscribe();
        tokio::spawn(run.run(level))
    }
}

/// The pipeline went away.
struct Closed;

/// One source of the running level.
struct Child {
    source: Arc<dyn Source>,
    started: Instant,
    backoff: Backoff,
    /// When it starts again, after it stopped on its own.
    again_at: Option<Instant>,
}

/// The sources of the running level. One that fails starts again alone, and the others read on.
struct Children {
    each: Vec<Child>,
    /// Each task gives its place in `each` with how it ended.
    tasks: JoinSet<(usize, Result<(), SourceError>)>,
    stop: CancellationToken,
}

impl Children {
    /// The next child to start again, and when.
    fn next_again(&self) -> Option<(Instant, usize)> {
        let waiting = self.each.iter().enumerate();
        waiting
            .filter_map(|(i, child)| child.again_at.map(|at| (at, i)))
            .min()
    }
}

/// Waits for the child `next` names, or for ever when none waits.
async fn due(next: Option<(Instant, usize)>) -> usize {
    match next {
        Some((at, i)) => {
            tokio::time::sleep_until(at).await;
            i
        }
        None => future::pending().await,
    }
}

/// One start of a [`LeveledSource`].
struct Run {
    build: BuildLevel,
    built: Built,
    journals: UnitJournals,
    control: Arc<LevelControl>,
    meter: Arc<Meter>,
    /// The last cursor sent on each stream, which the next level's sources resume from.
    cursors: Cursors,
    stored: StoredCursors,
    out: mpsc::Sender<Envelope>,
    start_no: u32,
    shutdown: CancellationToken,
    registry: Arc<SourceRegistry>,
}

impl Run {
    async fn run(mut self, mut level: watch::Receiver<Level>) -> Result<(), SourceError> {
        let mut at = *level.borrow_and_update();
        let mut sources = self.sources_at(at).map_err(|message| failed(&message))?;
        // The level may have changed since the run before this one ended.
        self.journals.running(&sources);
        let (tx, mut rx) = mpsc::channel(CHILD_CHANNEL);
        let mut children = self.start(&sources, &tx);
        let outcome = loop {
            let next = children.next_again();
            tokio::select! {
                () = self.shutdown.cancelled() => break Ok(()),
                Some(envelope) = rx.recv() => {
                    if self.forward(envelope).await.is_err() {
                        break Ok(());
                    }
                }
                Ok(()) = level.changed() => {
                    let to = *level.borrow_and_update();
                    if to == at {
                        continue;
                    }
                    let next = match self.sources_at(to) {
                        Ok(next) if !next.is_empty() => next,
                        Ok(_) => {
                            tracing::warn!(level = %to, kept = %at, "level change skipped: it detects no sources");
                            self.control.keep(at);
                            continue;
                        }
                        Err(why) => {
                            tracing::warn!(level = %to, kept = %at, %why, "level change skipped: its sources cannot be built");
                            self.control.keep(at);
                            continue;
                        }
                    };
                    children.stop.cancel();
                    if self.drain(&mut rx, &mut children.tasks).await.is_err() {
                        break Ok(());
                    }
                    tracing::info!(from = %at, %to, sources = next.len(), "default selection restarted at the new level");
                    (at, sources) = (to, next);
                    self.journals.running(&sources);
                    children = self.start(&sources, &tx);
                }
                Some(ended) = children.tasks.join_next() => {
                    if self.shutdown.is_cancelled() {
                        break Ok(());
                    }
                    match ended {
                        Ok((i, ended)) => self.wait_to_restart(&mut children.each[i], ended),
                        Err(e) => break Err(failed(&format!("a source of the default selection ended abnormally: {e}"))),
                    }
                }
                i = due(next) => {
                    if self.shutdown.is_cancelled() {
                        break Ok(());
                    }
                    // What it sent before it failed moves its cursor first, or it is read twice.
                    let mut closed = false;
                    for _ in 0..rx.len() {
                        if let Ok(envelope) = rx.try_recv() {
                            closed |= self.forward(envelope).await.is_err();
                        }
                    }
                    if closed {
                        break Ok(());
                    }
                    self.spawn(i, &mut children, &tx);
                }
            }
        };
        children.stop.cancel();
        drop(rx);
        while children.tasks.join_next().await.is_some() {}
        outcome
    }

    /// The sources at `level`, built the first time it runs.
    fn sources_at(&self, level: Level) -> Result<Vec<Arc<dyn Source>>, String> {
        if let Some(sources) = self
            .built
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&level)
        {
            return Ok(sources.clone());
        }
        let sources = (self.build)(level)?;
        if !sources.is_empty() {
            self.built
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(level, sources.clone());
        }
        Ok(sources)
    }

    fn start(&self, sources: &[Arc<dyn Source>], tx: &mpsc::Sender<Envelope>) -> Children {
        let child = |source: &Arc<dyn Source>| Child {
            source: Arc::clone(source),
            started: Instant::now(),
            backoff: self.registry.backoff(),
            again_at: None,
        };
        let mut children = Children {
            each: sources.iter().map(child).collect(),
            tasks: JoinSet::new(),
            stop: self.shutdown.child_token(),
        };
        for i in 0..sources.len() {
            self.spawn(i, &mut children, tx);
        }
        children
    }

    /// Starts child `i` from the last cursors sent, under the number the whole selection started
    /// with: a higher one would have the pipeline drop what it still holds of this stream.
    fn spawn(&self, i: usize, children: &mut Children, tx: &mpsc::Sender<Envelope>) {
        let child = &mut children.each[i];
        child.started = Instant::now();
        child.again_at = None;
        let source = Arc::clone(&child.source);
        let handle = source.spawn(SourceCtx {
            cursors: self
                .cursors
                .iter()
                .filter(|(stream, _)| source.owns(stream))
                .map(|(s, c)| (s.clone(), c.clone()))
                .collect(),
            stored: self.stored.clone(),
            out: tx.clone(),
            shutdown: children.stop.clone(),
            start_no: self.start_no,
            registry: Arc::clone(&self.registry),
        });
        let name = source.name().to_owned();
        children.tasks.spawn(async move {
            let ended = handle.await.unwrap_or_else(|e| {
                Err(SourceError {
                    source_name: name,
                    message: format!("ended abnormally: {e}"),
                })
            });
            (i, ended)
        });
    }

    /// Counts how `child` stopped, and says when it starts again.
    fn wait_to_restart(&self, child: &mut Child, ended: Result<(), SourceError>) {
        let (name, why) = match ended {
            Ok(()) => (
                child.source.name().to_owned(),
                "stopped without being asked to".to_owned(),
            ),
            Err(e) => (e.source_name, e.message),
        };
        tracing::error!(source = %name, %why, "a source of the default selection stopped; restarting it");
        self.registry.note_restart(&name, &why);
        child.again_at = Some(Instant::now() + child.backoff.after_run(child.started.elapsed()));
    }

    /// Sends what the stopping sources still send, until every one has stopped.
    async fn drain(
        &mut self,
        rx: &mut mpsc::Receiver<Envelope>,
        children: &mut JoinSet<(usize, Result<(), SourceError>)>,
    ) -> Result<(), Closed> {
        loop {
            tokio::select! {
                Some(envelope) = rx.recv() => self.forward(envelope).await?,
                ended = children.join_next() => match ended {
                    None => break,
                    Some(Ok((_, Err(e)))) => tracing::warn!(error = %e, "a source failed as it stopped for a level change"),
                    Some(_) => {}
                },
            }
        }
        while let Ok(envelope) = rx.try_recv() {
            self.forward(envelope).await?;
        }
        Ok(())
    }

    async fn forward(&mut self, envelope: Envelope) -> Result<(), Closed> {
        if let Some(record) = &envelope.record
            && !is_at_every_level(&envelope.stream, record)
        {
            self.meter.add(&envelope.stream);
        }
        if envelope.cursor.is_forget() {
            self.meter.forget(&envelope.stream);
        }
        remember(&mut self.cursors, &envelope.stream, &envelope.cursor);
        self.out.send(envelope).await.map_err(|_| Closed)
    }
}

/// Whether a lower level would not stop `record`, so the budget leaves it out: another host
/// forwarded it, or it is a discovered service's, which the source of the whole journal sends on
/// its own `stream`.
fn is_at_every_level(stream: &StreamId, record: &Record) -> bool {
    if record.stamp.host.via.is_some() {
        return true;
    }
    let reader = stream.0.split_once(':').map(|(_, name)| name);
    reader == Some(WHOLE_JOURNAL) && record.stamp.source.name != WHOLE_JOURNAL
}

fn remember(cursors: &mut Cursors, stream: &StreamId, cursor: &Cursor) {
    if cursor.is_forget() {
        cursors.remove(stream);
    } else if let Some(kept) = cursors.get_mut(stream) {
        kept.clone_from(cursor);
    } else {
        cursors.insert(stream.clone(), cursor.clone());
    }
}

fn failed(message: &str) -> SourceError {
    SourceError {
        source_name: "default".into(),
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JournaldSection, SourceSection};

    const MIN: Duration = Duration::from_mins(1);

    /// The source of the whole journal, by name alone.
    struct Whole;

    impl Source for Whole {
        fn name(&self) -> &'static str {
            WHOLE_JOURNAL
        }

        fn owns(&self, _: &StreamId) -> bool {
            false
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            tokio::spawn(async move {
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_run_says_which_sources_the_level_it_starts_at_runs() {
        let whole = serde_json::json!({ "name": WHOLE_JOURNAL });
        let mut whole: JournaldSection = serde_json::from_value(whole).unwrap();
        whole.unit_journals = Some(UnitJournals::default());
        let journals = UnitJournals::default();
        journals.share([&mut SourceSection::Journald(whole)]);
        let mut reader = journals.reader();
        let control = LevelControl::new(&CollectionSection::default(), Selection::ByLevel);
        let build: BuildLevel = Arc::new(|_| Ok(Vec::new()));
        let source = LeveledSource::new(Arc::clone(&control), build, vec![Arc::new(Whole)])
            .telling(journals);
        assert!(*reader.borrow_and_update());

        control.level.send_replace(Level::Low);
        let shutdown = CancellationToken::new();
        let running = source.spawn(SourceCtx {
            cursors: Cursors::new(),
            stored: StoredCursors::default(),
            out: mpsc::channel(1).0,
            shutdown: shutdown.clone(),
            start_no: 2,
            registry: Arc::default(),
        });
        let told = tokio::time::timeout(Duration::from_secs(10), reader.changed()).await;
        told.expect("a run that starts at `low` says no source reads the journal")
            .unwrap();
        assert!(!*reader.borrow());
        shutdown.cancel();
        running.await.unwrap().unwrap();
    }

    #[test]
    fn the_budget_leaves_out_what_a_lower_level_would_not_stop() {
        // (stream, source, forwarding host, left out)
        let cases = [
            ("journald:system", "system", None, false),
            ("journald:system", "nginx-journal", None, true),
            // Another source's records count, whatever they are named.
            ("file:app:1", "app", None, false),
            ("windows_event_log:default:Security", "default", None, false),
            (
                "windows_event_log:default:ForwardedEvents",
                "default",
                Some("collector"),
                true,
            ),
        ];
        for (stream, name, via, is_out) in cases {
            let mut record = crate::record::tests_support::record("m");
            let mut stamp = (*record.stamp).clone();
            stamp.source.name = name.into();
            stamp.host.via = via.map(str::to_owned);
            record.stamp = crate::record::Interned::new(stamp);
            let got = is_at_every_level(&StreamId(stream.into()), &record);
            assert_eq!(got, is_out, "{stream} {name}");
        }
    }

    #[test]
    fn a_stream_that_is_gone_is_neither_counted_nor_resumed() {
        let (stream, meter) = (StreamId("file:app:1".into()), Meter::default());
        let mut cursors = Cursors::new();
        meter.add(&stream);
        remember(&mut cursors, &stream, &Cursor(vec![7].into()));
        assert_eq!((meter.snapshot().len(), cursors.len()), (1, 1));

        meter.forget(&stream);
        remember(&mut cursors, &stream, &Cursor::forget());
        assert_eq!((meter.snapshot().len(), cursors.len()), (0, 0));
    }

    /// A name, the setting and the platform's selection, the budget, the rates, and the level and change after each.
    type Case = (
        &'static str,
        (LevelSetting, Selection),
        Option<u64>,
        Vec<(Duration, u64)>,
        Vec<(Level, Option<Change>)>,
    );

    /// Rates measured one after another, each `after` the one before.
    fn run(
        (setting, selection): (LevelSetting, Selection),
        budget: Option<u64>,
        rates: &[(Duration, u64)],
    ) -> Vec<(Level, Option<Change>)> {
        let mut steps = Steps::new(setting, budget, selection);
        let mut now = Instant::now();
        rates
            .iter()
            .map(|&(after, eps)| {
                now += after;
                let change = steps.observe(now, eps);
                (steps.level(), change)
            })
            .collect()
    }

    #[test]
    fn the_level_steps_as_the_design_says() {
        use Change::{AtLowest, Down, Over, Up};
        use Level::{High, Low, Medium};
        let over = 2000;
        let under = 900;
        let roomy = 400;
        let cases: [Case; 9] = [
            (
                "over past the hold steps down, warning first",
                (LevelSetting::Auto, Selection::ByLevel),
                Some(1000),
                vec![(MIN, over), (9 * MIN, over), (MIN, over)],
                vec![
                    (Medium, Some(Over)),
                    (Medium, None),
                    (
                        Low,
                        Some(Down {
                            from: Medium,
                            to: Low,
                        }),
                    ),
                ],
            ),
            (
                "never below low",
                (LevelSetting::Auto, Selection::ByLevel),
                Some(1000),
                vec![
                    (MIN, over),
                    (10 * MIN, over),
                    (10 * MIN, over),
                    (10 * MIN, over),
                ],
                vec![
                    (Medium, Some(Over)),
                    (
                        Low,
                        Some(Down {
                            from: Medium,
                            to: Low,
                        }),
                    ),
                    (Low, Some(AtLowest)),
                    (Low, None),
                ],
            ),
            (
                "dipping under restarts the hold",
                (LevelSetting::Auto, Selection::ByLevel),
                Some(1000),
                vec![(MIN, over), (8 * MIN, under), (MIN, over), (8 * MIN, over)],
                vec![
                    (Medium, Some(Over)),
                    (Medium, None),
                    (Medium, Some(Over)),
                    (Medium, None),
                ],
            ),
            (
                "an hour of headroom steps back up, to medium and no higher",
                (LevelSetting::Auto, Selection::ByLevel),
                Some(1000),
                vec![
                    (MIN, over),
                    (10 * MIN, over),
                    (MIN, roomy),
                    (60 * MIN, roomy),
                    (60 * MIN, roomy),
                ],
                vec![
                    (Medium, Some(Over)),
                    (
                        Low,
                        Some(Down {
                            from: Medium,
                            to: Low,
                        }),
                    ),
                    (Low, None),
                    (
                        Medium,
                        Some(Up {
                            from: Low,
                            to: Medium,
                        }),
                    ),
                    (Medium, None),
                ],
            ),
            (
                "under budget but over half is not headroom",
                (LevelSetting::Auto, Selection::ByLevel),
                Some(1000),
                vec![
                    (MIN, over),
                    (10 * MIN, over),
                    (MIN, under),
                    (60 * MIN, under),
                ],
                vec![
                    (Medium, Some(Over)),
                    (
                        Low,
                        Some(Down {
                            from: Medium,
                            to: Low,
                        }),
                    ),
                    (Low, None),
                    (Low, None),
                ],
            ),
            (
                "a pinned level never steps",
                (LevelSetting::High, Selection::ByLevel),
                Some(1000),
                vec![
                    (MIN, over),
                    (60 * MIN, over),
                    (MIN, roomy),
                    (120 * MIN, roomy),
                ],
                vec![(High, None), (High, None), (High, None), (High, None)],
            ),
            (
                "pinned low never steps up",
                (LevelSetting::Low, Selection::ByLevel),
                Some(1000),
                vec![(MIN, roomy), (120 * MIN, roomy)],
                vec![(Low, None), (Low, None)],
            ),
            (
                "no budget never steps",
                (LevelSetting::Auto, Selection::ByLevel),
                None,
                vec![(MIN, over), (60 * MIN, over)],
                vec![(Medium, None), (Medium, None)],
            ),
            (
                "a platform that detects the same sources at every level never steps",
                (LevelSetting::Auto, Selection::Fixed),
                Some(1000),
                vec![
                    (MIN, over),
                    (60 * MIN, over),
                    (MIN, roomy),
                    (120 * MIN, roomy),
                ],
                vec![
                    (Medium, None),
                    (Medium, None),
                    (Medium, None),
                    (Medium, None),
                ],
            ),
        ];
        for (name, setting, budget, rates, want) in cases {
            assert_eq!(run(setting, budget, &rates), want, "{name}");
        }
    }

    #[test]
    fn the_rate_is_over_the_window_and_per_stream() {
        let start = Instant::now();
        let mut window = Window::default();
        let counts =
            |a: u64, b: u64| HashMap::from([(StreamId("a".into()), a), (StreamId("b".into()), b)]);
        assert_eq!(window.push(start, counts(0, 0)), (0, Vec::new()));
        let (total, streams) = window.push(start + Duration::from_secs(10), counts(1000, 10));
        assert_eq!(total, 101);
        assert_eq!(streams, vec![("a".to_owned(), 100), ("b".to_owned(), 1)]);
        // Past the window, the oldest sample drops out: 6000 more over 5 minutes from 10 s.
        let (total, _) = window.push(start + WINDOW + Duration::from_secs(10), counts(31_000, 10));
        assert_eq!(total, 100);
    }
}
