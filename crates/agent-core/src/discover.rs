// Project:   hyperi-agent
// File:      crates/agent-core/src/discover.rs
// Purpose:   Finds catalogue services on this host and the logs each one writes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Finds catalogue services on this host and the logs each one writes.
//!
//! A service is found in three steps, and no log path is assumed: is it installed, where is
//! its config, and which logs does that config name. An override replaces step 2 or step 3.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::catalogue::{Catalogue, Entry, Origin};
use crate::config::{
    DiscoverSection, FileSection, FilterActionSection, FilterSection, JournaldSection,
    SourceSection,
};
use crate::cursor::{Cursor, Cursors, StreamId};
use crate::filter::RecordFilter;
use crate::hashes::value_hash;
use crate::pipeline::{Supervisor, supervise};
use crate::platform::Detected;
use crate::record::Interned;
use crate::service_metrics::Target;
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::tags::{self, Dataset};
use crate::unit_journals::{Entries, UnitJournal, UnitJournals, WHOLE_JOURNAL};

/// What follows a service's id in the line that says the host does not have it.
const NOT_INSTALLED: &str = ": not installed";

/// One installed copy of a service: the host's only one, or a named instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The instance name, where a host can run several.
    pub instance: Option<String>,
    /// How it was found, for `validate --explain`.
    pub detail: String,
}

/// A log a service writes, labelled so its source keeps one name across restarts.
#[derive(Debug, Clone)]
pub struct LogSource {
    /// Short label, such as `w3c` or `errorlog`.
    pub part: String,
    /// What reads it. Discovery sets its name.
    pub section: SourceSection,
    /// The places in the definition of the logs it holds, whose rules it takes. Empty for the one
    /// labelled `part`.
    pub logs: Vec<usize>,
}

/// Why a look found nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// Why, for the log.
    pub why: String,
    /// All it could be in was read, so there is none rather than none that could be found.
    pub is_sure: bool,
    /// All it could be is a log a container runtime writes for its containers.
    pub in_containers: bool,
}

impl Missing {
    /// There is none.
    #[must_use]
    pub fn sure(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            is_sure: true,
            in_containers: false,
        }
    }
}

impl From<String> for Missing {
    fn from(why: String) -> Self {
        Self {
            why,
            is_sure: false,
            in_containers: false,
        }
    }
}

impl From<Missing> for String {
    fn from(missing: Missing) -> Self {
        missing.why
    }
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// What step 3 read out of one copy's config.
#[derive(Debug, Default)]
pub struct Logs {
    /// The logs to read.
    pub sources: Vec<LogSource>,
    /// A line per file or folder the config names that the agent would not read, and why.
    pub refused: Vec<String>,
    /// The same for the logs a container runtime writes for its containers.
    pub refused_in_containers: Vec<String>,
}

impl From<Vec<LogSource>> for Logs {
    fn from(sources: Vec<LogSource>) -> Self {
        Self {
            sources,
            ..Self::default()
        }
    }
}

/// `text` as a literal in a glob, so a folder named `[old]` is not read as a class.
#[must_use]
pub fn escape_glob(text: &str) -> String {
    glob::Pattern::escape(text)
}

/// A service in the catalogue, as one OS finds it.
pub trait Service: Send + Sync {
    /// The catalogue id.
    fn id(&self) -> &str;

    /// Step 1: each installed copy.
    ///
    /// # Errors
    ///
    /// Why the host has none, or why that can't be told.
    fn installed(&self) -> Result<Vec<Installed>, Missing>;

    /// Why the host may have more copies than [`Self::installed`] gives.
    fn unlisted(&self) -> Option<String> {
        None
    }

    /// Step 2: where this copy's config is, read from the service's own registration.
    ///
    /// # Errors
    ///
    /// Why it could not be found.
    fn config_of(&self, installed: &Installed) -> Result<PathBuf, String>;

    /// Whether this copy started with a value of its own for `setting`, or for any TLS setting,
    /// or with another config than `config`: which, or why that can't be told.
    fn overridden(
        &self,
        _installed: &Installed,
        _config: &Path,
        _setting: Option<&str>,
    ) -> Option<String> {
        None
    }

    /// Step 3: the logs this copy writes, read out of its config.
    ///
    /// # Errors
    ///
    /// Why the config gives none. It is sure where a running source of it must stop.
    fn logs_from(&self, installed: &Installed, config: &Path) -> Result<Logs, Missing>;

    /// The dataset of the log labelled `part`.
    fn dataset_of(&self, part: &str) -> Interned<Dataset> {
        tags::service_or_custom(self.id(), part)
    }

    /// Where this copy's metrics are read, from its config or the one at `config` in its place.
    /// None when the agent reads no metrics from this service, and an error says why this copy
    /// offers none.
    fn metrics(
        &self,
        _installed: &Installed,
        _config: Option<&Path>,
    ) -> Option<Result<Target, Missing>> {
        None
    }

    /// The filter rules of `log` under the named profile, or `None` when the service has no
    /// profiles.
    fn filters_for(&self, _log: &LogSource, _profile: &str) -> Option<Vec<FilterSection>> {
        None
    }
}

/// The most kept of the logs and journals that went. An account that can add copies of its service
/// and take them away would otherwise fill the memory.
const MOST_KEPT: usize = 256;

/// The copies of a service a source reads, or a look couldn't tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Copies {
    /// Each one.
    All,
    /// The one with this instance name, or the one without any.
    One(Option<String>),
}

/// Whose a source is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Owner {
    /// The catalogue id.
    service: String,
    copies: Copies,
}

impl Owner {
    fn holds(&self, other: &Self) -> bool {
        self.service == other.service && (self.copies == Copies::All || self.copies == other.copies)
    }
}

/// What one pass over the selected services found.
#[derive(Debug, Default)]
pub struct Report {
    /// Sources to run, each with why.
    pub found: Vec<Detected>,
    /// One line per service or copy skipped, naming the step that failed.
    pub skipped: Vec<String>,
    /// One line per service with logs a setting leaves out, naming the setting.
    pub left_out: Vec<String>,
    /// One line per selected service a site definition defines, naming its file.
    pub defined: Vec<String>,
}

/// A source to run and whose it is.
#[derive(Debug, Clone)]
struct Wanted {
    found: Detected,
    owner: Owner,
}

impl Wanted {
    /// Takes the units of the journal `now` out of this one.
    fn leave_units(&mut self, now: &Self) {
        if let (SourceSection::Journald(was), SourceSection::Journald(now)) =
            (&mut self.found.section, &now.found.section)
        {
            let (mut units, now) = (was.unit_names(), now.unit_names());
            units.retain(|unit| !now.contains(unit));
            was.units = units;
        }
    }
}

/// What the three steps gave.
#[derive(Debug, Default)]
struct Look {
    wanted: Vec<Wanted>,
    /// As in [`Report::skipped`].
    skipped: Vec<String>,
    /// As in [`Report::left_out`].
    left_out: Vec<String>,
    /// Each service or copy that couldn't be looked at, or whose config gave no log. A source of
    /// one that is already running reads on.
    unsure: Vec<Owner>,
}

/// Runs the three steps for every selected service this OS can find, and names the selected
/// services of `catalogue` it cannot.
///
/// A log whose source name is in `taken`, the names the config lists, is left to the listed source.
#[must_use]
#[expect(
    clippy::implicit_hasher,
    reason = "every set of names here has the standard hasher"
)]
pub fn discover(
    catalogue: &Catalogue,
    services: &[Arc<dyn Service>],
    section: &DiscoverSection,
    taken: &HashSet<String>,
) -> Report {
    let mut look = find_all(services, section, taken);
    Names::default().give(&mut look, taken);
    let mut report = Report {
        found: look.wanted.into_iter().map(|from| from.found).collect(),
        skipped: look.skipped,
        left_out: look.left_out,
        defined: Vec::new(),
    };
    let here: HashSet<&str> = services.iter().map(|s| s.id()).collect();
    let is_ours = |entry: &Entry| entry.os == std::env::consts::OS;
    let mut told = HashSet::new();
    for entry in catalogue.entries() {
        // One id can have a definition for each OS.
        let is_other_ones = !is_ours(entry)
            && (catalogue.entries().iter()).any(|other| other.id == entry.id && is_ours(other));
        let is_elsewhere = section.lists(&entry.id) && !here.contains(entry.id.as_str());
        if is_elsewhere && told.insert(&entry.id) {
            let oses: Vec<&str> = (catalogue.entries().iter())
                .filter(|other| other.id == entry.id)
                .map(|other| other.os.as_str())
                .collect();
            report.skipped.push(format!(
                "{}: {} runs on {}, not on this host",
                entry.id,
                entry.name,
                oses.join(" and ")
            ));
        }
        if let Origin::Site(path) = &entry.origin
            && section.selects(&entry.id)
            && !is_other_ones
        {
            let replaces = entry
                .replaces
                .as_ref()
                .map_or_else(String::new, |was| format!(", in place of the one {was}"));
            report.defined.push(format!(
                "{}: defined by {}{replaces}",
                entry.id,
                path.display()
            ));
        }
    }
    report
}

/// The three steps for every selected service in `services`.
fn find_all(
    services: &[Arc<dyn Service>],
    section: &DiscoverSection,
    taken: &HashSet<String>,
) -> Look {
    let mut look = Look::default();
    for service in services.iter().filter(|s| section.selects(s.id())) {
        find(service.as_ref(), section, taken, &mut look);
    }
    look
}

/// A source found so far.
#[derive(Debug, Serialize, Deserialize)]
struct Named {
    owner: Owner,
    /// The name its log asks for.
    plain: String,
    /// The hash of what it reads: its section without the name and the rules.
    reads: String,
    /// Empty until one is given.
    name: String,
}

/// The stream [`Names`] are stored under.
const NAMES: &str = "discover:names";

/// The sources found so far, those of the last look first and in its order. They are stored
/// beside the positions, so a log keeps its name and its positions whatever happens to the others.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Names(Vec<Named>);

impl Names {
    /// Those an earlier run stored, but for a name the config lists by now.
    fn stored(cursors: &Cursors, taken: &HashSet<String>) -> Self {
        let stored = cursors.get(&StreamId(NAMES.to_owned()));
        let mut names: Self = stored.map_or_else(Self::default, |Cursor(names)| {
            serde_json::from_slice(names).unwrap_or_else(|error| {
                tracing::warn!(%error, "the stored names of the discovered sources can't be read, so a numbered one may change");
                Self::default()
            })
        });
        names.0.retain(|had| !taken.contains(&had.name));
        names
    }

    fn to_cursor(&self) -> Cursor {
        Cursor(serde_json::to_vec(self).map_or_default(Bytes::from))
    }

    /// Gives each source of `look` a name of its own: the one it had, also where another copy of
    /// the service reads the log now or the log moved. Of those new to a name the last gets it,
    /// and each before it a number no other source has.
    fn give(&mut self, look: &mut Look, taken: &HashSet<String>) {
        let sources = look.wanted.iter();
        let mut asks: Vec<Named> = sources
            .map(|Wanted { found, owner }| {
                let mut reads = shape(&found.section);
                reads["name"] = serde_json::Value::Null;
                reads["filters"] = serde_json::Value::Null;
                Named {
                    owner: owner.clone(),
                    plain: found.section.name().to_owned(),
                    reads: value_hash(&reads),
                    name: String::new(),
                }
            })
            .collect();
        let is_told = |had: &Named| !look.unsure.iter().any(|at| at.holds(&had.owner));
        for pass in 0..3 {
            for ask in asks.iter_mut().filter(|ask| ask.name.is_empty()) {
                let was_it = self.0.iter().position(|had| {
                    let is_own = ask.owner == had.owner && ask.plain == had.plain;
                    let is_log = ask.owner.service == had.owner.service && ask.reads == had.reads;
                    match pass {
                        0 => is_own && is_log,
                        1 => is_log && is_told(had),
                        _ => is_own,
                    }
                });
                if let Some(at) = was_it {
                    ask.name = self.0.remove(at).name;
                }
            }
        }
        let known = asks.iter().chain(&self.0).map(|had| had.name.clone());
        let mut given: HashSet<String> = known.collect();
        let mut reserved: HashSet<String> = asks.iter().map(|ask| ask.plain.clone()).collect();
        reserved.extend(taken.iter().chain(&given).cloned());
        for ask in asks.iter_mut().rev().filter(|ask| ask.name.is_empty()) {
            let plain = &ask.plain;
            let name = if given.contains(plain) {
                let mut numbered = (2..).map(|n| format!("{plain}-{n}"));
                let free = numbered.find(|name| !reserved.contains(name));
                free.unwrap_or_default()
            } else {
                plain.clone()
            };
            given.insert(name.clone());
            reserved.insert(name.clone());
            ask.name = name;
        }
        for (source, ask) in look.wanted.iter_mut().zip(&asks) {
            source.found.section.set_name(ask.name.clone());
        }
        // The source of one that can't be told may still run under its name.
        let (gone, unsure): (Vec<_>, Vec<_>) = self.0.drain(..).partition(is_told);
        asks.extend(unsure);
        asks.extend(gone.into_iter().take(MOST_KEPT));
        self.0 = asks;
    }
}

/// The line of [`Report::left_out`] for the container logs of the copy called `base`.
fn left_out(base: &str) -> String {
    format!("{base}: its container logs are read with `discover.containers: true`")
}

/// Whether `section` reads what a container runtime writes for its containers.
const fn in_container(section: &SourceSection) -> bool {
    matches!(section, SourceSection::File(file) if file.format.is_container())
}

fn find(
    service: &dyn Service,
    section: &DiscoverSection,
    taken: &HashSet<String>,
    look: &mut Look,
) {
    let id = service.id();
    let overrides = section.overrides.get(id);
    let containers = section.reads_containers_of(id);
    let copies = match service.installed() {
        Ok(copies) if !copies.is_empty() => copies,
        Ok(_) => {
            look.skipped.push(format!("{id}{NOT_INSTALLED}"));
            return;
        }
        Err(Missing { why, is_sure, .. }) => {
            let said = if is_sure { NOT_INSTALLED } else { "" };
            look.skipped.push(format!("{id}{said}: {why}"));
            if !is_sure {
                look.unsure.push(Owner {
                    service: id.to_owned(),
                    copies: Copies::All,
                });
            }
            return;
        }
    };
    if let Some(why) = service.unlisted() {
        look.skipped
            .push(format!("{id}: there may be more of it: {why}"));
        look.unsure.push(Owner {
            service: id.to_owned(),
            copies: Copies::All,
        });
    }
    let filters = overrides.and_then(|o| o.filters.clone());
    let profile = overrides.and_then(|o| o.profile.as_deref());
    let dataset = overrides.and_then(|o| o.dataset.as_deref());
    if let Some(fixed) = overrides.filter(|o| !o.paths.is_empty()) {
        let details: Vec<&str> = copies.iter().map(|copy| copy.detail.as_str()).collect();
        let name = format!("{id}-files");
        if taken.contains(&name) {
            return;
        }
        let mut section = SourceSection::File(FileSection::new(name, fixed.paths.clone()));
        if let Some(filters) = filters {
            section.set_filters(filters);
        }
        if let Some(dataset) = dataset {
            section.set_dataset(Dataset::named(dataset));
        }
        let owner = Owner {
            service: id.to_owned(),
            copies: Copies::All,
        };
        let found = Detected {
            section,
            reason: format!("{}; paths from discover.overrides.{id}", details.join("; ")),
        };
        look.wanted.push(Wanted { found, owner });
        return;
    }
    // Two copies may name one log, as OpenVPN's instances can.
    let first = look.wanted.len();
    for copy in copies {
        let earlier = first..look.wanted.len();
        let base = copy
            .instance
            .as_ref()
            .map_or_else(|| id.to_owned(), |instance| format!("{id}-{instance}"));
        let owner = Owner {
            service: id.to_owned(),
            copies: Copies::One(copy.instance.clone()),
        };
        let config = overrides
            .and_then(|o| o.config.clone())
            .map_or_else(|| service.config_of(&copy), Ok);
        let config = match config {
            Ok(config) => config,
            Err(why) => {
                look.skipped.push(format!(
                    "{base}: installed, but its config was not found: {why}"
                ));
                look.unsure.push(owner);
                continue;
            }
        };
        match service.logs_from(&copy, &config) {
            Ok(logs) if !logs.sources.is_empty() => {
                look.skipped
                    .extend(logs.refused.iter().map(|line| format!("{base}: {line}")));
                if containers {
                    let refused = logs.refused_in_containers.iter();
                    look.skipped
                        .extend(refused.map(|line| format!("{base}: {line}")));
                }
                // One that couldn't be read gives no source to leave out.
                let mut is_left_out = !containers
                    && !logs.refused_in_containers.is_empty()
                    && !logs.sources.iter().any(|log| in_container(&log.section));
                for log in logs.sources {
                    let mut section = log.section.clone();
                    let name = format!("{base}-{}", log.part);
                    if taken.contains(&name) {
                        continue;
                    }
                    if !containers && in_container(&section) {
                        is_left_out = true;
                        continue;
                    }
                    section.set_name(name);
                    if let Some(dataset) = dataset {
                        section.set_dataset(Dataset::named(dataset));
                    } else if !section.is_named_journal() {
                        section.set_dataset(service.dataset_of(&log.part));
                    }
                    if let Some(filters) = &filters {
                        section.set_filters(filters.clone());
                    } else if let Some(profile) = profile
                        && let Some(rules) = service.filters_for(&log, profile)
                    {
                        section.set_filters(rules);
                    }
                    let what = if log.part == "log" {
                        "log".to_owned()
                    } else {
                        format!("{} log", log.part)
                    };
                    if let Some(by) = read_before(&mut section, &look.wanted[earlier.clone()]) {
                        look.skipped.push(format!(
                            "{base}: its {what} is not read twice: {by} reads it"
                        ));
                        continue;
                    }
                    let found = Detected {
                        section,
                        reason: format!("{}; {} names its {what}", copy.detail, config.display()),
                    };
                    let owner = owner.clone();
                    look.wanted.push(Wanted { found, owner });
                }
                if is_left_out {
                    look.left_out.push(left_out(&base));
                }
            }
            Ok(logs) => {
                look.skipped
                    .push(format!("{base}: {} names no log", config.display()));
                if !containers && !logs.refused_in_containers.is_empty() {
                    look.left_out.push(left_out(&base));
                }
                let nested = logs.refused_in_containers.iter().filter(|_| containers);
                let refused = logs.refused.iter().chain(nested);
                look.skipped
                    .extend(refused.map(|line| format!("{base}: {line}")));
            }
            Err(missing) if missing.in_containers && !containers => {
                look.left_out.push(left_out(&base));
            }
            Err(Missing { why, is_sure, .. }) => {
                look.skipped.push(format!(
                    "{base}: no log read from {}: {why}",
                    config.display()
                ));
                if !is_sure {
                    look.unsure.push(owner);
                }
            }
        }
    }
}

/// The source among `earlier` that reads all of what `section` does, so it is not read twice.
/// Files of `section` one of them reads are taken out of it.
fn read_before(section: &mut SourceSection, earlier: &[Wanted]) -> Option<String> {
    let mut by = None;
    for other in earlier.iter().map(|from| &from.found.section) {
        let all = if let (SourceSection::File(file), SourceSection::File(read)) =
            (&mut *section, other)
        {
            let held = file.paths.len();
            file.paths.retain(|path| !read.paths.contains(path));
            if file.paths.len() < held {
                by = Some(other.name().to_owned());
            }
            file.paths.is_empty()
        } else {
            let mut same = section.clone();
            same.set_name(other.name().to_owned());
            let all = serde_json::to_value(&same).ok() == serde_json::to_value(other).ok();
            if all {
                by = Some(other.name().to_owned());
            }
            all
        };
        if all {
            return by;
        }
    }
    None
}

/// Whether the source of the whole journal can read what `section` names.
const fn is_unit_journal(section: &SourceSection) -> bool {
    let SourceSection::Journald(journal) = section else {
        return false;
    };
    journal.matches.is_empty() && !journal.units.is_empty()
}

/// Builds the whole filter for a discovered section, its scrub included.
pub type BuildFilter =
    Arc<dyn Fn(&SourceSection) -> Result<Option<Arc<RecordFilter>>, String> + Send + Sync>;

/// Builds a source for a discovered section: the core's own types, or the platform's.
pub type BuildSource = Arc<dyn Fn(&SourceSection) -> Result<Arc<dyn Source>, String> + Send + Sync>;

/// Runs discovery at start and on every rescan, and reads each service it finds.
///
/// Each found log is a child source with its own name, so a service installed after start
/// is picked up at the next rescan and its cursors survive a restart. A child that stops on
/// its own starts again from its stored positions after a wait, and the others read on.
pub struct ServicesSource {
    services: Arc<Vec<Arc<dyn Service>>>,
    section: Arc<DiscoverSection>,
    rescan: Duration,
    build: BuildSource,
    /// Source names the config already uses: an explicit source wins.
    taken: Arc<HashSet<String>>,
    prefixes: Vec<String>,
    /// The lines of the last report that name a log not read, so each is said once.
    said: Arc<Mutex<HashSet<String>>>,
    journals: UnitJournals,
    filter: BuildFilter,
}

impl ServicesSource {
    /// A source finding `section`'s services among `services`.
    #[must_use]
    pub fn new(
        services: Vec<Arc<dyn Service>>,
        section: DiscoverSection,
        rescan: Duration,
        build: BuildSource,
        taken: HashSet<String>,
    ) -> Self {
        let prefixes: Vec<String> = services
            .iter()
            .filter(|s| section.selects(s.id()))
            .map(|s| format!("{}-", s.id()))
            .collect();
        Self {
            services: Arc::new(services),
            section: Arc::new(section),
            rescan,
            build,
            taken: Arc::new(taken),
            prefixes,
            said: Arc::default(),
            journals: UnitJournals::default(),
            filter: Arc::new(|_| Ok(None)),
        }
    }

    /// Leaves the services' journals to the source of the whole journal while one runs, each
    /// behind the filter `filter` builds.
    #[must_use]
    pub fn leaving_journals_to(mut self, journals: UnitJournals, filter: BuildFilter) -> Self {
        (self.journals, self.filter) = (journals, filter);
        self
    }
}

/// The unit journals found so far. What a service logged before it went or changed may still be
/// read, and needs the masks it had.
#[derive(Default)]
struct Journals {
    /// Each one as it was last found, of the services the host has.
    live: BTreeMap<String, Wanted>,
    /// Those of services that went, and the units the others had before they changed.
    gone: Vec<(String, Wanted)>,
}

impl Journals {
    /// Takes the unit journals a look found among `wanted`, and leaves those of the services it is
    /// `unsure` of as they were.
    fn look(&mut self, wanted: &HashMap<String, Wanted>, unsure: &[Owner]) {
        let is_found = |from: &Wanted| is_unit_journal(&from.found.section);
        for (name, now) in wanted.iter().filter(|(_, from)| is_found(from)) {
            let was = self.live.insert(name.clone(), now.clone());
            self.gone.extend(was.map(|was| (name.clone(), was)));
            for (_, was) in self.gone.iter_mut().filter(|(gone, _)| gone == name) {
                was.leave_units(now);
            }
        }
        self.gone.retain(|(_, was)| is_found(was));
        let went = self.live.extract_if(.., |name, was| {
            !wanted.get(name).is_some_and(is_found) && !unsure.iter().any(|at| at.holds(&was.owner))
        });
        self.gone.extend(went);
        let over = self.gone.len().saturating_sub(MOST_KEPT);
        self.gone.drain(..over);
    }

    /// Each with its place, those of the services the host has first.
    fn each(&self) -> impl Iterator<Item = (usize, &String, &JournaldSection)> {
        let gone = self.gone.iter().map(|(name, from)| (name, from));
        let each = self.live.iter().chain(gone).enumerate();
        each.filter_map(|(at, (name, from))| match &from.found.section {
            SourceSection::Journald(journal) => Some((at, name, journal)),
            _ => None,
        })
    }

    fn masks(&self) -> Masks<'_> {
        let mut masks = Masks::default();
        for (at, _, journal) in self.each() {
            let rules = journal.filters.iter();
            let its: Vec<&FilterSection> = rules
                .filter(|rule| rule.action == FilterActionSection::Mask)
                .collect();
            for unit in journal.unit_names() {
                masks.0.entry(unit).or_default().push((at, its.clone()));
            }
        }
        masks
    }

    /// Adds to `wanted` the journals of the services the last look was unsure of, and to each one
    /// the masks of those it shares a unit with.
    fn share_masks(&self, wanted: &mut HashMap<String, Wanted>) {
        let masks = self.masks();
        for (at, name, journal) in self.each().take(self.live.len()) {
            let from = wanted
                .entry(name.clone())
                .or_insert_with(|| self.live[name].clone());
            if let SourceSection::Journald(section) = &mut from.found.section {
                let units = journal.unit_names();
                section.filters.extend(masks.beside(at, &units));
            }
        }
    }
}

/// By unit, the masks of each journal that reads it, beside the journal's place.
#[derive(Default)]
struct Masks<'a>(HashMap<String, Vec<(usize, Vec<&'a FilterSection>)>>);

impl Masks<'_> {
    /// Those of the others that share a unit with the journal at `at`. Each keeps its masks in
    /// their order, and theirs stays the same when one of them goes.
    fn beside(&self, at: usize, units: &[String]) -> impl Iterator<Item = FilterSection> {
        let read = units.iter().filter_map(|unit| self.0.get(unit)).flatten();
        let others = read.filter(|(other, _)| *other != at);
        let lists: BTreeSet<&Vec<_>> = others.map(|(_, masks)| masks).collect();
        lists.into_iter().flatten().copied().cloned()
    }
}

/// Leaves the journals in `held` to the source of the whole journal. Where services share a unit
/// its entries go out under the first live one's name, with the masks of each.
fn leave_journals(held: &Journals, journals: &UnitJournals, filter: &BuildFilter) {
    let masks = held.masks();
    let sections = held.each().map(|(at, name, journal)| {
        let mut section = journal.clone();
        let units = journal.unit_names();
        section.filters.extend(masks.beside(at, &units));
        section.filters.extend_from_slice(journals.rules());
        let dataset = section.dataset;
        (name, units, dataset, SourceSection::Journald(section))
    });
    let sections: Vec<_> = sections.collect();
    let shapes = sections.iter().map(|(.., section)| shape(section));
    let changed = journals.set(shapes.collect(), || {
        let left = sections.iter().map(|(name, units, dataset, section)| {
            let entries = match filter(section) {
                Ok(filter) => Entries::Filtered(filter),
                Err(why) => {
                    tracing::warn!(source = %name, %why, "a discovered service's journal is not read, as its rules cannot run");
                    Entries::Held
                }
            };
            UnitJournal {
                name: (*name).clone(),
                units: units.clone(),
                dataset: *dataset,
                entries,
            }
        });
        left.collect()
    });
    if !changed || held.live.is_empty() {
        return;
    }
    let names: Vec<&String> = held.live.keys().collect();
    tracing::info!(services = ?names, "the `{WHOLE_JOURNAL}` source reads the journals of discovered services");
    let mut first: HashMap<&String, &String> = HashMap::new();
    for (name, units, ..) in &sections[..held.live.len()] {
        for unit in units {
            let by = *first.entry(unit).or_insert(name);
            if by != *name {
                tracing::warn!(%unit, "two discovered services share a systemd unit, so its entries go out as `{by}` and never as `{name}`");
            }
        }
    }
}

/// A discovered source under its supervisor, what it was built from and its own stop.
struct Child {
    task: JoinHandle<()>,
    from: Wanted,
    stop: CancellationToken,
}

/// Warns of each line of `skipped` that is not in `said`, the lines of the pass before, other
/// than of a service the host does not have. A line of `left_out` is told, as it's no fault.
fn say_skipped(
    skipped: Vec<String>,
    left_out: Vec<String>,
    said: &Mutex<HashSet<String>>,
    ctx: &SourceCtx,
) {
    let mut now: HashSet<String> = skipped
        .into_iter()
        .filter(|line| !line.contains(NOT_INSTALLED))
        .collect();
    let mut said = said.lock().unwrap_or_else(PoisonError::into_inner);
    for line in now.difference(&said) {
        tracing::warn!("a discovered service is not read in full: {line}");
        ctx.registry.source("discover").note_error(line);
    }
    for line in left_out {
        if !said.contains(&line) && !now.contains(&line) {
            tracing::info!("a discovered service is not read in full: {line}");
        }
        now.insert(line);
    }
    *said = now;
}

/// Sends the names to be stored where they changed from `kept`, once the channel has room.
async fn keep_names(names: &Names, kept: &mut Cursor, ctx: &SourceCtx) {
    let now = names.to_cursor();
    if now != *kept
        && let Ok(room) = ctx.out.reserve().await
    {
        room.send(Envelope {
            stream: StreamId(NAMES.to_owned()),
            record: None,
            cursor: now.clone(),
            start_no: ctx.start_no,
        });
        *kept = now;
    }
}

/// A section as data, compared to tell whether a service's logs changed between scans.
fn shape(section: &SourceSection) -> serde_json::Value {
    let mut shape = serde_json::to_value(section).unwrap_or_default();
    // Left out of the config, so out of its data too.
    match section {
        SourceSection::File(file) => shape["owners"] = file.owners.clone().into(),
        SourceSection::Journald(journal) => {
            shape["dataset"] = journal.dataset.map(|name| name.as_str().to_owned()).into();
        }
        _ => {}
    }
    shape
}

impl Source for ServicesSource {
    fn name(&self) -> &'static str {
        "discover"
    }

    /// A stream id is `<source type>:<source name>...`, and a child's name starts `<id>-`.
    fn owns(&self, stream: &StreamId) -> bool {
        let is_child = stream
            .0
            .split_once(':')
            .is_some_and(|(_, name)| self.prefixes.iter().any(|p| name.starts_with(p)));
        is_child || stream.0 == NAMES
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let services = Arc::clone(&self.services);
        let section = Arc::clone(&self.section);
        let build = Arc::clone(&self.build);
        let taken = Arc::clone(&self.taken);
        let said = Arc::clone(&self.said);
        let rescan = self.rescan;
        let (journals, filter) = (self.journals.clone(), Arc::clone(&self.filter));
        let mut whole = journals.reader();
        tokio::spawn(async move {
            let mut children: HashMap<String, Child> = HashMap::new();
            let mut held = Journals::default();
            let mut names = Names::stored(&ctx.cursors, &taken);
            let mut kept = names.to_cursor();
            loop {
                let (services, section) = (Arc::clone(&services), Arc::clone(&section));
                let listed = Arc::clone(&taken);
                let look = move || find_all(&services, &section, &listed);
                let look = tokio::task::spawn_blocking(look).await;
                let mut unsure = Vec::new();
                // `None` when looking failed, which says nothing of the services found before.
                let mut wanted: Option<HashMap<String, Wanted>> = match look {
                    Ok(mut look) => {
                        names.give(&mut look, &taken);
                        say_skipped(look.skipped, look.left_out, &said, &ctx);
                        unsure = look.unsure;
                        let sources = look.wanted.into_iter();
                        let sources =
                            sources.map(|from| (from.found.section.name().to_owned(), from));
                        Some(sources.collect())
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "looking for services failed; reading on from those already found");
                        let why = format!("looking for services failed: {e}");
                        ctx.registry.source("discover").note_error(&why);
                        None
                    }
                };
                // Seen even where looking failed, or its change would start the next look at once.
                let has_reader = *whole.borrow_and_update();
                let is_left = |from: &Wanted| has_reader && is_unit_journal(&from.found.section);
                if let Some(wanted) = &mut wanted {
                    held.look(wanted, &unsure);
                    if has_reader {
                        wanted.retain(|_, from| !is_unit_journal(&from.found.section));
                    } else {
                        held.share_masks(wanted);
                    }
                }
                let is_gone = |from: &Wanted| !unsure.iter().any(|at| at.holds(&from.owner));
                let ended: Vec<String> = children
                    .iter()
                    .filter(|(name, child)| {
                        wanted.as_ref().is_some_and(|wanted| {
                            // One the look missed is left too, or both would read it.
                            wanted.get(*name).map_or_else(
                                || is_left(&child.from) || is_gone(&child.from),
                                |now| shape(&now.found.section) != shape(&child.from.found.section),
                            )
                        })
                    })
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in ended {
                    if let Some(child) = children.remove(&name) {
                        let why = if wanted.as_ref().is_some_and(|w| w.contains_key(&name)) {
                            "its logs changed"
                        } else if is_left(&child.from) {
                            "the source of the whole journal reads it"
                        } else {
                            "its service is gone"
                        };
                        tracing::info!(source = %name, "stopping a discovered source: {why}");
                        child.stop.cancel();
                        let _ = child.task.await;
                    }
                }
                if has_reader && wanted.is_some() {
                    leave_journals(&held, &journals, &filter);
                }
                for (name, mut from) in wanted.into_iter().flatten() {
                    if let Some(child) = children.get_mut(&name) {
                        child.from.owner = from.owner;
                        continue;
                    }
                    if let SourceSection::Journald(journal) = &mut from.found.section {
                        journal.takes_over = vec![WHOLE_JOURNAL.to_owned()];
                    }
                    match build(&from.found.section) {
                        Ok(source) => {
                            tracing::info!(source = %name, reason = %from.found.reason, "reading a discovered service");
                            let stop = ctx.shutdown.child_token();
                            let supervisor = Supervisor::within(&ctx, stop.clone());
                            let child = Child {
                                task: tokio::spawn(supervise(source, supervisor)),
                                from,
                                stop,
                            };
                            children.insert(name, child);
                        }
                        Err(why) => {
                            tracing::warn!(source = %name, %why, "discovered source cannot be built");
                        }
                    }
                }
                let wait = async {
                    keep_names(&names, &mut kept, &ctx).await;
                    std::future::pending::<()>().await;
                };
                // Shutdown first, as it stops the children too.
                tokio::select! {
                    biased;
                    () = ctx.shutdown.cancelled() => break,
                    () = wait => {}
                    Ok(()) = whole.changed() => {}
                    () = tokio::time::sleep(rescan) => {}
                }
            }
            for (_, child) in children {
                let _ = child.task.await;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::watch;

    use super::*;
    use crate::cursor::StoredCursors;

    /// One service whose journal is all it has, by its unit's name. An empty one says that the
    /// host has no such service, and without one it can't be looked for.
    struct OnlyJournal(Mutex<Option<&'static str>>);

    impl Service for OnlyJournal {
        fn id(&self) -> &'static str {
            "web"
        }

        fn installed(&self) -> Result<Vec<Installed>, Missing> {
            match *self.0.lock().unwrap() {
                Some("") => return Err(Missing::sure("none here")),
                None => return Err("its folder is closed".to_owned().into()),
                Some(_) => {}
            }
            Ok(vec![Installed {
                instance: None,
                detail: "always".into(),
            }])
        }

        fn config_of(&self, _: &Installed) -> Result<PathBuf, String> {
            Ok(PathBuf::from("/etc/web.conf"))
        }

        fn logs_from(&self, _: &Installed, _: &Path) -> Result<Logs, Missing> {
            // It may have gone since `installed`.
            let unit = *self.0.lock().unwrap();
            let Some(unit) = unit.filter(|unit| !unit.is_empty()) else {
                return Err("it changed".to_owned().into());
            };
            let mask = serde_json::json!(
                { "action": "mask", "expression": unit, "field": "event.x", "pattern": "x" }
            );
            let section = serde_json::json!({ "name": "", "units": [unit], "filters": [mask] });
            Ok(vec![LogSource {
                part: "journal".into(),
                section: SourceSection::Journald(serde_json::from_value(section).unwrap()),
                logs: Vec::new(),
            }]
            .into())
        }
    }

    /// Counts its starts and ends, and reads nothing.
    struct Idle(watch::Sender<(u32, Vec<String>)>, Vec<String>);

    /// The source of the whole journal, by name alone.
    struct Whole;

    impl Source for Whole {
        fn name(&self) -> &'static str {
            WHOLE_JOURNAL
        }

        fn owns(&self, _: &StreamId) -> bool {
            false
        }

        fn spawn(&self, _: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            tokio::spawn(async { Ok(()) })
        }
    }

    impl Source for Idle {
        fn name(&self) -> &'static str {
            "web-journal"
        }

        fn owns(&self, _: &StreamId) -> bool {
            false
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let (running, after) = (self.0.clone(), self.1.clone());
            tokio::spawn(async move {
                running.send_modify(|r| *r = (r.0 + 1, after));
                ctx.shutdown.cancelled().await;
                running.send_modify(|r| r.0 -= 1);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_services_journal_has_one_reader_as_the_source_of_the_whole_journal_comes_and_goes() {
        for starts_with_whole in [true, false] {
            one_reader(starts_with_whole).await;
        }
    }

    /// What a run of the discovery source needs to go on.
    type Held = (
        tokio_util::sync::DropGuard,
        tokio::sync::mpsc::Receiver<crate::source::Envelope>,
    );

    /// Finds `web` every `rescan`, beside the sources in `whole` that read the whole journal.
    fn finding(
        web: &Arc<OnlyJournal>,
        rescan: Duration,
        running: &watch::Sender<(u32, Vec<String>)>,
        whole: &[Arc<dyn Source>],
    ) -> (UnitJournals, Held) {
        let counter = running.clone();
        let build: BuildSource = Arc::new(move |section| {
            let SourceSection::Journald(journal) = section else {
                return Err("not a journal".into());
            };
            let child: Arc<dyn Source> =
                Arc::new(Idle(counter.clone(), journal.takes_over.clone()));
            Ok(child)
        });
        let section = serde_json::from_value(serde_json::json!({ "services": "all" })).unwrap();
        let (journals, mut read) = (UnitJournals::default(), whole_journal());
        let source = ServicesSource::new(
            vec![Arc::clone(web) as _],
            section,
            rescan,
            build,
            HashSet::new(),
        )
        .leaving_journals_to(
            journals.clone(),
            Arc::new(|section| {
                let rules = section.filters().iter().map(|rule| &*rule.expression);
                // A panic here would end the source and leave the test waiting.
                let SourceSection::Journald(journal) = section else {
                    return Err("not a journal".into());
                };
                let unit = journal.units[0].trim_end_matches(".service");
                if !rules.eq([unit, "event.system"]) {
                    return Err(format!("not the rules of {unit}"));
                }
                Ok(None)
            }),
        );

        // Full from the first names on, as in an outage.
        let (out, sent) = tokio::sync::mpsc::channel(1);
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone().drop_guard();
        journals.share([&mut read]);
        if !whole.is_empty() {
            journals.running(whole);
        }
        drop(source.spawn(source_ctx(out, shutdown)));
        (journals, (stop, sent))
    }

    fn source_ctx(
        out: tokio::sync::mpsc::Sender<Envelope>,
        shutdown: CancellationToken,
    ) -> SourceCtx {
        SourceCtx {
            cursors: HashMap::new(),
            stored: StoredCursors::default(),
            out,
            shutdown,
            start_no: 1,
            registry: Arc::default(),
        }
    }

    #[tokio::test]
    async fn names_wait_for_room_and_go_out_once_a_change() {
        let (out, mut sent) = tokio::sync::mpsc::channel(1);
        let ctx = source_ctx(out, CancellationToken::new());
        let (mut names, mut kept) = (Names::default(), Names::default().to_cursor());
        keep_names(&names, &mut kept, &ctx).await;
        assert!(sent.is_empty(), "none were given");
        for unit in ["one", "two"] {
            let mut look = Look {
                wanted: vec![journal("a", unit).1],
                ..Look::default()
            };
            names.give(&mut look, &HashSet::new());
            let was = kept.clone();
            let wait = keep_names(&names, &mut kept, &ctx);
            if unit == "one" {
                wait.await;
                continue;
            }
            let soon = Duration::from_millis(20);
            assert!(tokio::time::timeout(soon, wait).await.is_err(), "full");
            assert_eq!(kept, was);
            assert_eq!(sent.recv().await.unwrap().cursor, was);
            for _ in 0..2 {
                keep_names(&names, &mut kept, &ctx).await;
            }
            let envelope = sent.recv().await.unwrap();
            assert_eq!(envelope.stream.0, NAMES);
            assert_eq!(envelope.cursor, names.to_cursor());
            assert!(sent.is_empty());
        }
    }

    #[tokio::test]
    async fn a_journal_whose_service_goes_while_it_is_read_alone_keeps_its_rules() {
        let running = watch::Sender::new((0, Vec::new()));
        let web = Arc::new(OnlyJournal(Mutex::new(Some("web"))));
        let (journals, _held) = finding(&web, Duration::from_millis(10), &running, &[]);
        let mut children = running.subscribe();
        children.wait_for(|r| r.0 == 1).await.unwrap();
        *web.0.lock().unwrap() = Some("");
        children.wait_for(|r| r.0 == 0).await.unwrap();

        journals.running(&[Arc::new(Whole)]);
        let mut starting = journals.follow();
        starting.looked().await;
        let left = starting.now();
        assert_eq!(left[0].units, ["web.service"]);
        assert!(has_rules(&left));
    }

    /// Whether each journal has the rules it should, as without them none of its entries is sent.
    fn has_rules(left: &[UnitJournal]) -> bool {
        let is_kept = |journal: &UnitJournal| {
            let record = crate::record::tests_support::record("m");
            journal.entries.kept(record).is_some()
        };
        left.iter().all(is_kept)
    }

    async fn one_reader(starts_with_whole: bool) {
        let running = watch::Sender::new((0, Vec::new()));
        let web = Arc::new(OnlyJournal(Mutex::new(Some("web"))));
        let whole: Arc<dyn Source> = Arc::new(Whole);
        let first = std::slice::from_ref(&whole);
        let first = if starts_with_whole { first } else { &[] };
        let (journals, _held) = finding(&web, Duration::from_secs(600), &running, first);
        let mut follower = journals.follow();
        if starts_with_whole {
            follower.looked().await;
            let left = follower.now();
            assert_eq!(left[0].name, "web-journal");
            assert_eq!(left[0].units, ["web.service"]);
            assert_eq!(
                running.borrow().0,
                0,
                "no source of its own beside that one"
            );
        }

        // Without a look that found it beside the whole journal, the service's rules come from
        // the source of its own.
        let looks: &[(Option<&str>, &[&str])] = if starts_with_whole {
            &[
                (Some("web"), &["web"]),
                (Some("web2"), &["web2", "web"]),
                (None, &["web2", "web"]),
            ]
        } else {
            &[(None, &["web"])]
        };
        for &(unit, read) in looks {
            // At level `low` no source reads the whole journal.
            journals.running(&[]);
            let mut starts = running.subscribe();
            let alone = starts.wait_for(|r| r.0 == 1).await.unwrap().1.clone();
            assert_eq!(alone, [WHOLE_JOURNAL], "it goes on from there");

            *web.0.lock().unwrap() = unit;
            journals.running(&[Arc::clone(&whole)]);
            // A reader that starts now would miss the service's rules on what came before.
            let mut starting = journals.follow();
            starting.looked().await;
            let left = starting.now();
            assert!(has_rules(&left), "{unit:?}");
            let units: Vec<&str> = left.iter().flat_map(|j| &j.units).map(|u| &**u).collect();
            let read: Vec<String> = read.iter().map(|unit| format!("{unit}.service")).collect();
            assert_eq!(units, read, "{unit:?}: it waits for a look of its own");
            assert_eq!(running.borrow().0, 0, "its own source has ended first");
        }
    }

    #[test]
    fn a_reader_that_comes_back_waits_for_no_look_where_nothing_looks() {
        let (journals, mut whole) = (UnitJournals::default(), whole_journal());
        journals.share([&mut whole]);
        journals.set_none();
        for sources in [vec![], vec![Arc::new(Whole) as Arc<dyn Source>]] {
            journals.running(&sources);
        }
        let mut follower = journals.follow();
        let looked = std::pin::pin!(follower.looked());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(looked.poll(&mut context).is_ready());
    }

    #[test]
    fn services_that_share_a_unit_share_their_masks_and_no_drop() {
        let wanted = [("a", "one"), ("b", "one"), ("c", "two")].map(|(n, u)| journal(n, u));
        let built = Arc::new(Mutex::new(Vec::new()));
        let given = Arc::clone(&built);
        let filter: BuildFilter = Arc::new(move |section| {
            let rules = section.filters().iter();
            let rules: Vec<&str> = rules.map(|rule| &*rule.expression).collect();
            given.lock().unwrap().push(rules.join(" "));
            Ok(None)
        });
        let mut held = Journals::default();
        held.look(&wanted.into(), &[]);
        leave_journals(&held, &UnitJournals::default(), &filter);
        assert_eq!(
            *built.lock().unwrap(),
            ["2a 1a a! 2b 1b", "2b 1b b! 2a 1a", "2c 1c c!"]
        );

        // Sent as the whole journal's own, they would miss the mask that can't run.
        let refuse: BuildFilter = Arc::new(|_| Err("a complex rule".into()));
        let journals = UnitJournals::default();
        held = Journals::default();
        held.look(&HashMap::from([journal("web", "web")]), &[]);
        leave_journals(&held, &journals, &refuse);
        let left = journals.follow().now();
        let record = crate::record::tests_support::record("m");
        assert!(left[0].entries.kept(record).is_none());
    }

    #[test]
    fn a_journal_outlives_its_service_behind_those_the_host_has() {
        let mut held = Journals::default();
        for (found, unsure, live, gone) in [
            (vec!["b1", "a1"], "", "a1 b1", ""),
            (vec!["b1"], "a", "a1 b1", ""),
            (vec!["b1"], "", "b1", "a1"),
            (vec!["b2"], "", "b2", "a1 b1"),
            (vec!["b1"], "", "b1", "a1 b2"),
            (vec!["a2"], "b", "a2 b1", "a1 b2"),
            // Another copy of `a` can't be told, which says nothing of this one.
            (vec!["b1"], "a/z", "b1", "a1 b2 a2"),
        ] {
            let wanted = found.into_iter().map(|unit| journal(&unit[..1], unit));
            let unsure = unsure.split_once('/').map_or_else(
                || owner(unsure, Copies::All),
                |(service, copy)| owner(service, Copies::One(copy_named(copy))),
            );
            held.look(&wanted.collect(), &[unsure]);
            let units = held.each().map(|(_, _, journal)| &journal.units[0][..2]);
            let units: Vec<&str> = units.collect();
            let (now, before) = units.split_at(held.live.len());
            assert_eq!((&*now.join(" "), &*before.join(" ")), (live, gone));
        }
    }

    /// Where nothing reads the whole journal each is read alone, and one that goes or can't be told
    /// changes nothing.
    #[test]
    fn a_journal_read_alone_has_the_masks_of_each_service_on_its_unit() {
        let mut held = Journals::default();
        for (found, unsure, want) in [
            ("d b", "", ["", "b d", "", "d b"]),
            ("a b c d", "", ["a b d", "b a d", "c", "d a b"]),
            ("b c d", "", ["", "b a d", "c", "d a b"]),
            ("a b c d", "", ["a b d", "b a d", "c", "d a b"]),
            ("a", "b", ["a b d", "b a d", "", ""]),
        ] {
            let wanted = found.split(' ').map(|name| {
                let unit = if name == "c" { "two" } else { "one" };
                journal(name, unit)
            });
            let mut wanted: HashMap<String, Wanted> = wanted.collect();
            held.look(&wanted, &[owner(unsure, Copies::All)]);
            held.share_masks(&mut wanted);
            let rules = ["a", "b", "c", "d"].map(|name| {
                let from: Option<&Wanted> = wanted.get(name);
                let rules = from.map_or(&[][..], |from| from.found.section.filters());
                let first = rules
                    .iter()
                    .filter_map(|rule| rule.expression.strip_prefix('2'));
                first.collect::<Vec<_>>().join(" ")
            });
            assert_eq!(rules, want);
        }
    }

    #[test]
    fn a_journal_with_another_dataset_is_another_section() {
        let mut journal = whole_journal();
        let shapes = ["acme.access", "acme.error"].map(|name| {
            journal.set_dataset(Dataset::named(name));
            shape(&journal)
        });
        assert_ne!(shapes[0], shapes[1]);
    }

    fn whole_journal() -> SourceSection {
        let mut section: crate::config::JournaldSection =
            serde_json::from_value(serde_json::json!({ "name": WHOLE_JOURNAL })).unwrap();
        section.unit_journals = Some(UnitJournals::default());
        section.filters = vec![FilterSection::drop("event.system")];
        SourceSection::Journald(section)
    }

    #[test]
    fn a_log_keeps_its_name_and_no_other_gets_it() {
        let taken = HashSet::from(["a-3".to_owned()]);
        let mut names = Names::default();
        for (asks, want) in [
            (
                vec!["w a-2 1", "w a 2", "x a 3", "x b 4"],
                vec!["a-2", "a-4", "a", "b"],
            ),
            (vec!["x a 3", "w a 2"], vec!["a", "a-4"]),
            (vec!["w a 2"], vec!["a-4"]),
            (vec!["y a 5", "w a 2"], vec!["a-5", "a-4"]),
            (vec!["z a-4 6"], vec!["a-4-2"]),
            // Of two logs of one copy the first goes, comes back and moves.
            (vec!["w a 7", "w a 2"], vec!["a-6", "a-4"]),
            (vec!["w a 2"], vec!["a-4"]),
            (vec!["w a 2", "w a 7"], vec!["a-4", "a-6"]),
            (vec!["w a 8", "w a 2"], vec!["a-6", "a-4"]),
            // The rules of both change at once.
            (vec!["w a 2 r", "w a 8 r"], vec!["a-4", "a-6"]),
            // Another copy reads the log of one that went, then a second one with it.
            (vec!["v c 9"], vec!["c"]),
            (vec!["v c 3"], vec!["a"]),
            (vec!["v c 3,4"], vec!["a"]),
            // No log of another service is one of its own.
            (vec!["r/v f 3,4"], vec!["f"]),
            // `t` can't be told, so its log's name stays with it.
            (vec!["t d 10"], vec!["d"]),
            (vec!["u e 10", "?t"], vec!["e"]),
            (vec!["t d 10", "u e 10"], vec!["d", "e"]),
            (vec!["q g 10", "?x"], vec!["d"]),
        ] {
            let mut look = Look::default();
            for ask in &asks {
                if let Some(copy) = ask.strip_prefix('?') {
                    let unsure = owner("s", Copies::One(copy_named(copy)));
                    look.unsure.push(unsure);
                    continue;
                }
                let ask: Vec<&str> = ask.split(' ').collect();
                let paths = ask[2].split(',').map(Into::into).collect();
                let mut section = SourceSection::File(FileSection::new(ask[1], paths));
                section.set_filters(
                    ask[3..]
                        .iter()
                        .map(|rule| FilterSection::drop(*rule))
                        .collect(),
                );
                let found = Detected {
                    section,
                    reason: String::new(),
                };
                let (service, copy) = ask[0].split_once('/').unwrap_or(("s", ask[0]));
                let owner = owner(service, Copies::One(copy_named(copy)));
                look.wanted.push(Wanted { found, owner });
            }
            names.give(&mut look, &taken);
            // As after a restart, which changes no name.
            let stored = (StreamId(NAMES.to_owned()), names.to_cursor());
            names = Names::stored(&HashMap::from([stored]), &taken);
            let given = look.wanted.iter().map(|w| w.found.section.name());
            assert_eq!(given.collect::<Vec<_>>(), want, "{asks:?}");
        }
    }

    #[test]
    fn what_is_kept_of_the_copies_that_went_has_an_end() {
        let (mut names, mut held) = (Names::default(), Journals::default());
        let shut = || owner("a", Copies::One(Some("0".to_owned())));
        for n in 0..MOST_KEPT + 9 {
            let (name, from) = journal("a", &n.to_string());
            let mut look = Look {
                wanted: vec![from.clone()],
                unsure: vec![shut()],
                ..Look::default()
            };
            look.wanted[0].owner = owner("a", Copies::One(Some(n.to_string())));
            names.give(&mut look, &HashSet::new());
            held.look(&HashMap::from([(name, from)]), &[]);
        }
        assert_eq!((names.0.len(), held.gone.len()), (MOST_KEPT + 2, MOST_KEPT));
        assert!(names.0.iter().any(|had| had.owner == shut()));
        let now_listed = HashSet::from([names.0[0].name.clone()]);
        let stored = (StreamId(NAMES.to_owned()), names.to_cursor());
        let left = Names::stored(&HashMap::from([stored]), &now_listed);
        assert_eq!(left.0.len(), MOST_KEPT + 1, "the config lists one by now");
        let oldest = held
            .each()
            .nth(1)
            .map(|(_, _, journal)| journal.units[0].clone());
        assert_eq!(oldest.as_deref(), Some("8.service"));
    }

    #[test]
    fn a_copy_that_cannot_be_told_says_nothing_of_another() {
        let one = |name| owner("s", Copies::One(copy_named(name)));
        let all = owner("s", Copies::All);
        for (unsure, of, want) in [
            (&all, one("w"), true),
            (&all, one(""), true),
            (&all, owner("t", Copies::All), false),
            (&one(""), one(""), true),
            (&one(""), one("w"), false),
            (&one("w"), one("x"), false),
        ] {
            assert_eq!(unsure.holds(&of), want, "{unsure:?} {of:?}");
        }
    }

    /// The journal of the service `name`, with two masks that would sort the other way round.
    fn journal(name: &str, unit: &str) -> (String, Wanted) {
        let mask = |order: &str| {
            serde_json::json!({
                "action": "mask",
                "expression": format!("{order}{name}"),
                "field": "event.x",
                "pattern": "x",
            })
        };
        let drop = serde_json::json!({ "action": "drop", "expression": format!("{name}!") });
        let filters = [mask("2"), mask("1"), drop];
        let journal = serde_json::json!({ "name": name, "units": [unit], "filters": filters });
        let found = Detected {
            section: SourceSection::Journald(serde_json::from_value(journal).unwrap()),
            reason: String::new(),
        };
        let owner = owner(name, Copies::One(None));
        (name.to_owned(), Wanted { found, owner })
    }

    fn owner(service: &str, copies: Copies) -> Owner {
        let service = service.to_owned();
        Owner { service, copies }
    }

    /// The instance name of a copy, none for an empty one.
    fn copy_named(name: &str) -> Option<String> {
        (!name.is_empty()).then(|| name.to_owned())
    }

    #[test]
    fn a_glob_special_in_a_path_is_escaped_on_either_os() {
        let cases = [
            ("/v/[old]/a*b?", "/v/[[]old[]]/a[*]b[?]"),
            (r"D:\[old]\a*b?", r"D:\[[]old[]]\a[*]b[?]"),
            ("/plain/a.log", "/plain/a.log"),
            ("", ""),
        ];
        for (raw, want) in cases {
            assert_eq!(escape_glob(raw), want, "{raw}");
            let pattern = glob::Pattern::new(want).unwrap();
            assert!(pattern.matches(raw), "{want} must match only {raw} itself");
            assert!(!pattern.matches(&format!("{raw}x")), "{want} matched more");
        }
    }
}
