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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::catalogue::{Catalogue, Origin};
use crate::config::{
    DiscoverSection, FileSection, FilterActionSection, FilterSection, ServiceOverride,
    SourceSection,
};
use crate::cursor::StreamId;
use crate::filter::RecordFilter;
use crate::pipeline::{Supervisor, supervise};
use crate::platform::Detected;
use crate::record::Interned;
use crate::service_metrics::Target;
use crate::source::{Source, SourceCtx, SourceError};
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
}

impl Missing {
    /// There is none.
    #[must_use]
    pub fn sure(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            is_sure: true,
        }
    }
}

impl From<String> for Missing {
    fn from(why: String) -> Self {
        Self {
            why,
            is_sure: false,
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
}

impl From<Vec<LogSource>> for Logs {
    fn from(sources: Vec<LogSource>) -> Self {
        Self {
            sources,
            refused: Vec::new(),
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

/// A copy of a service, or all of them where `copy` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The catalogue id.
    pub service: String,
    /// The copy's instance name.
    pub copy: Option<String>,
}

impl Owner {
    fn holds(&self, other: &Self) -> bool {
        self.service == other.service && (self.copy.is_none() || self.copy == other.copy)
    }
}

/// What one pass over the selected services found.
#[derive(Debug, Default)]
pub struct Report {
    /// Sources to run, each with why.
    pub found: Vec<Detected>,
    /// One line per service or copy skipped, naming the step that failed.
    pub skipped: Vec<String>,
    /// One line per selected service a site definition defines, naming its file.
    pub defined: Vec<String>,
    /// Whose source each one in `found` is, in the same order.
    pub owners: Vec<Owner>,
    /// Each service or copy that couldn't be looked at, or whose config gave no log. A source of
    /// one that is already running reads on.
    pub unsure: Vec<Owner>,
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
    let mut report = find_all(services, section, taken);
    let here: HashSet<&str> = services.iter().map(|s| s.id()).collect();
    for entry in catalogue.entries() {
        if section.lists(&entry.id) && !here.contains(entry.id.as_str()) {
            report.skipped.push(format!(
                "{}: {} runs on {}, not on this host",
                entry.id, entry.name, entry.os
            ));
        }
        if let Origin::Site(path) = &entry.origin
            && section.selects(&entry.id)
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
) -> Report {
    let mut report = Report::default();
    for service in services.iter().filter(|s| section.selects(s.id())) {
        find(
            service.as_ref(),
            section.overrides.get(service.id()),
            taken,
            &mut report,
        );
    }
    number(&mut report.found, taken);
    report
}

/// Gives each source a name of its own. Of those that share one the last keeps it, with the
/// positions stored under it, and each before it gets a number no other source has.
fn number(found: &mut [Detected], taken: &HashSet<String>) {
    let plain = found.iter().map(|source| source.section.name().to_owned());
    let mut reserved: HashSet<String> = plain.chain(taken.iter().cloned()).collect();
    let mut kept: HashSet<String> = HashSet::new();
    for source in found.iter_mut().rev() {
        let plain = source.section.name().to_owned();
        if kept.insert(plain.clone()) {
            continue;
        }
        let mut n = 2;
        while !reserved.insert(format!("{plain}-{n}")) {
            n += 1;
        }
        source.section.set_name(format!("{plain}-{n}"));
    }
}

fn find(
    service: &dyn Service,
    overrides: Option<&ServiceOverride>,
    taken: &HashSet<String>,
    report: &mut Report,
) {
    let id = service.id();
    let copies = match service.installed() {
        Ok(copies) if !copies.is_empty() => copies,
        Ok(_) => {
            report.skipped.push(format!("{id}{NOT_INSTALLED}"));
            return;
        }
        Err(Missing { why, is_sure }) => {
            let said = if is_sure { NOT_INSTALLED } else { "" };
            report.skipped.push(format!("{id}{said}: {why}"));
            if !is_sure {
                report.unsure.push(Owner {
                    service: id.to_owned(),
                    copy: None,
                });
            }
            return;
        }
    };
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
            copy: None,
        };
        report.owners.push(owner);
        report.found.push(Detected {
            section,
            reason: format!("{}; paths from discover.overrides.{id}", details.join("; ")),
        });
        return;
    }
    // Copies that share the override's config may name the same logs.
    let shared = overrides.is_some_and(|o| o.config.is_some());
    let first = report.found.len();
    for copy in copies {
        let earlier = if shared { first } else { report.found.len() }..report.found.len();
        let base = copy
            .instance
            .as_ref()
            .map_or_else(|| id.to_owned(), |instance| format!("{id}-{instance}"));
        let owner = Owner {
            service: id.to_owned(),
            copy: copy.instance.clone(),
        };
        let config = overrides
            .and_then(|o| o.config.clone())
            .map_or_else(|| service.config_of(&copy), Ok);
        let config = match config {
            Ok(config) => config,
            Err(why) => {
                report.skipped.push(format!(
                    "{base}: installed, but its config was not found: {why}"
                ));
                report.unsure.push(owner);
                continue;
            }
        };
        match service.logs_from(&copy, &config) {
            Ok(logs) if !logs.sources.is_empty() => {
                report
                    .skipped
                    .extend(logs.refused.iter().map(|line| format!("{base}: {line}")));
                for log in logs.sources {
                    let mut section = log.section.clone();
                    let name = format!("{base}-{}", log.part);
                    if taken.contains(&name) {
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
                    if let Some(by) = read_before(&mut section, &report.found[earlier.clone()]) {
                        report.skipped.push(format!(
                            "{base}: its {what} is not read twice: {by} reads it"
                        ));
                        continue;
                    }
                    report.owners.push(owner.clone());
                    report.found.push(Detected {
                        section,
                        reason: format!("{}; {} names its {what}", copy.detail, config.display()),
                    });
                }
            }
            Ok(logs) => {
                report
                    .skipped
                    .push(format!("{base}: {} names no log", config.display()));
                report
                    .skipped
                    .extend(logs.refused.iter().map(|line| format!("{base}: {line}")));
            }
            Err(Missing { why, is_sure }) => {
                report.skipped.push(format!(
                    "{base}: no log read from {}: {why}",
                    config.display()
                ));
                if !is_sure {
                    report.unsure.push(owner);
                }
            }
        }
    }
}

/// The source among `earlier` that reads all of what `section` does, so it is not read twice.
/// Files of `section` one of them reads are taken out of it.
fn read_before(section: &mut SourceSection, earlier: &[Detected]) -> Option<String> {
    let mut by = None;
    for other in earlier.iter().map(|found| &found.section) {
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

/// The journals to leave to the source of the whole journal: those `found` now, and each one of
/// `kept` a look missed, as what its service logged before may still be read and needs its masks.
/// A source of its own in `wanted` takes its journal's place.
fn keep_journals(
    kept: &mut BTreeMap<String, Detected>,
    found: Vec<(String, Detected)>,
    wanted: &HashMap<String, Wanted>,
) -> Vec<(String, Detected)> {
    kept.extend(found);
    kept.retain(|name, _| !wanted.contains_key(name));
    let kept = kept.iter();
    kept.map(|(name, found)| (name.clone(), found.clone()))
        .collect()
}

/// Leaves the journals in `found` to the source of the whole journal. Where services share a unit
/// its entries go out under the first one's name, with the masks of each.
fn leave_journals(found: Vec<(String, Detected)>, journals: &UnitJournals, filter: &BuildFilter) {
    let (mut shapes, mut left) = (Vec::new(), Vec::<UnitJournal>::new());
    let mut shared = Vec::new();
    let masks_of = |section: &SourceSection| {
        let masks = section.filters().iter();
        masks
            .filter(|rule| rule.action == FilterActionSection::Mask)
            .cloned()
            .collect::<Vec<FilterSection>>()
    };
    let masks: Vec<(String, Vec<String>, Vec<FilterSection>)> = found
        .iter()
        .filter_map(|(name, found)| match &found.section {
            SourceSection::Journald(journal) => {
                Some((name.clone(), journal.unit_names(), masks_of(&found.section)))
            }
            _ => None,
        })
        .collect();
    for (name, mut found) in found {
        let SourceSection::Journald(section) = &mut found.section else {
            continue;
        };
        let (units, dataset) = (section.unit_names(), section.dataset);
        for (_, _, theirs) in masks.iter().filter(|(other, others, _)| {
            *other != name && others.iter().any(|unit| units.contains(unit))
        }) {
            section.filters.extend_from_slice(theirs);
        }
        section.filters.extend_from_slice(journals.rules());
        let entries = match filter(&found.section) {
            Ok(filter) => Entries::Filtered(filter),
            Err(why) => {
                tracing::warn!(source = %name, %why, "a discovered service's journal is not read, as its rules cannot run");
                Entries::Held
            }
        };
        for before in &left {
            if let Some(unit) = units.iter().find(|unit| before.units.contains(unit)) {
                shared.push((unit.clone(), before.name.clone(), name.clone()));
            }
        }
        shapes.push(shape(&found.section));
        left.push(UnitJournal {
            name,
            units,
            dataset,
            entries,
        });
    }
    let names: Vec<String> = left.iter().map(|journal| journal.name.clone()).collect();
    if journals.set(shapes, left) && !names.is_empty() {
        tracing::info!(services = ?names, "the `{WHOLE_JOURNAL}` source reads the journals of discovered services");
        for (unit, first, second) in shared {
            tracing::warn!(%unit, "two discovered services share a systemd unit, so its entries go out as `{first}` and never as `{second}`");
        }
    }
}

/// A source to run and whose it is.
struct Wanted {
    found: Detected,
    owner: Owner,
}

/// A discovered source under its supervisor, what it was built from and its own stop.
struct Child {
    task: JoinHandle<()>,
    from: Wanted,
    stop: CancellationToken,
}

/// Warns of each line of `skipped` that is not in `said`, the lines of the pass before, other
/// than of a service the host does not have.
fn say_skipped(skipped: Vec<String>, said: &Mutex<HashSet<String>>, ctx: &SourceCtx) {
    let now: HashSet<String> = skipped
        .into_iter()
        .filter(|line| !line.contains(NOT_INSTALLED))
        .collect();
    let mut said = said.lock().unwrap_or_else(PoisonError::into_inner);
    for line in now.difference(&said) {
        tracing::warn!("a discovered service is not read in full: {line}");
        ctx.registry.source("discover").note_error(line);
    }
    *said = now;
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
        stream
            .0
            .split_once(':')
            .is_some_and(|(_, name)| self.prefixes.iter().any(|p| name.starts_with(p)))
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
            let mut kept = BTreeMap::new();
            loop {
                let (services, section) = (Arc::clone(&services), Arc::clone(&section));
                let listed = Arc::clone(&taken);
                let look = move || find_all(&services, &section, &listed);
                let report = tokio::task::spawn_blocking(look).await;
                let mut unsure = Vec::new();
                // `None` when looking failed, which says nothing of the services found before.
                let mut wanted: Option<HashMap<String, Wanted>> = match report {
                    Ok(report) => {
                        say_skipped(report.skipped, &said, &ctx);
                        unsure = report.unsure;
                        let named = report.found.into_iter().zip(report.owners);
                        let named = named.map(|(found, owner)| {
                            (found.section.name().to_owned(), Wanted { found, owner })
                        });
                        Some(named.collect())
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
                let left: Option<Vec<(String, Detected)>> = wanted.as_mut().map(|wanted| {
                    let left = wanted.extract_if(|_, from| is_left(from));
                    left.map(|(name, from)| (name, from.found)).collect()
                });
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
                        if is_left(&child.from) {
                            // What this look found of it takes its place.
                            kept.insert(name, child.from.found);
                        }
                    }
                }
                if let Some(left) = left
                    && has_reader
                    && let Some(wanted) = &wanted
                {
                    let left = keep_journals(&mut kept, left, wanted);
                    leave_journals(left, &journals, &filter);
                }
                for (name, mut from) in wanted.into_iter().flatten() {
                    if children.contains_key(&name) {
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
                // Shutdown first, as it stops the children too.
                tokio::select! {
                    biased;
                    () = ctx.shutdown.cancelled() => break,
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

    /// One service whose journal is all it has, by its unit's name. Without one it can't be
    /// looked for.
    struct OnlyJournal(Mutex<Option<&'static str>>);

    impl Service for OnlyJournal {
        fn id(&self) -> &'static str {
            "web"
        }

        fn installed(&self) -> Result<Vec<Installed>, Missing> {
            if self.0.lock().unwrap().is_none() {
                return Err("its folder is closed".to_owned().into());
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
            let unit = self.0.lock().unwrap().unwrap();
            let section = serde_json::json!({ "name": "", "units": [unit] });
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

    async fn one_reader(starts_with_whole: bool) {
        let running = watch::Sender::new((0, Vec::new()));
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
        let (journals, mut whole) = (UnitJournals::default(), whole_journal());
        let web = Arc::new(OnlyJournal(Mutex::new(Some("web"))));
        let source = ServicesSource::new(
            vec![Arc::clone(&web) as _],
            section,
            Duration::from_secs(600),
            build,
            HashSet::new(),
        )
        .leaving_journals_to(
            journals.clone(),
            Arc::new(|section| {
                let rules = section.filters().iter().map(|rule| &*rule.expression);
                assert_eq!(rules.collect::<Vec<_>>(), ["event.system"]);
                Ok(None)
            }),
        );

        let (out, _sent) = tokio::sync::mpsc::channel(4);
        let shutdown = CancellationToken::new();
        let _stop = shutdown.clone().drop_guard();
        journals.share([&mut whole]);
        let whole: Arc<dyn Source> = Arc::new(Whole);
        if starts_with_whole {
            journals.running(&[Arc::clone(&whole)]);
        }
        let mut follower = journals.follow();
        let _task = source.spawn(SourceCtx {
            cursors: HashMap::new(),
            stored: StoredCursors::default(),
            out,
            shutdown,
            start_no: 1,
            registry: Arc::default(),
        });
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
        let looks: &[(Option<&str>, &str)] = if starts_with_whole {
            &[(Some("web"), "web"), (Some("web2"), "web2"), (None, "web2")]
        } else {
            &[(None, "web")]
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
            assert_eq!(left.len(), 1, "it waits for a look of its own");
            assert_eq!(left[0].units, [format!("{read}.service")], "{unit:?}");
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
        let found = [("a", "one"), ("b", "one"), ("c", "two")].map(|(name, unit)| {
            let journal = serde_json::json!({
                "name": name,
                "units": [unit],
                "filters": [
                    { "action": "mask", "expression": name, "field": "event.x", "pattern": "x" },
                    { "action": "drop", "expression": name },
                ],
            });
            let section = SourceSection::Journald(serde_json::from_value(journal).unwrap());
            let reason = String::new();
            (name.to_owned(), Detected { section, reason })
        });
        let built = Arc::new(Mutex::new(Vec::new()));
        let given = Arc::clone(&built);
        let filter: BuildFilter = Arc::new(move |section| {
            let rules = section.filters().iter();
            let rules = rules.map(|rule| (rule.expression.clone(), rule.action));
            given.lock().unwrap().push(rules.collect::<Vec<_>>());
            Ok(None)
        });
        leave_journals(found.into(), &UnitJournals::default(), &filter);
        let (mask, drop) = (FilterActionSection::Mask, FilterActionSection::Drop);
        let want = [
            vec![("a", mask), ("a", drop), ("b", mask)],
            vec![("b", mask), ("b", drop), ("a", mask)],
            vec![("c", mask), ("c", drop)],
        ];
        let want = want.map(|rules| {
            let owned = rules
                .into_iter()
                .map(|(name, action)| (name.to_owned(), action));
            owned.collect::<Vec<_>>()
        });
        assert_eq!(*built.lock().unwrap(), want);

        // Sent as the whole journal's own, they would miss the mask that can't run.
        let refuse: BuildFilter = Arc::new(|_| Err("a complex rule".into()));
        let journals = UnitJournals::default();
        let web = Detected {
            section: whole_journal(),
            reason: String::new(),
        };
        let SourceSection::Journald(mut section) = web.section else {
            unreachable!("it is one");
        };
        section.units = vec!["web".into()];
        let web = Detected {
            section: SourceSection::Journald(section),
            reason: web.reason,
        };
        leave_journals(vec![("web".into(), web)], &journals, &refuse);
        let left = journals.follow().now();
        let record = crate::record::tests_support::record("m");
        assert!(left[0].entries.kept(record).is_none());
    }

    #[test]
    fn a_journal_a_look_misses_is_kept_until_its_service_reads_it_alone() {
        let (mut kept, mut wanted) = (BTreeMap::new(), HashMap::new());
        let web = || Detected {
            section: whole_journal(),
            reason: String::new(),
        };
        let mut names = |found: Vec<&str>, wanted: &HashMap<String, Wanted>| {
            let found = found.into_iter().map(|name| (name.to_owned(), web()));
            let left = keep_journals(&mut kept, found.collect(), wanted);
            left.into_iter().map(|(name, _)| name).collect::<Vec<_>>()
        };
        assert_eq!(names(vec!["b", "a"], &wanted), ["a", "b"]);
        assert_eq!(names(vec!["a"], &wanted), ["a", "b"], "one look missed b");
        let owner = Owner {
            service: "b".into(),
            copy: None,
        };
        wanted.insert(
            "b".to_owned(),
            Wanted {
                found: web(),
                owner,
            },
        );
        assert_eq!(names(vec!["a"], &wanted), ["a"]);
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
    fn a_number_is_never_the_name_of_another_source() {
        let detected = |name: &&str| Detected {
            section: SourceSection::File(FileSection::new(*name, vec!["/x".into()])),
            reason: String::new(),
        };
        let taken = HashSet::from(["a-3".to_owned()]);
        let mut found: Vec<Detected> = ["a-2", "a", "a", "b"].iter().map(detected).collect();
        number(&mut found, &taken);
        let names: Vec<&str> = found.iter().map(|d| d.section.name()).collect();
        assert_eq!(names, ["a-2", "a-4", "a", "b"]);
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
