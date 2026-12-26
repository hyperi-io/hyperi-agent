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

use std::collections::{HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::catalogue::{Catalogue, Origin};
use crate::config::{DiscoverSection, FileSection, FilterSection, ServiceOverride, SourceSection};
use crate::cursor::StreamId;
use crate::pipeline::Backoff;
use crate::platform::Detected;
use crate::source::{Source, SourceCtx, SourceError};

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
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '[') {
            out.push('[');
            out.push(c);
            out.push(']');
        } else {
            out.push(c);
        }
    }
    out
}

/// A service in the catalogue, as one OS finds it.
pub trait Service: Send + Sync {
    /// The catalogue id.
    fn id(&self) -> &str;

    /// Step 1: each installed copy.
    ///
    /// # Errors
    ///
    /// Why the host has none.
    fn installed(&self) -> Result<Vec<Installed>, String>;

    /// Step 2: where this copy's config is, read from the service's own registration.
    ///
    /// # Errors
    ///
    /// Why it could not be found.
    fn config_of(&self, installed: &Installed) -> Result<PathBuf, String>;

    /// Step 3: the logs this copy writes, read out of its config.
    ///
    /// # Errors
    ///
    /// Why the config names none the agent can read.
    fn logs_from(&self, installed: &Installed, config: &Path) -> Result<Logs, String>;

    /// The filter rules of the log labelled `part` under the named profile, or `None` when the
    /// service has no profiles.
    fn filters_for(&self, _part: &str, _profile: &str) -> Option<Vec<FilterSection>> {
        None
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
        Err(why) => {
            report.skipped.push(format!("{id}{NOT_INSTALLED}: {why}"));
            return;
        }
    };
    let filters = overrides.and_then(|o| o.filters.clone());
    let profile = overrides.and_then(|o| o.profile.as_deref());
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
        let config = overrides
            .and_then(|o| o.config.clone())
            .map_or_else(|| service.config_of(&copy), Ok);
        let config = match config {
            Ok(config) => config,
            Err(why) => {
                report.skipped.push(format!(
                    "{base}: installed, but its config was not found: {why}"
                ));
                continue;
            }
        };
        match service.logs_from(&copy, &config) {
            Ok(logs) if !logs.sources.is_empty() => {
                report
                    .skipped
                    .extend(logs.refused.iter().map(|line| format!("{base}: {line}")));
                for log in logs.sources {
                    let mut section = log.section;
                    let name = format!("{base}-{}", log.part);
                    if taken.contains(&name) {
                        continue;
                    }
                    section.set_name(name);
                    if let Some(filters) = &filters {
                        section.set_filters(filters.clone());
                    } else if let Some(profile) = profile
                        && let Some(rules) = service.filters_for(&log.part, profile)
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
            Err(why) => report.skipped.push(format!(
                "{base}: no log read from {}: {why}",
                config.display()
            )),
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
        }
    }
}

/// A discovered source running, the section it was built from and its own stop.
struct Child {
    task: JoinHandle<Result<(), SourceError>>,
    section: serde_json::Value,
    stop: CancellationToken,
    started: Instant,
}

/// The wait of a child that stopped on its own.
struct Retry {
    backoff: Backoff,
    at: Instant,
}

/// The first child to stop, by name, with how it ended.
async fn first_stopped(
    children: &mut HashMap<String, Child>,
) -> (String, Result<Result<(), SourceError>, JoinError>) {
    poll_fn(|cx| {
        for (name, child) in &mut *children {
            if let Poll::Ready(ended) = Pin::new(&mut child.task).poll(cx) {
                return Poll::Ready((name.clone(), ended));
            }
        }
        Poll::Pending
    })
    .await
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
        tracing::warn!("a discovered service has a log that is not read: {line}");
        ctx.registry.source("discover").note_error(line);
    }
    *said = now;
}

/// A section as data, compared to tell whether a service's logs changed between scans.
fn shape(section: &SourceSection) -> serde_json::Value {
    let mut shape = serde_json::to_value(section).unwrap_or_default();
    // Left out of the config, so out of its data too.
    if let SourceSection::File(file) = section {
        shape["owners"] = file.owners.clone().into();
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
        tokio::spawn(async move {
            let mut children: HashMap<String, Child> = HashMap::new();
            let mut retries: HashMap<String, Retry> = HashMap::new();
            loop {
                let (services, section) = (Arc::clone(&services), Arc::clone(&section));
                let listed = Arc::clone(&taken);
                let look = move || find_all(&services, &section, &listed);
                let report = tokio::task::spawn_blocking(look).await;
                // `None` when looking failed, which says nothing of the services found before.
                let wanted: Option<HashMap<String, Detected>> = match report {
                    Ok(report) => {
                        say_skipped(report.skipped, &said, &ctx);
                        let named = report.found.into_iter();
                        let named = named.map(|found| (found.section.name().to_owned(), found));
                        Some(named.collect())
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "looking for services failed; reading on from those already found");
                        let why = format!("looking for services failed: {e}");
                        ctx.registry.source("discover").note_error(&why);
                        None
                    }
                };
                if let Some(wanted) = &wanted {
                    retries.retain(|name, _| wanted.contains_key(name));
                }
                let ended: Vec<String> = children
                    .iter()
                    .filter(|(name, child)| {
                        wanted.as_ref().is_some_and(|wanted| {
                            wanted
                                .get(*name)
                                .is_none_or(|found| shape(&found.section) != child.section)
                        })
                    })
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in ended {
                    if let Some(child) = children.remove(&name) {
                        let why = if wanted.as_ref().is_some_and(|w| w.contains_key(&name)) {
                            "its logs changed"
                        } else {
                            "its service is gone"
                        };
                        tracing::info!(source = %name, "stopping a discovered source: {why}");
                        child.stop.cancel();
                        let _ = child.task.await;
                    }
                }
                // One time for the whole pass, or a retry due while others are built is missed.
                let began = Instant::now();
                for (name, found) in wanted.into_iter().flatten() {
                    let waits = retries.get(&name).is_some_and(|r| r.at > began);
                    if waits || children.contains_key(&name) {
                        continue;
                    }
                    match build(&found.section) {
                        Ok(source) => {
                            tracing::info!(source = %name, reason = %found.reason, "reading a discovered service");
                            let cursors = ctx.stored.matching(|stream| source.owns(stream)).await;
                            if ctx.shutdown.is_cancelled() {
                                break;
                            }
                            let own = ctx.shutdown.child_token();
                            let child_ctx = SourceCtx {
                                cursors,
                                stored: ctx.stored.clone(),
                                out: ctx.out.clone(),
                                shutdown: own.clone(),
                                start_no: ctx.registry.next_start(),
                                registry: Arc::clone(&ctx.registry),
                            };
                            let child = Child {
                                task: source.spawn(child_ctx),
                                section: shape(&found.section),
                                stop: own,
                                started: Instant::now(),
                            };
                            children.insert(name, child);
                        }
                        Err(why) => {
                            tracing::warn!(source = %name, %why, "discovered source cannot be built");
                        }
                    }
                }
                let now = Instant::now();
                let due = retries
                    .values()
                    .map(|r| r.at)
                    .filter(|at| *at > began)
                    .min();
                let look_again = due.map_or(now + rescan, |at| at.min(now + rescan));
                // Shutdown first, as it stops the children too.
                let (name, ended) = tokio::select! {
                    biased;
                    () = ctx.shutdown.cancelled() => break,
                    stopped = first_stopped(&mut children) => stopped,
                    () = tokio::time::sleep_until(look_again) => continue,
                };
                let ran = children.remove(&name).map(|child| child.started.elapsed());
                let why = match ended {
                    Ok(Ok(())) => "stopped without being asked to".to_owned(),
                    Ok(Err(e)) => e.message,
                    Err(e) => format!("ended abnormally: {e}"),
                };
                tracing::warn!(source = %name, %why, "a discovered source stopped");
                ctx.registry.note_restart(&name, &why);
                let retry = retries.entry(name).or_insert_with(|| Retry {
                    backoff: ctx.registry.backoff(),
                    at: now,
                });
                retry.at = Instant::now() + retry.backoff.after_run(ran.unwrap_or_default());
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
    use super::*;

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
            ("/v/[old]/a*b?", "/v/[[]old]/a[*]b[?]"),
            (r"D:\[old]\a*b?", r"D:\[[]old]\a[*]b[?]"),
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
