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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::catalogue::{Catalogue, Origin};
use crate::config::{DiscoverSection, FileSection, FilterSection, ServiceOverride, SourceSection};
use crate::cursor::{Cursors, StreamId};
use crate::platform::Detected;
use crate::source::{Source, SourceCtx, SourceError};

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
#[must_use]
pub fn discover(
    catalogue: &Catalogue,
    services: &[Arc<dyn Service>],
    section: &DiscoverSection,
) -> Report {
    let mut report = find_all(services, section);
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
fn find_all(services: &[Arc<dyn Service>], section: &DiscoverSection) -> Report {
    let mut report = Report::default();
    for service in services.iter().filter(|s| section.selects(s.id())) {
        find(
            service.as_ref(),
            section.overrides.get(service.id()),
            &mut report,
        );
    }
    report
}

fn find(service: &dyn Service, overrides: Option<&ServiceOverride>, report: &mut Report) {
    let id = service.id();
    let copies = match service.installed() {
        Ok(copies) if !copies.is_empty() => copies,
        Ok(_) => {
            report.skipped.push(format!("{id}: not installed"));
            return;
        }
        Err(why) => {
            report.skipped.push(format!("{id}: not installed: {why}"));
            return;
        }
    };
    let filters = overrides.and_then(|o| o.filters.clone());
    let profile = overrides.and_then(|o| o.profile.as_deref());
    if let Some(fixed) = overrides.filter(|o| !o.paths.is_empty()) {
        let details: Vec<&str> = copies.iter().map(|copy| copy.detail.as_str()).collect();
        let mut section =
            SourceSection::File(FileSection::new(format!("{id}-files"), fixed.paths.clone()));
        if let Some(filters) = filters {
            section.set_filters(filters);
        }
        report.found.push(Detected {
            section,
            reason: format!("{}; paths from discover.overrides.{id}", details.join("; ")),
        });
        return;
    }
    for copy in copies {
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
                    section.set_name(format!("{base}-{}", log.part));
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

/// Builds a source for a discovered section: the core's own types, or the platform's.
pub type BuildSource = Arc<dyn Fn(&SourceSection) -> Result<Arc<dyn Source>, String> + Send + Sync>;

/// Runs discovery at start and on every rescan, and reads each service it finds.
///
/// Each found log is a child source with its own name, so a service installed after start
/// is picked up at the next rescan and its cursors survive a restart. A child that stops
/// fails this source, which the pipeline restarts from the positions it acknowledged.
pub struct ServicesSource {
    services: Arc<Vec<Arc<dyn Service>>>,
    section: Arc<DiscoverSection>,
    rescan: Duration,
    build: BuildSource,
    /// Source names the config already uses: an explicit source wins.
    taken: Arc<HashSet<String>>,
    prefixes: Vec<String>,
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
        }
    }
}

/// A discovered source running, the section it was built from and its own stop.
struct Child {
    task: JoinHandle<Result<(), SourceError>>,
    section: serde_json::Value,
    stop: CancellationToken,
}

/// A section as data, compared to tell whether a service's logs changed between scans.
fn shape(section: &SourceSection) -> serde_json::Value {
    serde_json::to_value(section).unwrap_or_default()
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
        let rescan = self.rescan;
        tokio::spawn(async move {
            let mut children: HashMap<String, Child> = HashMap::new();
            // The children's own stop, so one that fails takes the others down with it.
            let stop = ctx.shutdown.child_token();
            loop {
                // A stopped child fails the whole source: the supervisor restarts it from the
                // positions acknowledged since, which this source's own start cannot know.
                let stopped = children
                    .iter()
                    .find(|(_, child)| child.task.is_finished())
                    .map(|(name, _)| name.clone());
                if let Some(name) = stopped {
                    let why = match children.remove(&name) {
                        Some(child) => match child.task.await {
                            Ok(Ok(())) => "stopped without being asked to".to_owned(),
                            Ok(Err(e)) => e.message,
                            Err(e) => format!("ended abnormally: {e}"),
                        },
                        None => String::new(),
                    };
                    ctx.registry.source(&name).note_error(&why);
                    stop.cancel();
                    for (_, child) in children {
                        let _ = child.task.await;
                    }
                    return Err(SourceError {
                        source_name: name,
                        message: why,
                    });
                }
                let (services, section) = (Arc::clone(&services), Arc::clone(&section));
                let report = tokio::task::spawn_blocking(move || find_all(&services, &section))
                    .await
                    .unwrap_or_default();
                let wanted: HashMap<String, Detected> = report
                    .found
                    .into_iter()
                    .map(|found| (found.section.name().to_owned(), found))
                    .filter(|(name, _)| !taken.contains(name))
                    .collect();
                let ended: Vec<String> = children
                    .iter()
                    .filter(|(name, child)| {
                        wanted
                            .get(*name)
                            .is_none_or(|found| shape(&found.section) != child.section)
                    })
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in ended {
                    if let Some(child) = children.remove(&name) {
                        let why = if wanted.contains_key(&name) {
                            "its logs changed"
                        } else {
                            "its service is gone"
                        };
                        tracing::info!(source = %name, "stopping a discovered source: {why}");
                        child.stop.cancel();
                        let _ = child.task.await;
                    }
                }
                for (name, found) in wanted {
                    if children.contains_key(&name) {
                        continue;
                    }
                    match build(&found.section) {
                        Ok(source) => {
                            tracing::info!(source = %name, reason = %found.reason, "reading a discovered service");
                            let mut cursors: Cursors = ctx
                                .cursors
                                .iter()
                                .filter(|(stream, _)| source.owns(stream))
                                .map(|(s, c)| (s.clone(), c.clone()))
                                .collect();
                            cursors.extend(ctx.stored.matching(|stream| source.owns(stream)));
                            let own = stop.child_token();
                            let child_ctx = SourceCtx {
                                cursors,
                                stored: ctx.stored.clone(),
                                out: ctx.out.clone(),
                                shutdown: own.clone(),
                                start_no: ctx.start_no,
                                registry: Arc::clone(&ctx.registry),
                            };
                            let child = Child {
                                task: source.spawn(child_ctx),
                                section: shape(&found.section),
                                stop: own,
                            };
                            children.insert(name, child);
                        }
                        Err(why) => {
                            tracing::warn!(source = %name, %why, "discovered source cannot be built");
                        }
                    }
                }
                tokio::select! {
                    () = ctx.shutdown.cancelled() => break,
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
    use super::*;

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
