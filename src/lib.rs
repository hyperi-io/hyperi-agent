// Project:   hyperi-agent
// File:      src/lib.rs
// Purpose:   Command handling and the wiring of sources and sinks for this OS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Command handling and the wiring of sources and sinks for this OS.

#![forbid(unsafe_code)]

mod tap;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent_core::attack::Tables;
use agent_core::catalogue::Catalogue;
use agent_core::cert_health::{CertWatch, ExplainTls};
use agent_core::checks::source::{ChecksSource, Settings as ChecksSettings};
use agent_core::config::{
    AgentConfig, DiscoverSection, FileSection, FilterSection, LogLevel, MetricsSection, Origin,
    SinkSection, SourceSection,
};
use agent_core::cursor::{CursorStore, replace_private_file};
use agent_core::discover::{self, BuildFilter, BuildSource, Service, ServicesSource};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::{FileTailConfig, FileTailSource};
use agent_core::filter::{FilteredSink, FilteredSource, RecordFilter, Scrubbing};
use agent_core::grpc_sink::GrpcSink;
use agent_core::hashes::{self, Hashes};
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::level::{BuildLevel, LevelControl, LeveledSource, Selection};
use agent_core::metrics::{Export, Run as MetricsRun};
use agent_core::otlp_sink::{OtlpConnection, OtlpSink, connect};
use agent_core::own_events::{self, Kind, OwnEventsSource};
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::platform::{DefaultPaths, Detected, HostFacts, Platform};
use agent_core::product;
use agent_core::record::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id};
use agent_core::reload::ReloadRequest;
use agent_core::route::{Net, Proven, RoutedSink, Timing};
use agent_core::rules::NoiseFilter;
use agent_core::scrub::Scrubbers;
#[cfg(unix)]
use agent_core::secret_files::helper;
use agent_core::secret_files::source::{SecretsSource, Settings as SecretsSettings};
use agent_core::service_metrics::{self, Measured};
use agent_core::sink::Sink;
use agent_core::source::Source;
use agent_core::syslog_sink::SyslogSink;
use agent_core::tags::{self, HostDetail};
use agent_core::tap::{Request, Stage};
use agent_core::udp_sink::UdpSink;
use agent_core::unit_journals::UnitJournals;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tokio::time::Instant;
use tracing::Level;

/// How long the service metrics helper runs with nothing to stop it. The agent stops it sooner.
const HELPER_LIMIT: Duration = Duration::from_secs(25);

/// The time between two counts of the files that hold tokens, and how long after a start the
/// first one waits, so a host that is starting has its own work done.
const SECRETS_EVERY: Duration = Duration::from_hours(24);
const SECRETS_FIRST: Duration = Duration::from_mins(2);
/// How long the process that counts them has, a minute over its own limit.
const SECRETS_LIMIT: Duration = Duration::from_mins(6);

pub mod logging;

/// A multi-thread runtime with every driver on, and two workers on a host of one CPU, so a call
/// that blocks one doesn't hold up the watchdog's ping.
///
/// # Errors
///
/// Returns the OS error when the runtime's threads or drivers don't start.
pub fn new_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    scalo::runtime::multi_thread().build()
}

/// Runs `future` to its end on `runtime`, then ends the runtime, waiting `grace` at most for
/// blocking threads.
///
/// Dropping a runtime waits for its blocking threads for as long as they take, so a read stuck
/// on a dead mount would hold the process at stop. A thread still running after `grace` is left
/// behind, and the process exit ends it.
pub fn run_to_exit<F: std::future::Future>(
    runtime: tokio::runtime::Runtime,
    grace: Duration,
    future: F,
) -> F::Output {
    let output = runtime.block_on(future);
    runtime.shutdown_timeout(grace);
    output
}

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(name = "hyperi-agent", version = agent_core::VERSION, about)]
pub struct Args {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the agent in the foreground until stopped.
    Run {
        /// The config file. Defaults to this OS's config path.
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Run as the installed service does: under the Windows service control manager, or on
        /// macOS with the log written to a rotated file.
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Check a config file and exit.
    Validate {
        /// The config file. Defaults to this OS's config path.
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Also print the sources that will run, and why each was chosen.
        #[arg(long)]
        explain: bool,
    },
    /// Watch records live as the running agent handles them, one JSON object a line. Needs root or the agent's own account, or an elevated prompt on Windows.
    Tap {
        /// Show records after each source's filter rules and before the sink's, rather than as they go to the sink.
        #[arg(long)]
        before_filter: bool,
        /// Show only the records this CEL expression matches, written as a filter rule is, such as `event.message.contains("denied")`.
        #[arg(long)]
        filter: Option<String>,
        /// Show only the records of the source of this name.
        #[arg(long)]
        source: Option<String>,
        /// The config file, for the state folder the socket is in on Linux and macOS. Defaults to this OS's config path.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Read the figures of the services on this host once. The agent runs this itself each interval.
    #[command(hide = true)]
    ServiceMetrics,
    /// Count the files that hold tokens once. The agent runs this itself each day.
    #[command(hide = true)]
    SecretFiles,
    /// Find the files on this host that hold tokens.
    Secrets {
        /// What to do.
        #[command(subcommand)]
        action: SecretsAction,
    },
    /// List the service catalogue, or print one service's definition.
    Services {
        /// What to print.
        #[command(subcommand)]
        action: ServicesAction,
    },
}

impl Command {
    /// The level the log starts with unless `LOG_LEVEL` or `RUST_LOG` names a level. `run`
    /// logs at info and the other commands at warn.
    #[must_use]
    pub const fn default_log_level(&self) -> Level {
        match self {
            Self::Run { .. } => Level::INFO,
            Self::Validate { .. }
            | Self::Tap { .. }
            | Self::ServiceMetrics
            | Self::SecretFiles
            | Self::Secrets { .. }
            | Self::Services { .. } => Level::WARN,
        }
    }

    /// Whether SIGHUP reloads the config. For the other commands it ends the process, as a
    /// closed terminal expects.
    #[must_use]
    pub const fn reloads_on_sighup(&self) -> bool {
        matches!(self, Self::Run { .. })
    }
}

/// `secrets` subcommands.
#[derive(Debug, Subcommand)]
pub enum SecretsAction {
    /// Print the path of each file that holds a token, who can read it and the rule that knew it. Nothing is sent. Needs root to read every home.
    List {
        /// The folder a disk of another machine is mounted at, to read that system's homes.
        #[arg(long)]
        root: Option<PathBuf>,
        /// The config file, for `secrets.folders`. Defaults to this OS's config path.
        #[arg(short, long, conflicts_with = "root")]
        config: Option<PathBuf>,
    },
}

/// `services` subcommands.
#[derive(Debug, Subcommand)]
pub enum ServicesAction {
    /// Every service discovery can find, and the file each comes from.
    List {
        /// The config file, for its site definitions. Defaults to this OS's config path.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Print one service's definition as written, a start for a site's own.
    Show {
        /// The service's id.
        id: String,
        /// The OS whose definition to print, where two have one. Defaults to this one.
        #[arg(long, value_parser = ["linux", "windows"])]
        os: Option<String>,
        /// The config file, for its site definitions. Defaults to this OS's config path.
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

/// This build's platform.
#[must_use]
pub fn platform() -> Arc<dyn Platform> {
    #[cfg(target_os = "linux")]
    return Arc::new(agent_linux::LinuxPlatform);
    #[cfg(windows)]
    return Arc::new(agent_windows::WindowsPlatform);
    #[cfg(target_os = "macos")]
    return Arc::new(agent_macos::MacosPlatform);
}

/// Runs a parsed command.
///
/// # Errors
///
/// Returns the config error, or the error that stopped the agent.
pub async fn dispatch(args: Args) -> Result<()> {
    #[cfg(windows)]
    {
        agent_core::secret::set_file_check(agent_windows::acl::check);
        agent_core::secret::set_file_identity(agent_windows::file_identity::identity);
        agent_core::file_tail::set_link_check(agent_windows::links::CHECK);
        agent_core::file_tail::set_lender(agent_windows::lease::open);
    }
    let platform = platform();
    match args.command {
        Command::Validate { config, explain } => {
            let setup = Setup::load(platform.as_ref(), config)?;
            let stats = Arc::<PipelineStats>::default();
            let scrubbers = setup.scrubbers(&stats, None)?;
            let filtering = setup.filtering(platform.as_ref(), &stats, scrubbers);
            let sources = setup.sources(&platform, &filtering)?;
            build_sink(
                &setup.config.sink,
                &platform.net(),
                None,
                &setup.host,
                &setup.agent,
                &filtering,
            )?;
            metrics_destination(&setup)?;
            let mut found: Vec<Detected> = Vec::new();
            if setup.config.discover.is_on() {
                let services = platform.services(&setup.config.catalogue)?;
                let report = discover::discover(
                    &setup.config.catalogue,
                    &services,
                    &setup.config.discover,
                    &setup.taken(),
                );
                found = report.found;
                if explain {
                    if services.is_empty() {
                        say(format_args!(
                            "discover: this build has no service catalogue for {}\n",
                            setup.facts.os
                        ))?;
                    }
                    for defined in &report.defined {
                        say(format_args!("discover: {defined}\n"))?;
                    }
                    for Detected { section, reason } in &found {
                        say(format_args!(
                            "{} ({}): {reason}\n",
                            section.name(),
                            section.kind()
                        ))?;
                    }
                    for skipped in &report.skipped {
                        say(format_args!("skipped: {skipped}\n"))?;
                    }
                    for left_out in &report.left_out {
                        say(format_args!("left out: {left_out}\n"))?;
                    }
                }
            }
            if explain {
                for (key, from) in AgentConfig::key_sources(&setup.path)? {
                    say(format_args!("config: {key} from {from}\n"))?;
                }
                for line in idle_profiles(platform.as_ref(), &setup.config) {
                    say(format_args!("profiles: {line}\n"))?;
                }
                for (section, reason) in &setup.chosen {
                    say(format_args!(
                        "{} ({}): {reason}\n",
                        section.name(),
                        section.kind()
                    ))?;
                }
                let mut chosen = setup.sections();
                chosen.extend(found.iter().map(|one| &one.section));
                for line in platform.explain_audit(&chosen) {
                    say(format_args!("{line}\n"))?;
                }
                for gap in platform.audit_gaps(&chosen) {
                    say(format_args!("audit: {gap}\n"))?;
                }
            }
            let measured = &setup.config.metrics;
            if explain && measured.is_on() && measured.services.enabled {
                let discover = &setup.config.discover;
                let found = Measured::of(platform.as_ref(), &setup.config.catalogue, discover);
                for line in service_metrics::explain(&measured.services, &found, discover) {
                    say(format_args!("{line}\n"))?;
                }
            }
            let heartbeat = match setup.config.pipeline.heartbeat_secs {
                0 => String::new(),
                secs => format!(", plus a heartbeat every {secs}s"),
            };
            say(format_args!(
                "{}: ok, {} sources{heartbeat}\n",
                setup.path.display(),
                sources.len() + found.len()
            ))?;
            Ok(())
        }
        Command::Services { action } => services(platform.as_ref(), action),
        Command::Secrets {
            action: SecretsAction::List { root, config },
        } => list_secrets(platform.as_ref(), root, config.as_deref()),
        Command::SecretFiles => count_secrets(platform.as_ref()),
        Command::ServiceMetrics => {
            let read = service_metrics::helper(platform, io::stdin(), io::stdout());
            // Past the agent's own limit, it was killed and can't end this.
            let code = match tokio::time::timeout(HELPER_LIMIT, read).await {
                Ok(Ok(())) => 0,
                _ => 1,
            };
            // A counter's DLL that never returns would hold the end of the runtime.
            std::process::exit(code)
        }
        Command::Tap {
            before_filter,
            filter,
            source,
            config,
        } => {
            let stage = if before_filter {
                Stage::Before
            } else {
                Stage::After
            };
            let request = Request {
                stage,
                filter,
                source,
            };
            tap::view(platform.as_ref(), config, &request).await
        }
        Command::Run {
            config,
            service: false,
        } => {
            let reload = ReloadRequest::default();
            reload_on_sighup(&reload);
            Box::pin(run(&platform, config, signal_handler(), false, reload)).await
        }
        Command::Run {
            config,
            service: true,
        } => {
            #[cfg(target_os = "macos")]
            {
                run_launchd(platform, config).await
            }
            #[cfg(not(target_os = "macos"))]
            {
                run_service(platform, config)
            }
        }
    }
}

/// What a source needs beside its section: where its rules count their drops, whether complex
/// rules are allowed, the scrubbers, the rules every source runs, the noise its selection leaves
/// out, and the built-in labels when `attack_labels` is on.
#[derive(Clone)]
struct Filtering {
    stats: Arc<PipelineStats>,
    allow_complex: bool,
    /// Whether the site turned container logs on.
    containers: bool,
    scrubbers: Arc<Scrubbers>,
    everywhere: Arc<[FilterSection]>,
    noise: NoiseFilter,
    tables: Option<Arc<Tables>>,
}

/// The most of a labels file read, in bytes.
const MAX_LABELS_BYTES: u64 = 1 << 20;

/// The built-in labels, and on a Mac those of the macOS endpoint integration. Without its file the
/// integration's events are labelled from the ids already in their keys.
fn tables(platform: &dyn Platform) -> Tables {
    let mut tables = Tables::builtin();
    let Some(file) = platform.labels_file() else {
        return tables;
    };
    if std::fs::symlink_metadata(&file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        tracing::info!(file = %file.display(), "no labels file of the macOS endpoint integration, so its events are labelled from the ids in their keys alone");
        return tables;
    }
    match read_labels(platform, &file).and_then(|text| tables.add_macos(&text)) {
        Ok(unknown) if unknown.is_empty() => {}
        Ok(unknown) => tracing::warn!(
            file = %file.display(),
            techniques = ?unknown,
            "techniques in the labels file that this agent's ATT&CK data doesn't have are left out"
        ),
        Err(error) => tracing::warn!(
            file = %file.display(),
            %error,
            "the labels file of the macOS endpoint integration isn't used, so its events are labelled from the ids in their keys alone"
        ),
    }
    tables
}

/// The text of a labels file that root alone can change.
fn read_labels(platform: &dyn Platform, file: &Path) -> Result<String, String> {
    platform.check_admin_only(file).map_err(|e| e.detail)?;
    if !std::fs::metadata(file).is_ok_and(|meta| meta.is_file()) {
        return Err("it is not a file".to_owned());
    }
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|open| open.take(MAX_LABELS_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_LABELS_BYTES {
        return Err(format!("it is over {MAX_LABELS_BYTES} bytes"));
    }
    Ok(text)
}

/// Builds the source for one section: the core's own types, or this OS's, behind its
/// filter rules and the default scrub.
fn build_source(
    platform: &dyn Platform,
    section: &SourceSection,
    host: &Host,
    agent: &AgentInfo,
    filtering: &Filtering,
) -> Result<Arc<dyn Source>, String> {
    let source: Arc<dyn Source> = match section {
        SourceSection::File(file) => {
            let tail = tail_config(platform, file, host, agent, filtering.containers);
            Arc::new(FileTailSource::new(tail))
        }
        other @ (SourceSection::WindowsEventLog(_)
        | SourceSection::Journald(_)
        | SourceSection::HyperiAudit(_)
        | SourceSection::UnifiedLog(_)
        | SourceSection::InstallHistory(_)) => platform
            .build_source(other, host, agent, &filtering.noise)
            .map_err(|e| e.to_string())?,
    };
    let Some(filter) = build_filter(section, filtering)? else {
        return Ok(source);
    };
    let filtered = FilteredSource::new(source, filter);
    let reads_units = matches!(section, SourceSection::Journald(j) if j.unit_journals.is_some());
    Ok(Arc::new(if reads_units {
        filtered.own_alone()
    } else {
        filtered
    }))
}

/// What a file source reads. `containers` is whether the site turned container logs on.
fn tail_config(
    platform: &dyn Platform,
    file: &FileSection,
    host: &Host,
    agent: &AgentInfo,
    containers: bool,
) -> FileTailConfig {
    let mut tail = file.to_tail_config(host, agent);
    if containers {
        tail.facts = platform.container_facts(&file.paths);
    }
    tail
}

/// The filter for `section`'s rules and those of every source, with the default scrub. Its drops
/// count against the section's name.
fn build_filter(
    section: &SourceSection,
    filtering: &Filtering,
) -> Result<Option<Arc<RecordFilter>>, String> {
    let (registry, name) = (
        Arc::clone(&filtering.stats.sources),
        section.name().to_owned(),
    );
    let on_drop = Arc::new(move || {
        if let Some(stats) = registry.find(&name) {
            stats.note_dropped();
        }
    });
    let scrubbing = Scrubbing {
        scrubbers: Arc::clone(&filtering.scrubbers),
        fallback: Some(filtering.scrubbers.mode()),
    };
    RecordFilter::with_labels(
        &[section.filters(), &filtering.everywhere].concat(),
        filtering.allow_complex,
        on_drop,
        Some(scrubbing),
        filtering.tables.as_ref(),
    )
}

/// Where a config is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read<'a> {
    /// This file, under the policy now in force.
    File(&'a Path),
    /// The file and the policy layer the agent last started on, whatever policy now says.
    Kept { copy: &'a Path, policy: &'a Path },
}

/// A loaded config with everything the platform fills in.
struct Setup {
    path: PathBuf,
    /// The file the config was read from. None when policy or the environment is all of it.
    read_from: Option<PathBuf>,
    config: AgentConfig,
    state_dir: PathBuf,
    facts: HostFacts,
    host: Host,
    agent: AgentInfo,
    chosen: Vec<(SourceSection, String)>,
    /// The discovered services whose journals the source of the whole journal reads.
    unit_journals: UnitJournals,
}

impl Setup {
    fn load(platform: &dyn Platform, path: Option<PathBuf>) -> Result<Self> {
        let path = path.unwrap_or_else(|| platform.paths().config);
        let read = path.clone();
        Self::load_reading(platform, path, Read::File(&read))
    }

    /// Loads the config held in `read` as the config at `path`, so `services.d` and the
    /// logs name `path` whichever file was read.
    fn load_reading(platform: &dyn Platform, path: PathBuf, read: Read<'_>) -> Result<Self> {
        let defaults = platform.paths();
        let config = match read {
            Read::File(file) => AgentConfig::load_as(file, &path)?,
            Read::Kept { copy, policy } => AgentConfig::load_kept(copy, policy, &path)?,
        };
        for warning in &config.warnings {
            tracing::warn!(config = %path.display(), "{warning}");
        }
        let read_from = match read {
            Read::File(file) => config.origin.file.is_some().then(|| file.to_owned()),
            Read::Kept { policy, .. } => Some(policy.to_owned()),
        };
        let state_dir = config.state_dir.clone().unwrap_or(defaults.state);
        let facts = platform.host();
        let host = Host {
            id: facts.id.as_deref().map(Into::into),
            name: facts.name.as_str().into(),
            os: facts.os.as_str().into(),
            via: None,
        };
        let id: String = config
            .agent
            .id
            .clone()
            .or_else(|| facts.id.clone())
            .unwrap_or_else(|| facts.name.clone());
        let agent = AgentInfo {
            version: agent_core::VERSION.into(),
            id,
        };
        let mut chosen: Vec<(SourceSection, String)> = config.sources.as_ref().map_or_else(
            || {
                platform
                    .detect_sources(&facts, &config.collection)
                    .into_iter()
                    .map(|Detected { section, reason }| (section, reason))
                    .collect()
            },
            |listed| {
                listed
                    .iter()
                    .map(|s| (s.clone(), "listed in the config".to_owned()))
                    .collect()
            },
        );
        let unit_journals = UnitJournals::default();
        unit_journals.share(chosen.iter_mut().map(|(section, _)| section));
        Ok(Self {
            path,
            read_from,
            config,
            state_dir,
            facts,
            host,
            agent,
            chosen,
            unit_journals,
        })
    }

    /// What the sources need beside their sections, counting into `stats`.
    fn filtering(
        &self,
        platform: &dyn Platform,
        stats: &Arc<PipelineStats>,
        scrubbers: Arc<Scrubbers>,
    ) -> Filtering {
        let config = &self.config;
        Filtering {
            stats: Arc::clone(stats),
            allow_complex: config.pipeline.allow_complex_filters,
            containers: config.discover.containers,
            scrubbers,
            everywhere: config.filters.as_slice().into(),
            noise: NoiseFilter::new(config.noise_filter, &config.noise_filter_except),
            tables: config.attack_labels.then(|| Arc::new(tables(platform))),
        }
    }

    /// The scrubbers the config describes, counting into `stats`, with an install's own hash
    /// key kept in `key_dir`.
    fn scrubbers(&self, stats: &PipelineStats, key_dir: Option<&Path>) -> Result<Arc<Scrubbers>> {
        Scrubbers::new(&self.config.scrub, key_dir, Arc::clone(&stats.scrub))
            .map(Arc::new)
            .map_err(anyhow::Error::msg)
            .context("building the scrubber")
    }

    fn sources(
        &self,
        platform: &Arc<dyn Platform>,
        filtering: &Filtering,
    ) -> Result<Vec<Arc<dyn Source>>> {
        let discovers =
            self.config.discover.is_on() && !platform.services(&self.config.catalogue)?.is_empty();
        if self.chosen.is_empty() && !discovers {
            bail!(
                "no sources: the config lists none and nothing was detected on this {} host",
                self.facts.os
            );
        }
        let mut sources: Vec<Arc<dyn Source>> = Vec::new();
        for (section, _) in &self.chosen {
            sources.push(
                build_source(
                    platform.as_ref(),
                    section,
                    &self.host,
                    &self.agent,
                    filtering,
                )
                .map_err(anyhow::Error::msg)?,
            );
        }
        Ok(sources)
    }

    /// Puts the default selection in `sources` under a [`LevelControl`], so the load budget can
    /// step its level. None when the config lists its sources, as levels apply to the default
    /// selection alone.
    fn leveled(
        &self,
        platform: &Arc<dyn Platform>,
        sources: &mut Vec<Arc<dyn Source>>,
        filtering: &Filtering,
    ) -> Option<Arc<LevelControl>> {
        if self.config.sources.is_some() {
            if self.config.collection.budget.eps.is_some() {
                tracing::warn!("collection.budget has no effect: the config lists its sources");
            }
            return None;
        }
        if sources.is_empty() {
            return None;
        }
        let selection = if platform.levels_change_selection() {
            Selection::ByLevel
        } else {
            Selection::Fixed
        };
        let control = LevelControl::new(&self.config.collection, selection);
        let (platform, facts, host, agent) = (
            Arc::clone(platform),
            self.facts.clone(),
            self.host.clone(),
            self.agent.clone(),
        );
        let collection = self.config.collection.clone();
        let (filtering, unit_journals) = (filtering.clone(), self.unit_journals.clone());
        let build: BuildLevel = Arc::new(move |level| {
            let mut found = platform.detect_sources(&facts, &collection.at(level));
            unit_journals.share(found.iter_mut().map(|d| &mut d.section));
            found
                .iter()
                .map(|d| build_source(platform.as_ref(), &d.section, &host, &agent, &filtering))
                .collect()
        });
        let start = std::mem::take(sources);
        let leveled = LeveledSource::new(Arc::clone(&control), build, start);
        sources.push(Arc::new(leveled.telling(self.unit_journals.clone())));
        Some(control)
    }

    /// Every source that runs, in order.
    fn sections(&self) -> Vec<&SourceSection> {
        self.chosen.iter().map(|(section, _)| section).collect()
    }

    /// Source names the config already uses: an explicit source wins over a discovered one.
    fn taken(&self) -> HashSet<String> {
        self.chosen
            .iter()
            .map(|(s, _)| s.name().to_owned())
            .collect()
    }

    /// Logs the profiles that do nothing, and warns of what the host is set not to write or keep
    /// of what the sources read, those of the services it finds with them.
    fn audit_look(&self, platform: &Arc<dyn Platform>) -> impl FnOnce() + Send + use<> {
        let platform = Arc::clone(platform);
        let idle = idle_profiles(platform.as_ref(), &self.config);
        let (discover, catalogue) = (self.config.discover.clone(), self.config.catalogue.clone());
        let mut sections: Vec<SourceSection> = self.sections().into_iter().cloned().collect();
        let taken = self.taken();
        move || {
            for line in idle {
                tracing::info!("{line}");
            }
            if discover.is_on()
                && let Ok(services) = platform.services(&catalogue)
            {
                let report = discover::discover(&catalogue, &services, &discover, &taken);
                sections.extend(report.found.into_iter().map(|one| one.section));
            }
            for gap in platform.audit_gaps(&sections.iter().collect::<Vec<_>>()) {
                tracing::warn!("{gap}");
            }
        }
    }

    /// The source that finds and reads catalogue services, when the config turns it on.
    fn services_source(
        &self,
        platform: &Arc<dyn Platform>,
        filtering: &Filtering,
    ) -> Result<Option<Arc<dyn Source>>> {
        let services = if self.config.discover.is_on() {
            platform.services(&self.config.catalogue)?
        } else {
            Vec::new()
        };
        if services.is_empty() {
            self.unit_journals.set_none();
            return Ok(None);
        }
        let (platform, host, agent) = (Arc::clone(platform), self.host.clone(), self.agent.clone());
        let (filtering, rules) = (filtering.clone(), filtering.clone());
        let build: BuildSource = Arc::new(move |section: &SourceSection| {
            build_source(platform.as_ref(), section, &host, &agent, &filtering)
        });
        let filter: BuildFilter = Arc::new(move |section| build_filter(section, &rules));
        let source = ServicesSource::new(
            services,
            self.config.discover.clone(),
            Duration::from_secs(self.config.discover.rescan_secs),
            build,
            self.taken(),
        );
        Ok(Some(Arc::new(
            source.leaving_journals_to(self.unit_journals.clone(), filter),
        )))
    }
}

/// A line for each name in `profiles` the agent has nothing for on this OS.
fn idle_profiles(platform: &dyn Platform, config: &AgentConfig) -> Vec<String> {
    let os = std::env::consts::OS;
    let idle = |selected| config.collection.idle(os, selected, &config.catalogue);
    let anywhere = idle(platform.profiles());
    let here = anywhere.iter();
    let mut lines: Vec<String> = here
        .map(|name| format!("`{name}` in profiles adds nothing to the agent on {os}"))
        .collect();
    if config.sources.is_some() {
        let mut names = idle(&[]);
        names.retain(|name| !anywhere.contains(name));
        let why = "in profiles has no effect, as the config lists its sources";
        lines.extend(names.iter().map(|name| format!("`{name}` {why}")));
        if config.collection.named_level().is_some() {
            lines.push(format!("the level {why}"));
        }
    }
    lines
}

/// Sets up scalo's global cascade from policy and the environment. A config load sets it up
/// the same way and keeps the first.
fn setup_cascade() {
    if let Err(e) = agent_core::config::setup_policy_cascade() {
        tracing::error!(error = %e, "the config from policy and the environment did not build");
    }
}

/// scalo's signal handler reads its `shutdown` section from the cascade, which the config load
/// would set up too late.
fn signal_handler() -> tokio_util::sync::CancellationToken {
    setup_cascade();
    scalo::shutdown::install_signal_handler()
}

/// Prints to standard output. A reader that stopped early, as `head` does, is no error.
fn say(text: fmt::Arguments<'_>) -> io::Result<()> {
    match io::stdout().lock().write_fmt(text) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        printed => printed,
    }
}

/// Prints the catalogue, or one definition's YAML.
fn services(platform: &dyn Platform, action: ServicesAction) -> Result<()> {
    // Nothing loads a config here, and the catalogue checks read scalo's cascade.
    setup_cascade();
    let (config, shown) = match action {
        ServicesAction::List { config } => (config, None),
        ServicesAction::Show { id, os, config } => (config, Some((id, os))),
    };
    let catalogue = catalogue_for(platform, config)?;
    let Some((id, os)) = shown else {
        for entry in catalogue.entries() {
            let replaces = entry.replaces.as_ref().map_or_else(String::new, |origin| {
                format!(", replacing the one {origin}")
            });
            say(format_args!(
                "{}\t{}\t{}\t{}{replaces}\n",
                entry.id, entry.os, entry.name, entry.origin
            ))?;
        }
        return Ok(());
    };
    let (entry, on) = os.map_or_else(
        || (catalogue.entry(&id), String::new()),
        |os| (catalogue.entry_on(&id, &os), format!(" for {os}")),
    );
    let entry = entry.with_context(|| format!("no service `{id}`{on} in the catalogue"))?;
    say(format_args!("{}", entry.source))?;
    Ok(())
}

/// Prints the files that hold tokens on this host, or on the disk mounted at `root`.
#[cfg(unix)]
fn list_secrets(
    platform: &dyn Platform,
    root: Option<PathBuf>,
    config: Option<&Path>,
) -> Result<()> {
    use agent_core::config::ConfigError;

    let root = root.unwrap_or_else(|| "/".into());
    let root = root
        .canonicalize()
        .with_context(|| root.display().to_string())?;
    let default = platform.paths().config;
    // The site's folders are this host's, and never the other machine's.
    let folders = if root == Path::new("/") {
        match (AgentConfig::load(config.unwrap_or(&default)), config) {
            (Ok(config), _) => config.secrets.folders,
            (Err(e), Some(_)) => return Err(e.into()),
            (Err(ConfigError::Untrusted(_)), None) if is_missing(&default) => Vec::new(),
            // Such as a credential file that belongs to the agent's own account.
            (Err(e), None) => {
                let told = "without the folders in `secrets.folders`";
                let _ = writeln!(io::stderr(), "{told}: {e}");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let mut print = |line: &str| writeln!(io::stdout().lock(), "{line}");
    match helper::list(platform, &root, &folders, &mut print) {
        // The reader has seen enough, as `head` does.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        listed => Ok(listed?),
    }
}

#[cfg(unix)]
fn is_missing(path: &Path) -> bool {
    let about = path.symlink_metadata();
    about.is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// The agent's child process that counts them.
#[cfg(unix)]
fn count_secrets(platform: &dyn Platform) -> Result<()> {
    Ok(helper::helper(platform, io::stdin(), &mut io::stdout())?)
}

#[cfg(not(unix))]
fn list_secrets(_: &dyn Platform, _: Option<PathBuf>, _: Option<&Path>) -> Result<()> {
    bail!("this command is for Linux and macOS")
}

#[cfg(not(unix))]
fn count_secrets(_: &dyn Platform) -> Result<()> {
    bail!("this command is for Linux and macOS")
}

/// The catalogue a config sees: the built-ins and its site definitions, read without the rest of
/// the config, or the built-ins alone when no config is given and none is at this OS's path.
fn catalogue_for(platform: &dyn Platform, config: Option<PathBuf>) -> Result<Catalogue> {
    let default = || {
        let path = platform.paths().config;
        path.exists().then_some(path)
    };
    let Some(path) = config.or_else(default) else {
        return Ok(Catalogue::built_in()?);
    };
    Ok(Catalogue::from_config(&path)?)
}

/// Hands the process to the service control manager. A stop cancels scalo's own token, so its
/// buffer and config watcher stop with the agent.
#[cfg(windows)]
fn run_service(platform: Arc<dyn Platform>, path: Option<PathBuf>) -> Result<()> {
    let log = platform.paths().state.join("agent.log");
    own_events::global().set_local(agent_windows::service::event_log_writer());
    agent_windows::service::run_as_service(
        log,
        scalo::shutdown::token(),
        Box::new(move |shutdown, reload| {
            let runtime = new_runtime().map_err(|e| e.to_string())?;
            run_to_exit(
                runtime,
                agent_core::pipeline::EXIT_GRACE,
                run(&platform, path, shutdown, true, reload),
            )
            .map_err(|e| format!("{e:#}"))
        }),
    )
    .map_err(anyhow::Error::msg)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn run_service(_platform: Arc<dyn Platform>, _path: Option<PathBuf>) -> Result<()> {
    bail!(
        "--service runs under the Windows service control manager or launchd, which this OS does not have"
    )
}

/// Runs as the launchd daemon: launchd never rotates the file it appends stderr to, so the log
/// goes to a file the agent rotates. The error that stops the agent is logged before the file
/// closes, as stderr then goes nowhere.
#[cfg(target_os = "macos")]
async fn run_launchd(platform: Arc<dyn Platform>, path: Option<PathBuf>) -> Result<()> {
    let log = agent_macos::service_log::copy_stderr_to_file(&agent_macos::service_log::path())
        .inspect_err(|e| tracing::warn!(error = %e, "the log file can't be written, so launchd keeps the log"))
        .ok();
    let reload = ReloadRequest::default();
    reload_on_sighup(&reload);
    let result = Box::pin(run(&platform, path, signal_handler(), true, reload)).await;
    if let Err(e) = &result {
        tracing::error!(error = %format!("{e:#}"), "the agent stopped with an error");
    }
    agent_core::flush_log();
    drop(log);
    result
}

/// Takes SIGHUP from its default, which ends the process, before anything slow runs. A SIGHUP
/// before the reload watch starts is dropped: the config is still being read.
///
/// # Errors
///
/// The handler could not be installed.
#[cfg(unix)]
pub fn hold_sighup() -> std::io::Result<()> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).map(drop)
}

/// Windows has no SIGHUP.
///
/// # Errors
///
/// None.
#[cfg(not(unix))]
pub const fn hold_sighup() -> std::io::Result<()> {
    Ok(())
}

/// Asks for a reload each time the process gets SIGHUP.
#[cfg(unix)]
fn reload_on_sighup(reload: &ReloadRequest) {
    let mut watch = scalo::config::watch::ConfigWatch::new(None, Duration::ZERO).with_sighup(true);
    let reload = reload.clone();
    tokio::spawn(async move {
        loop {
            watch.next_trigger().await;
            reload.request();
        }
    });
}

/// Windows has no SIGHUP: the service control manager's parameter change asks instead.
#[cfg(not(unix))]
const fn reload_on_sighup(_reload: &ReloadRequest) {}

/// A config read and built into everything a run of the pipeline needs.
struct Built {
    setup: Setup,
    sources: Vec<Arc<dyn Source>>,
    sink: Arc<dyn Sink>,
    /// Watches when the client certificates expire, if the config names any.
    cert: Option<Arc<CertWatch>>,
    /// Steps the default selection's level, when the config lists no sources.
    level: Option<Arc<LevelControl>>,
    /// The connection `metrics.otlp` names, when the config sets one.
    metrics_otlp: Option<OtlpConnection>,
    /// What the sources and the sink's scrub rules scrub with.
    scrubbers: Arc<Scrubbers>,
    /// What the sources label with, when `attack_labels` is on.
    tables: Option<Arc<Tables>>,
    /// The services to read metrics from, when that is on.
    measured: Option<Vec<Arc<dyn Service>>>,
    store: CursorStore,
}

/// Reads the config in `read` as the config at `path`, and builds its sources and sink. Filter
/// drops and scrub finds count in `stats`.
fn build(
    platform: &Arc<dyn Platform>,
    path: &Path,
    read: Read<'_>,
    stats: &Arc<PipelineStats>,
) -> Result<Built> {
    let setup = Setup::load_reading(platform.as_ref(), path.to_owned(), read)?;
    let scrubbers = setup.scrubbers(stats, Some(&setup.state_dir))?;
    let filtering = setup.filtering(platform.as_ref(), stats, scrubbers);
    let mut sources = setup.sources(platform, &filtering)?;
    let level = setup.leveled(platform, &mut sources, &filtering);
    sources.extend(setup.services_source(platform, &filtering)?);
    let sink = build_sink(
        &setup.config.sink,
        &platform.net(),
        None,
        &setup.host,
        &setup.agent,
        &filtering,
    )?;
    let identities = setup.config.client_identities();
    let cert = (!identities.is_empty()).then(|| Arc::new(CertWatch::new(identities)));
    let sink: Arc<dyn Sink> = Arc::new(ExplainTls::new(sink, cert.clone()));
    let metrics_otlp = metrics_destination(&setup)?;
    let metrics = &setup.config.metrics;
    let measured = (metrics.is_on() && metrics.services.enabled).then(|| {
        let (catalogue, discover) = (&setup.config.catalogue, &setup.config.discover);
        let measured = Measured::of(platform.as_ref(), catalogue, discover);
        for why in &measured.refused {
            tracing::warn!("no metrics of a service whose definition can't be used: {why}");
        }
        for why in &measured.unnamed {
            tracing::info!("no metrics of a service: {why}");
        }
        measured.services
    });
    // Opened and read here, so a state folder the agent can't use refuses the config naming it.
    let store = CursorStore::open(AgentConfig::cursor_dir(&setup.state_dir))
        .context("opening the cursor store")?;
    store.load().context("reading the cursor store")?;
    Ok(Built {
        store,
        setup,
        sources,
        sink,
        cert,
        level,
        metrics_otlp,
        measured,
        scrubbers: filtering.scrubbers,
        tables: filtering.tables,
    })
}

/// The connection `metrics.otlp` names, when the config sets one and metrics are on.
fn metrics_destination(setup: &Setup) -> Result<Option<OtlpConnection>> {
    setup
        .config
        .metrics
        .otlp
        .as_ref()
        .filter(|_| setup.config.metrics.is_on())
        .map(|otlp| {
            connect(&otlp.to_sink_config(), &setup.host, &setup.agent)
                .context("building the metrics.otlp destination")
        })
        .transpose()
}

/// What a pipeline start follows from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// The agent started.
    Boot,
    /// A reload replaced the pipeline.
    Reload,
}

/// What a running pipeline was built from, to tell what a reload changes.
struct Current {
    /// Everything in the config but the log, with the files it names by hash, the sources chosen
    /// and the service definitions. None when it could not be written down, which no reload equals.
    fingerprint: Option<serde_json::Value>,
    log: LogLevel,
    /// The file the config was read from, whose control the checks look at.
    read_from: Option<PathBuf>,
    /// What the sampler runs under, which a reload that changes it restarts with the pipeline.
    metrics: MetricsSection,
    /// The sink's `type`, which labels the agent's delivery series.
    transport: &'static str,
    /// The settings of the OTLP destination metrics go to, to tell a reload that changed what the
    /// push started with. None when there is no such destination.
    destination: Option<serde_json::Value>,
    /// The connection to that destination: `metrics.otlp`'s, else the sink's when it is OTLP.
    /// None when metrics are off.
    otlp: Option<OtlpConnection>,
    /// Watches the client certificates, whose first expiry the metrics report.
    cert: Option<Arc<CertWatch>>,
    /// What the sources label with, part of which comes from a file the config doesn't name.
    tables: Option<Arc<Tables>>,
    /// The services metrics are read from, and the config's word on where they are. None when
    /// `metrics.services` is off.
    services: Option<(Vec<Arc<dyn Service>>, DiscoverSection)>,
}

impl Current {
    fn of(setup: &Setup) -> Self {
        let fingerprint = serde_json::to_value(&setup.config)
            .ok()
            .and_then(|mut config| {
                config.as_object_mut()?.remove("log");
                let files: BTreeMap<_, _> = (setup.config.named_files().into_iter())
                    .map(|path| (path.display().to_string(), hashes::file_hash(&path).ok()))
                    .collect();
                // The query lists the platform built, which a section leaves out when written down.
                let lists: Vec<_> = setup
                    .chosen
                    .iter()
                    .filter_map(|(section, _)| match section {
                        SourceSection::WindowsEventLog(log) => log.query_list_text.as_deref(),
                        _ => None,
                    })
                    .collect();
                Some(serde_json::json!({
                    "config": config,
                    "files": files,
                    "query_lists": lists,
                    "sources": serde_json::to_value(&setup.chosen).ok()?,
                    "catalogue": setup
                        .config
                        .catalogue
                        .entries()
                        .iter()
                        .map(|entry| (entry.id.clone(), entry.source.to_string()))
                        .collect::<Vec<_>>(),
                }))
            });
        Self {
            fingerprint,
            log: setup.config.log.level,
            read_from: setup.read_from.clone(),
            metrics: setup.config.metrics.clone(),
            transport: setup.config.sink.kind(),
            destination: None,
            otlp: None,
            cert: None,
            tables: None,
            services: None,
        }
    }

    /// What `built` runs under, with the OTLP connection metrics go over: none when metrics are
    /// off, else the one `metrics.otlp` names, else the sink's.
    fn of_built(built: &Built) -> Self {
        let config = &built.setup.config;
        let sink_connection = config
            .metrics
            .is_on()
            .then(|| built.sink.otlp_connection())
            .flatten();
        let (otlp, destination) = match (&built.metrics_otlp, sink_connection) {
            (Some(own), _) => (
                Some(own.clone()),
                serde_json::to_value(&config.metrics.otlp).ok(),
            ),
            (None, Some(shared)) => (Some(shared), serde_json::to_value(&config.sink).ok()),
            (None, None) => (None, None),
        };
        Self {
            destination,
            otlp,
            cert: built.cert.clone(),
            tables: built.tables.clone(),
            services: (built.measured.clone()).map(|services| (services, config.discover.clone())),
            ..Self::of(&built.setup)
        }
    }

    /// Whether the log level is all `next` changes. A reload that changes nothing is not that:
    /// it restarts the pipeline, which re-reads the files the config names.
    fn only_the_log_differs(&self, next: &Self) -> bool {
        self.fingerprint.is_some()
            && self.fingerprint == next.fingerprint
            && self.read_from == next.read_from
            && self.tables == next.tables
            && self.log != next.log
    }
}

/// What a pipeline is built with besides its config.
struct Shared<'a> {
    platform: &'a Arc<dyn Platform>,
    stats: &'a Arc<PipelineStats>,
    /// When the agent started, so a restarted pipeline reports the agent's uptime.
    started: Instant,
    limits: Option<&'a str>,
    /// This start of the agent, for the checks' records.
    boot: String,
    /// Whether the running checks refuse to judge until the config is loaded again.
    is_untrusted: AtomicBool,
    /// The program's path as it started, since Linux renames it once an upgrade replaces it.
    program: Option<PathBuf>,
    /// The tap, opened once at boot so every pipeline a reload builds keeps its viewers.
    tap: Option<Arc<agent_core::tap::Tap>>,
    /// `tap.enabled` at boot, the value in force until the next restart.
    tap_enabled: bool,
    /// The state folder at boot, which holds the tap's socket until the next restart.
    tap_dir: PathBuf,
}

/// A pipeline, and the level control its default selection runs under.
type Assembled = (Pipeline, Option<Arc<LevelControl>>);

/// Builds the pipeline for `built`. `refused` is why the config at the path was not used, at
/// boot.
fn assemble(
    built: Built,
    shared: &Shared<'_>,
    start: Start,
    refused: Option<&str>,
) -> Result<Assembled> {
    let Built {
        setup,
        mut sources,
        sink,
        cert,
        level,
        scrubbers,
        store,
        ..
    } = built;
    let hashes = Hashes::of(&setup.config);
    let mut pipeline_config = setup.config.pipeline_config();
    if setup.config.agent.host_detail {
        pipeline_config.tagging.detail = Some(HostDetail::watch());
    }
    let sink_stats = Arc::clone(shared.stats);
    pipeline_config.sink_filter = RecordFilter::with_scrubbing(
        setup.config.sink.filters(),
        setup.config.pipeline.allow_complex_filters,
        Arc::new(move || sink_stats.note_filtered()),
        Some(Scrubbing {
            scrubbers,
            fallback: None,
        }),
    )
    .map_err(anyhow::Error::msg)?;
    if setup.config.pipeline.heartbeat_secs > 0 {
        let every = Duration::from_secs(setup.config.pipeline.heartbeat_secs);
        let mut beat = HeartbeatSource::new(
            every,
            Arc::clone(shared.stats),
            setup.host.clone(),
            setup.agent.clone(),
        )
        .since(shared.started)
        .with_audit({
            let platform = Arc::clone(shared.platform);
            move || platform.audit()
        })
        .with_noise_filter(
            setup.config.noise_filter,
            setup.config.noise_filter_except.clone(),
        )
        .reporting(Arc::clone(&sink))
        .with_sink_rules(&pipeline_config)
        .with_hashes(hashes.clone());
        if let Some(cert) = cert {
            beat = beat.with_cert_watch(cert);
        }
        if let Some(file) = update_status_file() {
            beat = beat.update_status_file(file);
        }
        if let Some(level) = &level {
            let level = Arc::clone(level);
            beat = beat.with_collection(move || Some(level.report()));
        }
        sources.push(Arc::new(beat));
    }
    sources.push(Arc::new(OwnEventsSource::new(
        own_events::global(),
        setup.host.clone(),
        setup.agent.clone(),
    )));
    pipeline_config.tap.clone_from(&shared.tap);
    pipeline_config.spool = setup.config.spool_config(&setup.state_dir);
    if pipeline_config.spool.is_none() {
        pipeline_config.left_over_spool = Some(setup.state_dir.join("spool"));
    }
    let checks = ChecksSource::new(
        ChecksSettings {
            section: setup.config.checks.clone(),
            config: setup.read_from.clone(),
            program: shared.program.clone(),
            boot: shared.boot.clone(),
            checker_hash: hashes.binary().map(str::to_owned),
            catalogue: setup.config.catalogue.clone(),
            overrides: setup.config.discover.overrides.clone(),
            left_out: setup.config.discover.left_out.clone(),
        },
        Arc::clone(shared.platform),
        setup.host.clone(),
        setup.agent.clone(),
    );
    let is_untrusted = checks.is_untrusted();
    sources.push(Arc::new(checks));
    if setup.config.secrets.scan {
        sources.push(Arc::new(SecretsSource::new(
            SecretsSettings {
                section: setup.config.secrets.clone(),
                config: setup.read_from.clone(),
                program: shared.program.clone(),
                every: SECRETS_EVERY,
                first: SECRETS_FIRST,
                limit: SECRETS_LIMIT,
            },
            Arc::clone(shared.platform),
            setup.host.clone(),
            setup.agent.clone(),
        )));
    }
    let mut first = start_record(
        &setup.host,
        &setup.agent,
        start,
        refused,
        shared.limits,
        &hashes,
    );
    if setup.config.attack_labels {
        first.event["attack_version"] = agent_core::attack::version().into();
    }
    let pipeline = Pipeline::new(
        sources,
        sink,
        store,
        AgentConfig::reject_file(&setup.state_dir),
        first,
        pipeline_config,
        Arc::clone(shared.stats),
    );
    shared.is_untrusted.store(is_untrusted, Ordering::Relaxed);
    Ok((pipeline, level))
}

/// Where the update task leaves what it last found: beside the binary.
#[cfg(windows)]
fn update_status_file() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("update-status.json"))
}

/// Linux and macOS agents are updated by the package manager, which leaves no such file.
#[cfg(not(windows))]
const fn update_status_file() -> Option<PathBuf> {
    None
}

/// Re-reads the config at `path`. Returns the pipeline to replace the running one with, or
/// nothing when the running one stays: the config was refused, or only the log level changed
/// and was applied.
fn reload_config(
    platform: &Arc<dyn Platform>,
    path: &Path,
    state: &Path,
    running: &mut Current,
    shared: &Shared<'_>,
) -> Option<(Assembled, Current)> {
    let refused = |why: &anyhow::Error| {
        tracing::warn!(
            agent_event = Kind::ReloadRefused.name(),
            config = %path.display(),
            error = %format!("{why:#}"),
            "config reload refused; still running the current config"
        );
    };
    let built = match build(platform, path, Read::File(path), shared.stats) {
        Ok(built) => built,
        Err(why) => {
            refused(&why);
            return None;
        }
    };
    if built.setup.config.tap.enabled != shared.tap_enabled {
        tracing::warn!(
            running = shared.tap_enabled,
            configured = built.setup.config.tap.enabled,
            "tap.enabled changed; it takes effect at the next restart"
        );
    }
    // On Windows the tap is a pipe of one name.
    if cfg!(unix) && shared.tap_enabled && built.setup.state_dir != shared.tap_dir {
        tracing::warn!(
            running = %shared.tap_dir.display(),
            configured = %built.setup.state_dir.display(),
            "state_dir changed; `hyperi-agent tap` can't reach this agent until the next restart"
        );
    }
    let next = Current::of_built(&built);
    let origin = built.setup.config.origin.clone();
    let audit = built.setup.audit_look(platform);
    // The checks look at who controls the config as it is loaded, so theirs is loaded again.
    let is_untrusted = shared.is_untrusted.load(Ordering::Relaxed);
    if running.only_the_log_differs(&next) && !is_untrusted {
        tracing::info!(level = ?next.log, "config reloaded; only the log level changed, so the pipeline keeps running");
        logging::apply(next.log);
        tokio::task::spawn_blocking(audit);
        running.log = next.log;
        keep_origin(state, &origin);
        return None;
    }
    match assemble(built, shared, Start::Reload, None) {
        Ok(pipeline) => {
            logging::apply(next.log);
            tokio::task::spawn_blocking(audit);
            keep_origin(state, &origin);
            Some((pipeline, next))
        }
        Err(why) => {
            refused(&why);
            None
        }
    }
}

async fn run(
    platform: &Arc<dyn Platform>,
    path: Option<PathBuf>,
    shutdown: tokio_util::sync::CancellationToken,
    service: bool,
    reload: ReloadRequest,
) -> Result<()> {
    let counts = Arc::new(PipelineStats::default());
    let mut export = Export::default();
    let stopped = Box::pin(run_pipelines(
        platform,
        path,
        shutdown,
        service,
        reload,
        &counts,
        &mut export,
    ))
    .await;
    export.finish(&counts).await;
    stopped
}

/// Runs the pipeline, and a new one after each reload that changes it, until the agent stops.
async fn run_pipelines(
    platform: &Arc<dyn Platform>,
    path: Option<PathBuf>,
    shutdown: tokio_util::sync::CancellationToken,
    service: bool,
    reload: ReloadRequest,
    counts: &Arc<PipelineStats>,
    export: &mut Export,
) -> Result<()> {
    #[cfg(feature = "fips")]
    agent_core::fips::init().context("starting the FIPS crypto module")?;
    let paths = platform.paths();
    let path = path.unwrap_or_else(|| paths.config.clone());
    let kept = kept_folder(&paths, &path);
    let (built, refused) =
        with_last_good(&kept, &path, |read| build(platform, &path, read, counts))?;
    let audit = built.setup.audit_look(platform);
    if built.setup.config.state_dir.is_none()
        && kept != paths.state
        && paths.config.try_exists().unwrap_or(false)
    {
        tracing::warn!(
            config = %path.display(),
            state_dir = %paths.state.display(),
            "this config sets no state_dir, so it takes over the read positions and queued batches of the agent on {}",
            paths.config.display()
        );
    }
    let limits = service
        .then(|| limit_resources(built.setup.config.pipeline.cpu_cap_percent))
        .flatten();
    let _ =
        agent_core::heartbeat::INSTANCE.set(instance_id(&built.setup.state_dir, &built.setup.host));
    match tokio::task::spawn_blocking(hashes::set_binary).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "the running binary could not be hashed"),
        Err(e) => tracing::warn!(error = %e, "hashing the running binary failed"),
    }
    let tap_enabled = built.setup.config.tap.enabled;
    let tap = tap_enabled
        .then(|| tap::start(&built.setup.state_dir, &shutdown))
        .flatten();
    let shared = Shared {
        platform,
        stats: counts,
        started: Instant::now(),
        limits: limits.as_deref(),
        boot: new_id(),
        is_untrusted: AtomicBool::new(false),
        program: std::env::current_exe().ok(),
        tap,
        tap_enabled,
        tap_dir: built.setup.state_dir.clone(),
    };
    let mut running = Current::of_built(&built);
    logging::apply(running.log);
    tokio::task::spawn_blocking(audit);
    let config = built.setup.path.display().to_string();
    let origin = built.setup.config.origin.clone();
    let (mut pipeline, mut level) = assemble(built, &shared, Start::Boot, refused.as_deref())?;
    if refused.is_none() {
        keep_origin(&kept, &origin);
        if kept != paths.state
            && let Err(e) = drop_old_trials(&paths.state, &kept)
        {
            tracing::warn!(error = %e, "copies of configs that ran once are left behind");
        }
    }

    tracing::info!(config = %config, version = agent_core::VERSION, "agent starting");
    #[cfg(target_os = "linux")]
    agent_linux::notify::started();
    loop {
        // A child token, so a reload can stop this pipeline and leave the agent running.
        let stop = shutdown.child_token();
        if let Some(level) = &level {
            level.spawn(stop.clone());
        }
        if let Some(cert) = &running.cert {
            cert.spawn(&stop);
        }
        let sampling = export
            .run(
                &MetricsRun {
                    config: &running.metrics,
                    transport: running.transport,
                    otlp: running.otlp.as_ref(),
                    destination: running.destination.as_ref(),
                    cert: running.cert.as_ref(),
                    platform: Some(platform),
                    services: (running.services.as_ref())
                        .map(|(services, discover)| (services.clone(), discover)),
                },
                counts,
                stop.clone(),
            )
            .await;
        let mut current = pin!(pipeline.run(stop.clone()));
        let (next, next_running) = loop {
            tokio::select! {
                outcome = &mut current => {
                    stop.cancel();
                    if let Some(sampling) = sampling {
                        let _ = sampling.await;
                    }
                    outcome.context("pipeline stopped")?;
                    tracing::info!("agent stopped");
                    return Ok(());
                }
                () = reload.requested() => {
                    tell_systemd_reloading();
                    match reload_config(platform, &path, &kept, &mut running, &shared) {
                        Some(replaced) => break replaced,
                        None => tell_systemd_reloaded(),
                    }
                }
            }
        };
        // The old pipeline stops, its sources first and then the batch in hand, with its
        // cursors stored, before the new one reads them. So no batch read under the old
        // config is acknowledged into the new.
        stop.cancel();
        current.await.context("pipeline stopped")?;
        if let Some(sampling) = sampling {
            let _ = sampling.await;
        }
        if shutdown.is_cancelled() {
            tracing::info!("agent stopped");
            return Ok(());
        }
        (pipeline, level) = next;
        running = next_running;
        tracing::info!(config = %config, "config reloaded; restarting from the stored cursors");
        tell_systemd_reloaded();
    }
}

/// systemd is told when a reload begins and ends, on Linux.
#[cfg(target_os = "linux")]
use agent_linux::notify::{reloaded as tell_systemd_reloaded, reloading as tell_systemd_reloading};

#[cfg(not(target_os = "linux"))]
const fn tell_systemd_reloading() {}

#[cfg(not(target_os = "linux"))]
const fn tell_systemd_reloaded() {}

/// Lowers the service's CPU and I/O priority and caps its CPU, and says what took effect for the
/// start record. A failed step is logged and the agent runs without it.
#[cfg(windows)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "other OSes apply no limits and return None"
)]
fn limit_resources(cpu_cap_percent: u8) -> Option<String> {
    let applied = agent_windows::priority::apply(cpu_cap_percent);
    for error in &applied.errors {
        tracing::warn!(%error, "resource limit not applied");
    }
    Some(applied.to_string())
}

#[cfg(not(windows))]
const fn limit_resources(_cpu_cap_percent: u8) -> Option<String> {
    None
}

/// The sink for `sink`. Given `proven`, it connects only to the address a route proved. `host`
/// and `agent` are what an OTLP sink names on its resource. A route's sink gets its own filter
/// rules here, as the pipeline runs only the rules of the sink around the routes.
fn build_sink(
    sink: &SinkSection,
    net: &Arc<dyn Net>,
    proven: Option<Proven>,
    host: &Host,
    agent: &AgentInfo,
    filtering: &Filtering,
) -> Result<Arc<dyn Sink>> {
    Ok(match sink {
        SinkSection::Http(http) => {
            let config = http.to_sink_config();
            let built = match proven {
                Some(proven) => HttpSink::pinned(config, proven),
                None => HttpSink::new(config),
            };
            Arc::new(built.context("building the http sink")?)
        }
        SinkSection::Syslog(syslog) => {
            let config = syslog.to_sink_config();
            let built = proven.map_or_else(
                || SyslogSink::new(&config),
                |proven| SyslogSink::pinned(&config, proven),
            );
            Arc::new(built.context("building the syslog sink")?)
        }
        SinkSection::Grpc(grpc) => {
            let config = grpc.to_sink_config();
            let built = proven.map_or_else(
                || GrpcSink::new(&config),
                |proven| GrpcSink::pinned(&config, proven),
            );
            Arc::new(built.context("building the gRPC sink")?)
        }
        SinkSection::Otlp(otlp) => {
            let config = otlp.to_sink_config();
            let built = proven.map_or_else(
                || OtlpSink::new(&config, host, agent),
                |proven| OtlpSink::pinned(&config, proven, host, agent),
            );
            Arc::new(built.context("building the otlp sink")?)
        }
        SinkSection::Udp(udp) => {
            let config = udp.to_sink_config(&host.name);
            Arc::new(UdpSink::new(&config).context("building the udp sink")?)
        }
        SinkSection::File(file) => {
            let rotation = Rotation {
                max_bytes: file.max_bytes,
                keep: file.keep,
            };
            Arc::new(FileSink::new(NdjsonFile::new(&file.path, rotation)))
        }
        SinkSection::Routes(routes) => {
            let build = |s: &SinkSection, proven: Option<Proven>| {
                let sink = build_sink(s, net, proven, host, agent, filtering)
                    .map_err(|e| format!("{e:#}"))?;
                let (rules, _) = RecordFilter::usable(s.filters(), filtering.allow_complex);
                let stats = Arc::clone(&filtering.stats);
                FilteredSink::wrap(
                    sink,
                    &rules,
                    filtering.allow_complex,
                    Arc::new(move || stats.note_filtered()),
                    Arc::clone(&filtering.scrubbers),
                )
            };
            let sink = RoutedSink::new(routes, &build, Arc::clone(net), Timing::default());
            Arc::new(
                sink.map_err(anyhow::Error::msg)
                    .context("building the routes")?,
            )
        }
    })
}

/// The config the agent last started with, kept in the platform's state folder because a
/// broken config can't say where its own `state_dir` is.
const LAST_GOOD: &str = "last-good-config.yaml";

/// The policy layer that config started under, kept beside it on an OS with a policy store.
const LAST_GOOD_POLICY: &str = "last-good-policy.json";

/// Where the last good copy of the config at `path` is kept: the platform's state folder, or a
/// folder in it for a config that isn't the platform's, so a trial run never starts on the
/// service's config or replaces its copy.
fn kept_folder(paths: &DefaultPaths, path: &Path) -> PathBuf {
    let path = same_path(path);
    if path == same_path(&paths.config) {
        return paths.state.clone();
    }
    // No parent is shared, as the account that made it could be the only one to write there.
    paths
        .state
        .join(format!("{TRIAL_FOLDER}{}", hashes::path_hash(&path)))
}

/// What the name of a [`kept_folder`] for a config that isn't the platform's starts with.
const TRIAL_FOLDER: &str = "config-";

/// How many of those folders are left when a config that isn't the platform's starts.
const TRIAL_FOLDERS: usize = 16;

/// One spelling for every way to write `path`: its folder with no link or `..`, and on Windows
/// the name in lower case. A link in the file's own place stays, as its target can change.
fn same_path(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return path;
    };
    let folder = folder.canonicalize().unwrap_or_else(|_| folder.to_owned());
    if cfg!(windows) {
        folder.join(name.to_ascii_lowercase())
    } else {
        folder.join(name)
    }
}

/// Removes the folders in `state` whose configs last changed longest ago, past [`TRIAL_FOLDERS`]
/// and never `current`. A copy holds the credentials its config does.
fn drop_old_trials(state: &Path, current: &Path) -> io::Result<()> {
    let entries = match std::fs::read_dir(state) {
        // Only configs with a `state_dir` of their own have run here.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    let mut trials: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            // A site can keep its own `state_dir` here under a name that starts the same.
            let name = entry.file_name();
            let hash = name
                .to_str()
                .and_then(|name| name.strip_prefix(TRIAL_FOLDER));
            hash.is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .filter(|entry| {
            let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
            is_folder && entry.path() != current
        })
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .collect();
    trials.sort();
    let extra = trials.len().saturating_sub(TRIAL_FOLDERS);
    // One that can't be removed leaves the rest to go.
    let mut outcome = Ok(());
    for (_, folder) in trials.iter().take(extra) {
        let removed = std::fs::remove_dir_all(folder);
        if removed
            .as_ref()
            .is_err_and(|e| e.kind() != io::ErrorKind::NotFound)
        {
            outcome = removed;
        }
    }
    outcome
}

/// This install's id, with the host id and name it was minted on.
const INSTANCE: &str = "instance-id";

/// This install's id, kept in `state`. A host with a machine id keeps it across a rename, and
/// a copy minted under another machine id is replaced, since a cloned VM carries the state
/// folder of the one it came from. With no machine id the name is the only signal, so a
/// rename replaces it too.
fn instance_id(state: &Path, host: &Host) -> String {
    let host_id = host.id.as_deref().unwrap_or("-");
    let minted_on = format!("{host_id} {}", host.name);
    let stored = match std::fs::read_to_string(state.join(INSTANCE)) {
        Ok(stored) => Some(stored),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "this install's stored id can't be read, so this run has one of its own");
            return new_id();
        }
    };
    if let Some(kept) = stored {
        let mut parts = kept.trim_end().splitn(3, ' ');
        if let (Some(id), Some(was_id), Some(was_name)) = (parts.next(), parts.next(), parts.next())
        {
            let same_host = if host.id.is_some() {
                was_id == host_id
            } else {
                was_id == "-" && was_name == &*host.name
            };
            if same_host {
                if was_name != &*host.name
                    && let Err(e) = replace_private_file(
                        state,
                        INSTANCE,
                        format!("{id} {minted_on}\n").as_bytes(),
                    )
                {
                    tracing::warn!(error = %e, "the renamed host's name was not stored");
                }
                return id.to_owned();
            }
            tracing::warn!(previous = id, was = %format!("{was_id} {was_name}"), now = %minted_on, "the state folder came from another host; this install gets its own id");
        }
    }
    let id = new_id();
    if let Err(e) = replace_private_file(state, INSTANCE, format!("{id} {minted_on}\n").as_bytes())
    {
        tracing::warn!(error = %e, "this install's id was not stored, so it changes at each start");
    }
    id
}

/// 128 random bits as hex, from the standard library's randomly keyed hasher.
fn new_id() -> String {
    use std::hash::{BuildHasher, RandomState};
    let half = || RandomState::new().hash_one(std::time::SystemTime::now());
    format!("{:016x}{:016x}", half(), half())
}

/// Builds from the config at `path`. When that fails, builds from the copy kept of the last one
/// the agent started on, under the policy now in force, then under the policy kept with it, and
/// returns why the config was refused.
fn with_last_good<T>(
    state: &Path,
    path: &Path,
    make: impl Fn(Read<'_>) -> Result<T>,
) -> Result<(T, Option<String>)> {
    let refused = match make(Read::File(path)) {
        Ok(built) => return Ok((built, None)),
        Err(refused) => refused,
    };
    let (copy, policy) = (state.join(LAST_GOOD), state.join(LAST_GOOD_POLICY));
    // A copy this user can't look for reads as no file, which starts on policy and the environment.
    let is_kept = |path: &Path| {
        path.try_exists().unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "can't look for the last config that started");
            false
        })
    };
    let kept = [
        (
            is_kept(&copy),
            Read::File(&copy),
            "config refused; running the last config that started",
        ),
        (
            is_kept(&policy),
            Read::Kept {
                copy: &copy,
                policy: &policy,
            },
            "config refused; running the last config that started, under the policy it started with and not the policy now set",
        ),
    ];
    for (_, read, running) in kept.into_iter().filter(|(exists, ..)| *exists) {
        match make(read) {
            Ok(built) => {
                let mut reason = format!("{refused:#}");
                tracing::error!(
                    agent_event = Kind::ConfigRefused.name(),
                    config = %path.display(),
                    error = %reason,
                    "{running}"
                );
                if matches!(read, Read::Kept { .. }) {
                    reason.push_str(" (running under the last policy accepted)");
                }
                return Ok((built, Some(reason)));
            }
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "the last config that started is refused too");
            }
        }
    }
    tracing::error!(
        agent_event = Kind::ConfigRefused.name(),
        config = %path.display(),
        error = %format!("{refused:#}"),
        "config refused, and no earlier config is kept to run"
    );
    Err(refused)
}

/// Keeps what the config was read from, now the agent has started on it, so a later one that is
/// refused can fall back to it.
fn keep_origin(state: &Path, origin: &Origin) {
    if let Err(e) = try_keep_origin(state, origin) {
        tracing::warn!(error = %e, "no copy of the config the agent started on was kept");
    }
}

fn try_keep_origin(state: &Path, origin: &Origin) -> io::Result<()> {
    let is_kept =
        |name: &str, body: &[u8]| std::fs::read(state.join(name)).is_ok_and(|kept| kept == body);
    let remove = |name: &str| match std::fs::remove_file(state.join(name)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    if let Some(file) = &origin.file
        && !is_kept(LAST_GOOD, file)
    {
        // A crash in between then leaves no policy, not the one an earlier file ran under.
        remove(LAST_GOOD_POLICY)?;
        replace_private_file(state, LAST_GOOD, file)?;
    }
    let Some(policy) = &origin.policy else {
        return Ok(());
    };
    if origin.file.is_none() {
        if policy.as_object().is_some_and(serde_json::Map::is_empty) {
            // The environment is the whole config, and it is there at the next start.
            return Ok(());
        }
        // The policy was the whole config, so an older file's copy is no part of it.
        remove(LAST_GOOD)?;
    }
    let policy = policy.to_string();
    if is_kept(LAST_GOOD_POLICY, policy.as_bytes()) {
        return Ok(());
    }
    replace_private_file(state, LAST_GOOD_POLICY, policy.as_bytes())
}

fn start_record(
    host: &Host,
    agent: &AgentInfo,
    start: Start,
    refused: Option<&str>,
    limits: Option<&str>,
    hashes: &Hashes,
) -> Record {
    let collected = time::OffsetDateTime::now_utc();
    let nanos = collected.unix_timestamp_nanos().to_le_bytes();
    let mut event = match (start, refused) {
        (Start::Reload, _) => {
            serde_json::json!({ "message": "agent config reloaded", "version": agent_core::VERSION })
        }
        (Start::Boot, None) => {
            serde_json::json!({ "message": product::started(), "version": agent_core::VERSION })
        }
        (Start::Boot, Some(reason)) => serde_json::json!({
            "message": "agent started on its last good config",
            "version": agent_core::VERSION,
            "config_refused": reason,
        }),
    };
    event["product"] = product::product();
    if let (Some(limits), Some(map)) = (limits, event.as_object_mut()) {
        map.insert("limits".into(), limits.into());
    }
    if let (Some(fields), Some(instance)) =
        (event.as_object_mut(), agent_core::heartbeat::INSTANCE.get())
    {
        fields.insert("instance".into(), instance.as_str().into());
    }
    hashes.add_to(&mut event);
    Record {
        id: derive_id(&[
            agent_core::record::id_scope(host).as_bytes(),
            b"agent-start",
            &nanos,
        ]),
        time: Some(collected),
        collected,
        stamp: Interned::new(Stamp {
            host: host.clone(),
            agent: agent.clone(),
            source: SourceInfo {
                kind: "agent".into(),
                name: "start".into(),
            },
        }),
        labels: Interned::default(),
        threat: None,
        tags: tags::sources().agent_status.into(),
        sequence: None,
        event,
    }
}

#[cfg(test)]
mod tests {

    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    /// Runs a runtime to its end as `main` does, with one blocking task that runs `work`.
    /// Gives how long the end took and whether the task had finished, or None when the end
    /// took longer than `limit`.
    fn exit_with_blocking(
        grace: Duration,
        limit: Duration,
        work: impl FnOnce() + Send + 'static,
    ) -> Option<(Duration, bool)> {
        let finished = Arc::new(AtomicBool::new(false));
        let task_finished = Arc::clone(&finished);
        let (took, took_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = new_runtime().unwrap();
            let begun = std::time::Instant::now();
            run_to_exit(runtime, grace, async move {
                let (running, is_running) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    let _ = running.send(());
                    work();
                    task_finished.store(true, Ordering::SeqCst);
                });
                is_running.await.unwrap();
            });
            let _ = took.send(begun.elapsed());
        });
        let elapsed = took_rx.recv_timeout(limit).ok()?;
        Some((elapsed, finished.load(Ordering::SeqCst)))
    }

    #[test]
    fn a_new_log_level_alone_keeps_the_pipeline_and_new_labels_beside_it_do_not() {
        let current = |log: LogLevel, labels: Option<&str>| {
            let tables = labels.map(|key| {
                let mut tables = Tables::builtin();
                let rule = serde_json::json!({
                    "format": 1,
                    "rules": [{"id": "a-key", "source": "macos-key", "key": key, "label": ["T1053"]}],
                });
                tables.add_macos(&rule.to_string()).unwrap();
                Arc::new(tables)
            });
            Current {
                fingerprint: Some(serde_json::Value::Null),
                log,
                read_from: None,
                metrics: MetricsSection::default(),
                transport: "http",
                destination: None,
                otlp: None,
                cert: None,
                tables,
                services: None,
            }
        };
        let running = current(LogLevel::Info, Some("one"));
        for (next, is_alone) in [
            (current(LogLevel::Debug, Some("one")), true),
            (current(LogLevel::Debug, Some("two")), false),
            (current(LogLevel::Debug, None), false),
            (current(LogLevel::Info, Some("one")), false),
        ] {
            assert_eq!(running.only_the_log_differs(&next), is_alone);
        }
    }

    #[test]
    fn the_runtime_has_two_workers_where_one_would_do() {
        const ONE: &str = "TOKIO_WORKER_THREADS";
        if std::env::var(ONE).is_ok_and(|n| n == "1") {
            assert_eq!(new_runtime().unwrap().metrics().num_workers(), 2);
            return;
        }
        let this = "tests::the_runtime_has_two_workers_where_one_would_do";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([this, "--exact"])
            .env(ONE, "1")
            .output()
            .unwrap();
        let told = String::from_utf8_lossy(&child.stdout);
        assert!(told.contains("1 passed"), "{told}");
    }

    #[test]
    fn the_exit_waits_for_a_blocking_task_only_as_long_as_its_grace() {
        let limit = Duration::from_secs(5);

        // A read that never returns is left behind once the grace has passed.
        let (free, hold) = std::sync::mpsc::channel::<()>();
        let stuck = exit_with_blocking(Duration::from_millis(200), limit, move || {
            let _ = hold.recv();
        });
        // Frees the stuck thread, so a failure here doesn't leave one behind.
        let _ = free.send(());
        let (took, finished) = stuck.expect("the exit waited on a task that never returns");
        assert!(!finished);
        assert!(took >= Duration::from_millis(200), "left after {took:?}");

        // A task that ends inside the grace is waited for, and the exit doesn't wait out the rest.
        let (took, finished) = exit_with_blocking(Duration::from_secs(60), limit, || {
            std::thread::sleep(Duration::from_millis(300));
        })
        .expect("the exit waited out a grace the task didn't need");
        assert!(finished, "the task was cut short");
        assert!(took < limit, "{took:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_install_id_that_cannot_be_read_is_left_as_it_is() {
        let host = Host {
            id: Some("m1".into()),
            name: "web1".into(),
            os: "linux".into(),
            via: None,
        };
        let dir = tempfile::tempdir().unwrap();
        // A link to itself fails the read for root too, and a new file could replace it.
        let file = dir.path().join(INSTANCE);
        std::os::unix::fs::symlink(&file, &file).unwrap();
        assert_eq!(instance_id(dir.path(), &host).len(), 32);
        assert!(file.is_symlink());
    }

    #[test]
    fn the_install_id_is_kept_on_its_host_and_minted_again_on_a_clone() {
        let host = |id: Option<&str>, name: &str| Host {
            id: id.map(Into::into),
            name: name.into(),
            os: "linux".into(),
            via: None,
        };
        let kept = "a".repeat(32);
        // (what the file holds, host id, name, keeps the id, the file's line afterwards)
        let cases = [
            ("same host", "m1 web1", Some("m1"), "web1", true, "m1 web1"),
            (
                "rename with a machine id",
                "m1 web1",
                Some("m1"),
                "web2",
                true,
                "m1 web2",
            ),
            (
                "name with spaces",
                "m1 my web",
                Some("m1"),
                "my web",
                true,
                "m1 my web",
            ),
            (
                "clone, other machine id",
                "m1 web1",
                Some("m2"),
                "web1",
                false,
                "",
            ),
            (
                "no machine id, same name",
                "- web1",
                None,
                "web1",
                true,
                "- web1",
            ),
            ("no machine id, renamed", "- web1", None, "web2", false, ""),
            ("machine id gone", "m1 web1", None, "web1", false, ""),
            (
                "machine id appeared",
                "- web1",
                Some("m1"),
                "web1",
                false,
                "",
            ),
            (
                "garbage",
                "not an instance file",
                Some("m1"),
                "web1",
                false,
                "",
            ),
            ("empty", "", Some("m1"), "web1", false, ""),
        ];
        for (name, stored, id, host_name, keeps, line) in cases {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(INSTANCE);
            std::fs::write(&file, format!("{kept} {stored}\n")).unwrap();
            if stored == "not an instance file" || stored.is_empty() {
                std::fs::write(&file, stored).unwrap();
            }
            let got = instance_id(dir.path(), &host(id, host_name));
            assert_eq!(got == kept, keeps, "{name}");
            let after = std::fs::read_to_string(&file).unwrap();
            let wanted = if keeps {
                format!("{kept} {line}\n")
            } else {
                format!("{got} {} {host_name}\n", id.unwrap_or("-"))
            };
            assert_eq!(after, wanted, "{name}: the file");
            assert_eq!(
                instance_id(dir.path(), &host(id, host_name)),
                got,
                "{name}: stable"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let first = instance_id(dir.path(), &host(Some("m1"), "web1"));
        assert_eq!(first.len(), 32);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(INSTANCE)).unwrap(),
            format!("{first} m1 web1\n")
        );
    }

    /// The file at `read` and the policy it is read under, as `file|policy`. Refuses a file or a
    /// policy that starts with `bad`.
    fn make_from(read: Read<'_>, live_policy: &str) -> Result<String> {
        let text = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();
        let (file, policy) = match read {
            Read::File(file) => (text(file), live_policy.to_owned()),
            Read::Kept { copy, policy } => {
                let kept: serde_json::Value = serde_json::from_str(&text(policy))?;
                (
                    text(copy),
                    kept["p"].as_str().unwrap_or_default().to_owned(),
                )
            }
        };
        if file.starts_with("bad") || policy.starts_with("bad") {
            bail!("bad config: {file}|{policy}");
        }
        Ok(format!("{file}|{policy}"))
    }

    #[test]
    fn a_config_that_isnt_the_platforms_has_a_kept_copy_apart_from_the_services() {
        let dir = tempfile::tempdir().unwrap();
        let paths = DefaultPaths {
            config: dir.path().join("agent.yaml"),
            state: dir.path().join("state"),
        };
        let trial = dir.path().join("trial.yaml");
        assert_eq!(kept_folder(&paths, &paths.config), paths.state);
        let relative = kept_folder(&paths, Path::new("agent.yaml"));
        let absolute = std::path::absolute("agent.yaml").unwrap();
        assert_eq!(relative, kept_folder(&paths, &absolute));
        assert_ne!(relative, kept_folder(&paths, &trial));
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let around = |name: &str| dir.path().join("sub").join("..").join(name);
        assert_eq!(kept_folder(&paths, &around("agent.yaml")), paths.state);
        assert_eq!(
            kept_folder(&paths, &around("trial.yaml")),
            kept_folder(&paths, &trial)
        );
        let upper = kept_folder(&paths, &dir.path().join("AGENT.yaml"));
        assert_eq!(upper == paths.state, cfg!(windows));

        for (config, text) in [(&paths.config, "good live"), (&trial, "good trial")] {
            let origin = Origin {
                file: Some(text.as_bytes().to_vec()),
                policy: None,
            };
            std::fs::write(config, "bad").unwrap();
            let folder = kept_folder(&paths, config);
            assert!(with_last_good(&folder, config, |read| make_from(read, "")).is_err());
            keep_origin(&folder, &origin);
        }
        for (config, text) in [(&paths.config, "good live|"), (&trial, "good trial|")] {
            let folder = kept_folder(&paths, config);
            let (built, _) = with_last_good(&folder, config, |read| make_from(read, "")).unwrap();
            assert_eq!(built, text);
        }
    }

    #[test]
    fn copies_of_configs_that_ran_once_are_kept_to_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let folder = |n: usize| dir.path().join(format!("{TRIAL_FOLDER}{n:064x}"));
        // The oldest, so the first to go if they counted.
        let others = ["cursors", "config-production"].map(|name| dir.path().join(name));
        for other in &others {
            std::fs::create_dir(other).unwrap();
        }
        // A file can't be removed as a folder is, and the folders after it still go.
        std::fs::write(folder(999), "").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        for n in 0..TRIAL_FOLDERS + 3 {
            std::fs::create_dir(folder(n)).unwrap();
            std::fs::write(folder(n).join(LAST_GOOD), "good").unwrap();
            // Apart, as the oldest goes first.
            std::thread::sleep(Duration::from_millis(20));
        }
        drop_old_trials(dir.path(), &folder(0)).unwrap();
        let left: Vec<usize> = (0..TRIAL_FOLDERS + 3)
            .filter(|n| folder(*n).exists())
            .collect();
        let want: Vec<usize> = std::iter::once(0).chain(3..TRIAL_FOLDERS + 3).collect();
        assert_eq!(
            left, want,
            "the current one stays, and the oldest others go"
        );
        assert!(others.iter().all(|other| other.exists()));
        drop_old_trials(&dir.path().join("never made"), &folder(0)).unwrap();
    }

    #[test]
    fn a_refused_config_runs_the_last_one_that_started_with_its_policy_and_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let config = dir.path().join("agent.yaml");
        // (name, the file or none, the policy now in force, what runs and why the config didn't)
        let cases = [
            (
                "bad with nothing kept",
                Some("bad 0"),
                "p0",
                Err("bad config: bad 0|p0"),
            ),
            (
                "good is kept",
                Some("good 1"),
                "p1",
                Ok(("good 1|p1", None)),
            ),
            (
                "a bad file runs the copy under the policy in force",
                Some("bad 2"),
                "p2",
                Ok(("good 1|p2", Some("bad config: bad 2|p2"))),
            ),
            (
                "a bad policy runs the copy under the policy kept with it",
                Some("good 3"),
                "bad",
                Ok((
                    "good 1|p1",
                    Some("bad config: good 3|bad (running under the last policy accepted)"),
                )),
            ),
            (
                "good replaces both",
                Some("good 4"),
                "p4",
                Ok(("good 4|p4", None)),
            ),
            (
                "and both come back",
                Some("bad 5"),
                "bad",
                Ok((
                    "good 4|p4",
                    Some("bad config: bad 5|bad (running under the last policy accepted)"),
                )),
            ),
            ("policy is the whole config", None, "p6", Ok(("|p6", None))),
            (
                "a bad policy with no file runs the kept one, and no older file",
                None,
                "bad",
                Ok((
                    "|p6",
                    Some("bad config: |bad (running under the last policy accepted)"),
                )),
            ),
        ];
        for (name, file, policy, want) in cases {
            match file {
                Some(text) => std::fs::write(&config, text).unwrap(),
                None => drop(std::fs::remove_file(&config)),
            }
            let got = with_last_good(&state, &config, |read| make_from(read, policy));
            match (got, want) {
                (Ok((built, refused)), Ok((built_want, refused_want))) => {
                    assert_eq!(built, built_want, "{name}");
                    assert_eq!(refused.as_deref(), refused_want, "{name}");
                    if refused.is_none() {
                        let origin = Origin {
                            file: file.map(|text| text.as_bytes().to_vec()),
                            policy: Some(serde_json::json!({ "p": policy })),
                        };
                        keep_origin(&state, &origin);
                    }
                }
                (Err(e), Err(want)) => assert_eq!(e.to_string(), want, "{name}"),
                (got, _) => panic!("{name}: {:?}", got.map(|(b, _)| b)),
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let kept = std::fs::metadata(state.join(LAST_GOOD_POLICY)).unwrap();
            assert_eq!(kept.permissions().mode() & 0o777, 0o600);
        }

        // A release that kept no policy left a copy alone, and an OS with no policy store does.
        std::fs::remove_file(state.join(LAST_GOOD_POLICY)).unwrap();
        std::fs::write(&config, "good 7").unwrap();
        let no_store = Origin {
            file: Some(b"good 7".to_vec()),
            policy: None,
        };
        keep_origin(&state, &no_store);
        assert!(!state.join(LAST_GOOD_POLICY).exists());
        let refused = with_last_good(&state, &config, |read| make_from(read, "bad")).unwrap_err();
        assert_eq!(refused.to_string(), "bad config: good 7|bad");

        // A folder in the way of the policy's copy stops the second write, as a crash would.
        let origin = |file: &str, policy: &str| Origin {
            file: Some(file.as_bytes().to_vec()),
            policy: Some(serde_json::json!({ "p": policy })),
        };
        keep_origin(&state, &origin("good 8", "p8"));
        assert!(state.join(LAST_GOOD_POLICY).exists());
        let blocked = state.join(format!("{LAST_GOOD_POLICY}.tmp"));
        std::fs::create_dir(&blocked).unwrap();
        keep_origin(&state, &origin("good 9", "p9"));
        std::fs::remove_dir(&blocked).unwrap();
        assert_eq!(std::fs::read(state.join(LAST_GOOD)).unwrap(), b"good 9");
        assert!(
            !state.join(LAST_GOOD_POLICY).exists(),
            "p8 never ran with good 9"
        );

        std::fs::write(state.join(LAST_GOOD), "bad copy").unwrap();
        std::fs::write(&config, "bad 8").unwrap();
        assert_eq!(
            with_last_good(&state, &config, |read| make_from(read, "p"))
                .unwrap_err()
                .to_string(),
            "bad config: bad 8|p",
            "a copy that fails too gives the config's own error"
        );

        // A state folder that can't be looked in has no copy to read.
        let reads = std::cell::Cell::new(0);
        let refused = with_last_good(&config, &config, |read| {
            reads.set(reads.get() + 1);
            make_from(read, "p")
        });
        assert!(refused.is_err());
        assert_eq!(reads.get(), 1);
    }

    /// A config tailing logs into a file sink, with `extra` appended.
    fn reload_config_text(dir: &Path, extra: &str) -> String {
        format!(
            "state_dir: '{d}/state'\nsources:\n  - {{ type: file, name: logs, paths: ['{d}/*.log'] }}\nsink: {{ type: file, path: '{d}/out.ndjson' }}\n{extra}",
            d = dir.display()
        )
    }

    #[test]
    fn a_reload_reads_a_named_file_again_when_its_content_changed() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("agent.yaml");
        std::fs::write(&config, reload_config_text(dir.path(), "")).unwrap();
        let mut setup = Setup::load(platform().as_ref(), Some(config)).unwrap();
        let named = dir.path().join("named.pem");
        setup.config.scrub.hash_key_file = Some(named.clone());
        let with_file = |content: &str| {
            std::fs::write(&named, content).unwrap();
            Current::of(&setup).fingerprint.unwrap()
        };
        assert_eq!(with_file("one"), with_file("one"));
        assert_ne!(with_file("one"), with_file("two"));

        let mut with_list = |text: &str| {
            let mut section: SourceSection = serde_json::from_value(
                serde_json::json!({ "type": "windows_event_log", "name": "w", "channel": "System" }),
            )
            .unwrap();
            if let SourceSection::WindowsEventLog(log) = &mut section {
                log.query_list_text = Some(text.into());
            }
            setup.chosen = vec![(section, String::new())];
            Current::of(&setup).fingerprint.unwrap()
        };
        assert_eq!(with_list("one"), with_list("one"));
        assert_ne!(with_list("one"), with_list("two"));
    }

    #[test]
    fn a_reload_restarts_unless_only_the_log_level_changed_or_the_config_is_refused() {
        #[derive(Debug, PartialEq)]
        enum Reloaded {
            Restarts,
            KeepsRunning,
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _inside = runtime.enter();
        let dir = tempfile::tempdir().unwrap();
        let (state_dir, config) = (dir.path().join("state"), dir.path().join("agent.yaml"));
        let platform = platform();
        let write =
            |extra: &str| std::fs::write(&config, reload_config_text(dir.path(), extra)).unwrap();
        write("");
        let counts = Arc::new(PipelineStats::default());
        let (built, _) = with_last_good(&state_dir, &config, |read| {
            build(&platform, &config, read, &counts)
        })
        .unwrap();
        keep_origin(&state_dir, &built.setup.config.origin);
        let mut running = Current::of(&built.setup);
        let shared = Shared {
            platform: &platform,
            stats: &counts,
            started: Instant::now(),
            limits: None,
            boot: "boot".into(),
            is_untrusted: AtomicBool::new(false),
            program: None,
            tap: None,
            tap_enabled: true,
            tap_dir: state_dir.clone(),
        };
        let cases = [
            (
                "nothing changed re-reads the files",
                "",
                Reloaded::Restarts,
                LogLevel::Info,
            ),
            (
                "only the log level",
                "log: { level: debug }\n",
                Reloaded::KeepsRunning,
                LogLevel::Debug,
            ),
            (
                "the same level again",
                "log: { level: debug }\n",
                Reloaded::Restarts,
                LogLevel::Debug,
            ),
            (
                "a pipeline setting with the level",
                "log: { level: warn }\npipeline: { max_events: 9 }\n",
                Reloaded::Restarts,
                LogLevel::Warn,
            ),
            (
                "a refused config",
                "pipeline: { no_such_key: 1 }\n",
                Reloaded::KeepsRunning,
                LogLevel::Warn,
            ),
            (
                "a bad log level",
                "log: { level: loud }\n",
                Reloaded::KeepsRunning,
                LogLevel::Warn,
            ),
            (
                "a refused value",
                "agent: { tags: S3cretValue }\n",
                Reloaded::KeepsRunning,
                LogLevel::Warn,
            ),
            (
                "only the log level, with a file the checks don't trust",
                "log: { level: info }\npipeline: { max_events: 9 }\n",
                Reloaded::Restarts,
                LogLevel::Info,
            ),
        ];
        // What reaches the host's own log, the Application log on Windows.
        let events: Arc<std::sync::Mutex<Vec<(Kind, String)>>> = Arc::default();
        let outbox = Arc::new(own_events::Outbox::new());
        let written = Arc::clone(&events);
        outbox.set_local(Box::new(move |kind, _, text| {
            written.lock().unwrap().push((kind, text.to_owned()));
        }));
        let subscriber =
            tracing_subscriber::registry().with(own_events::OwnEventsLayer::new(outbox));
        let _logging = tracing::subscriber::set_default(subscriber);
        let mut good = std::fs::read(state_dir.join(LAST_GOOD)).unwrap();
        for (name, extra, want, level) in cases {
            write(extra);
            let is_untrusted = name.contains("don't trust");
            shared.is_untrusted.store(is_untrusted, Ordering::Relaxed);
            let got = reload_config(&platform, &config, &state_dir, &mut running, &shared);
            let outcome = if let Some((_, next)) = got {
                running = next;
                Reloaded::Restarts
            } else {
                Reloaded::KeepsRunning
            };
            assert_eq!(outcome, want, "{name}");
            assert_eq!(running.log, level, "{name}");
            let kept = std::fs::read(state_dir.join(LAST_GOOD)).unwrap();
            let refused = name.contains("refused") || name.contains("bad");
            let logged = std::mem::take(&mut *events.lock().unwrap());
            let kinds: Vec<Kind> = logged.iter().map(|(kind, _)| *kind).collect();
            let wanted: &[Kind] = if refused { &[Kind::ReloadRefused] } else { &[] };
            assert_eq!(kinds, wanted, "{name}: {logged:?}");
            assert!(!format!("{logged:?}").contains("S3cret"), "{logged:?}");
            if refused {
                assert_eq!(kept, good, "{name}: a refused config is not kept");
            } else {
                assert_eq!(
                    kept,
                    std::fs::read(&config).unwrap(),
                    "{name}: a good config is kept"
                );
                good = kept;
            }
        }

        // A config that builds and can't start is not kept, so the next start has one to fall
        // back to. One names a state folder that can't be made, one a newer agent's cursors.
        let blocked = dir.path().join("a-file");
        std::fs::write(&blocked, "").unwrap();
        let newer = dir.path().join("newer");
        let cursors = AgentConfig::cursor_dir(&newer.join("state"));
        std::fs::create_dir_all(&cursors).unwrap();
        std::fs::write(
            cursors.join("cursors.json"),
            r#"{"format":99,"cursors":[]}"#,
        )
        .unwrap();
        for (folder, why) in [
            (blocked, "opening the cursor store"),
            (newer, "newer agent"),
        ] {
            let text = reload_config_text(dir.path(), "").replace(
                &format!("{}/state'", dir.path().display()),
                &format!("{}/state'", folder.display()),
            );
            std::fs::write(&config, text).unwrap();
            assert!(
                reload_config(&platform, &config, &state_dir, &mut running, &shared).is_none(),
                "{why}: the config replaced the pipeline"
            );
            assert_eq!(std::fs::read(state_dir.join(LAST_GOOD)).unwrap(), good);
            let (built, refused) = with_last_good(&state_dir, &config, |read| {
                build(&platform, &config, read, &counts)
            })
            .unwrap();
            assert_eq!(built.setup.state_dir, state_dir);
            let refused = refused.expect("the config was refused");
            assert!(refused.contains(why), "{refused}");
        }

        // The reason ships in the start record, so it holds no value from the config.
        std::fs::write(&config, "sink: S3cretValue\n").unwrap();
        let (built, refused) = with_last_good(&state_dir, &config, |read| {
            build(&platform, &config, read, &counts)
        })
        .unwrap();
        let start = start_record(
            &built.setup.host,
            &built.setup.agent,
            Start::Boot,
            refused.as_deref(),
            None,
            &Hashes::default(),
        );
        let reason = start.event["config_refused"].as_str().unwrap();
        assert!(
            reason.contains("found string") && !reason.contains("S3cret"),
            "{reason}"
        );
    }

    /// Takes one HTTP request and answers 200, giving its body.
    fn one_request(listener: &std::net::TcpListener) -> String {
        use std::io::{BufRead as _, BufReader, Read as _};
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            if line.trim().is_empty() {
                break;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let mut stream = reader.into_inner();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .unwrap();
        String::from_utf8(body).unwrap()
    }

    #[tokio::test]
    async fn the_filters_of_a_sink_inside_routes_run_and_a_broken_one_is_left_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = std::thread::spawn(move || one_request(&listener));
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("agent.yaml");
        let text = reload_config_text(dir.path(), "");
        let head = text.split("sink:").next().unwrap();
        std::fs::write(
            &config,
            format!(
                "{head}sink:\n  type: routes\n  routes:\n    - name: lan\n      proof: static\n      sink:\n        \
                 type: http\n        gzip: false\n        endpoints: [{{ url: 'http://127.0.0.1:{port}/x' }}]\n        \
                 filters:\n          - {{ expression: 'event.n ==' }}\n          \
                 - {{ expression: 'true', action: mask, field: event.message, pattern: hunter2 }}\n          \
                 - {{ expression: 'event.n == 2' }}\n"
            ),
        )
        .unwrap();
        let counts = Arc::new(PipelineStats::default());
        let built = build(&platform(), &config, Read::File(&config), &counts).unwrap();
        assert_eq!(built.setup.config.warnings.len(), 1);
        let record = |n: u8| {
            let mut record = start_record(
                &built.setup.host,
                &built.setup.agent,
                Start::Boot,
                None,
                None,
                &Hashes::default(),
            );
            record.stamp = record.stamp.with(|s| s.source.kind = "file".into());
            record.event = serde_json::json!({ "n": n, "message": format!("line {n} hunter2") });
            record
        };
        let answer = built
            .sink
            .deliver(
                &[record(1), record(2), record(3)],
                Instant::now() + Duration::from_secs(30),
            )
            .await;
        assert_eq!(answer, agent_core::sink::Delivery::Delivered);
        let body = served.join().unwrap();
        assert!(!body.contains("hunter2"), "sent unmasked: {body}");
        assert!(
            body.contains("line 1 ***") && body.contains("line 3 ***") && !body.contains("line 2"),
            "{body}"
        );
        assert_eq!(counts.snapshot().filtered, 1);
    }

    /// Log lines written while a test holds the subscriber, as text.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn metrics_are_on_with_enabled_or_a_collector_false_wins_and_the_collector_goes_first() {
        /// Which connection the metrics are to go over.
        #[derive(Debug, PartialEq)]
        enum Over {
            Nothing,
            TheSink,
            MetricsOtlp,
            /// The config is refused.
            Refused,
        }
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("agent.yaml");
        let platform = platform();
        let counts = Arc::new(PipelineStats::default());
        let file_sink = format!(
            "{{ type: file, path: '{}/out.ndjson' }}",
            dir.path().display()
        );
        let otlp_sink = "{ type: otlp, endpoint: 'http://127.0.0.1:4318', protocol: http }";
        let metrics_otlp =
            "metrics: { otlp: { endpoint: 'http://127.0.0.1:4319', protocol: http } }\n";
        let enabled = "metrics: { enabled: true }\n";
        let enabled_with_otlp = "metrics: { enabled: true, otlp: { endpoint: 'http://127.0.0.1:4319', protocol: http } }\n";
        let off_with_otlp = "metrics: { enabled: false, otlp: { endpoint: 'http://127.0.0.1:4319', protocol: http } }\n";
        let cases = [
            (
                "a file sink and no key",
                file_sink.as_str(),
                "",
                Over::Nothing,
            ),
            (
                "an OTLP sink alone sends nothing",
                otlp_sink,
                "",
                Over::Nothing,
            ),
            (
                "enabled shares the OTLP sink's connection",
                otlp_sink,
                enabled,
                Over::TheSink,
            ),
            (
                "enabled with a file sink is refused",
                file_sink.as_str(),
                enabled,
                Over::Refused,
            ),
            (
                "metrics.otlp with a file sink",
                file_sink.as_str(),
                metrics_otlp,
                Over::MetricsOtlp,
            ),
            (
                "metrics.otlp before the OTLP sink",
                otlp_sink,
                metrics_otlp,
                Over::MetricsOtlp,
            ),
            (
                "enabled with metrics.otlp goes to the collector",
                otlp_sink,
                enabled_with_otlp,
                Over::MetricsOtlp,
            ),
            (
                "enabled false turns off a named collector",
                file_sink.as_str(),
                off_with_otlp,
                Over::Nothing,
            ),
            (
                "enabled false turns off a named collector and an OTLP sink",
                otlp_sink,
                off_with_otlp,
                Over::Nothing,
            ),
            (
                "enabled false with an OTLP sink",
                otlp_sink,
                "metrics: { enabled: false }\n",
                Over::Nothing,
            ),
        ];
        for (name, sink, metrics, want) in cases {
            let text = format!(
                "state_dir: '{d}/state'\nsources:\n  - {{ type: file, name: logs, paths: ['{d}/*.log'] }}\n{metrics}sink: {sink}\n",
                d = dir.path().display()
            );
            std::fs::write(&config, text).unwrap();
            let built = match build(&platform, &config, Read::File(&config), &counts) {
                Ok(built) => built,
                Err(e) => {
                    assert_eq!(want, Over::Refused, "{name}: {e:#}");
                    assert!(
                        format!("{e:#}").contains("metrics.enabled"),
                        "{name}: {e:#}"
                    );
                    continue;
                }
            };
            assert_ne!(want, Over::Refused, "{name}: the config loaded");
            let current = Current::of_built(&built);
            let shared = built.sink.otlp_connection();
            let over = match &current.otlp {
                None => Over::Nothing,
                Some(c)
                    if built
                        .metrics_otlp
                        .as_ref()
                        .is_some_and(|m| Arc::ptr_eq(&m.transport, &c.transport)) =>
                {
                    Over::MetricsOtlp
                }
                Some(c)
                    if shared
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(&s.transport, &c.transport)) =>
                {
                    Over::TheSink
                }
                Some(_) => panic!("{name}: the metrics have a connection that is neither"),
            };
            assert_eq!(over, want, "{name}");
            assert_eq!(
                current.destination.is_some(),
                want != Over::Nothing,
                "{name}"
            );
            assert_eq!(current.transport, built.setup.config.sink.kind(), "{name}");
        }
    }

    #[test]
    fn a_reload_that_changes_tap_enabled_warns_and_keeps_the_boot_tap() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _inside = runtime.enter();
        let dir = tempfile::tempdir().unwrap();
        let (state_dir, config) = (dir.path().join("state"), dir.path().join("agent.yaml"));
        let platform = platform();
        let write =
            |extra: &str| std::fs::write(&config, reload_config_text(dir.path(), extra)).unwrap();
        write("");
        let counts = Arc::new(PipelineStats::default());
        let (built, _) = with_last_good(&state_dir, &config, |read| {
            build(&platform, &config, read, &counts)
        })
        .unwrap();
        let mut running = Current::of(&built.setup);
        let tap = Arc::new(agent_core::tap::Tap::default());
        let shared = Shared {
            platform: &platform,
            stats: &counts,
            started: Instant::now(),
            limits: None,
            boot: "boot".into(),
            is_untrusted: AtomicBool::new(false),
            program: None,
            tap: Some(Arc::clone(&tap)),
            tap_enabled: true,
            tap_dir: state_dir.clone(),
        };
        // (tap section written, warned)
        for (extra, warned) in [
            ("tap: { enabled: false }\n", true),
            ("tap: { enabled: true }\n", false),
        ] {
            write(extra);
            let logged = Logged::default();
            let writer = logged.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish();
            let reloaded = tracing::subscriber::with_default(subscriber, || {
                reload_config(&platform, &config, &state_dir, &mut running, &shared)
            });
            let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
            assert_eq!(
                text.contains("tap.enabled changed; it takes effect at the next restart"),
                warned,
                "{extra}: {text}"
            );
            let ((pipeline, _), next) = reloaded.expect("the reload builds a pipeline");
            assert!(
                pipeline.tap().is_some_and(|kept| Arc::ptr_eq(kept, &tap)),
                "{extra}: the reloaded pipeline keeps the boot tap"
            );
            running = next;
        }
    }

    #[test]
    fn audit_records_name_their_container_only_with_the_switch_on() {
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
        let platform = platform();
        for path in ["/var/log/audit/audit.log", "/var/log/audit/*.log", "/a.log"] {
            let file = serde_json::json!({ "name": "a", "paths": [path] });
            let file: FileSection = serde_json::from_value(file).unwrap();
            let has_facts = |on| {
                tail_config(&*platform, &file, &host, &agent, on)
                    .facts
                    .is_some()
            };
            // An agent that is in a container itself can't tell.
            let is_host = std::fs::read_link("/proc/self/ns/pid")
                .is_ok_and(|link| link == Path::new("pid:[4026531836]"));
            assert!(!has_facts(false), "{path}");
            assert_eq!(has_facts(true), is_host && path != "/a.log", "{path}");
        }
    }

    #[test]
    fn a_start_record_says_how_the_pipeline_came_to_start() {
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
        for (start, refused, message, says_refused) in [
            (Start::Boot, None, &*product::started(), false),
            (
                Start::Boot,
                Some("bad"),
                "agent started on its last good config",
                true,
            ),
            (Start::Reload, None, "agent config reloaded", false),
        ] {
            let record = start_record(&host, &agent, start, refused, None, &Hashes::default());
            assert_eq!(record.event["message"], message);
            assert_eq!(record.event.get("config_refused").is_some(), says_refused);
            assert_eq!(record.event["product"], product::product());
        }
    }

    /// The `config_hash` and `binary_hash` of the start record and the first heartbeat an
    /// agent on the config in `dir` ships.
    async fn shipped_hashes(dir: &Path, extra: &str) -> (serde_json::Value, serde_json::Value) {
        let (state_dir, config) = (dir.join("state"), dir.join("agent.yaml"));
        let out = dir.join("out.ndjson");
        let _ = std::fs::remove_file(&out);
        std::fs::write(&config, reload_config_text(dir, extra)).unwrap();
        let platform = platform();
        let counts = Arc::new(PipelineStats::default());
        let (built, _) = with_last_good(&state_dir, &config, |read| {
            build(&platform, &config, read, &counts)
        })
        .unwrap();
        let shared = Shared {
            platform: &platform,
            stats: &counts,
            started: Instant::now(),
            limits: None,
            boot: "boot".into(),
            is_untrusted: AtomicBool::new(false),
            program: None,
            tap: None,
            tap_enabled: true,
            tap_dir: state_dir.clone(),
        };
        let (pipeline, _) = assemble(built, &shared, Start::Boot, None).unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let running = tokio::spawn(pipeline.run(stop.clone()));
        let read = || -> Vec<serde_json::Value> {
            std::fs::read_to_string(&out)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect()
        };
        let named = |name: &str| read().into_iter().find(|r| r["source"]["name"] == name);
        let until = Instant::now() + Duration::from_secs(60);
        while Instant::now() < until && (named("start").is_none() || named("heartbeat").is_none()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.cancel();
        running.await.unwrap().unwrap();
        let (Some(start), Some(beat)) = (named("start"), named("heartbeat")) else {
            panic!("no start record and heartbeat in {out:?}");
        };
        (start["event"].clone(), beat["event"].clone())
    }

    #[tokio::test]
    async fn the_start_record_and_heartbeat_share_hashes_that_follow_the_config() {
        hashes::set_binary().unwrap();
        let binary = hashes::file_hash(&std::env::current_exe().unwrap()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let beat = "pipeline: { heartbeat_secs: 1, max_wait_ms: 20 }\n";
        // (what is appended to the config, whether the hash is the first one's: a log level is no
        // part of it)
        let cases = [
            (beat.to_owned(), true),
            (format!("# a comment\n\n{beat}"), true),
            (
                "pipeline:   {   heartbeat_secs:   1 ,  max_wait_ms:   20   }\n".to_owned(),
                true,
            ),
            (format!("{beat}log: {{ level: warn }}\n"), true),
            (beat.replace("secs: 1", "secs: 2"), false),
            (format!("{beat}tap: {{ enabled: false }}\n"), false),
        ];
        let mut first: Option<serde_json::Value> = None;
        for (extra, same) in cases {
            let (start, heartbeat) = shipped_hashes(dir.path(), &extra).await;
            let hash = start["config_hash"].clone();
            assert_eq!(hash.as_str().map(str::len), Some(64), "{extra:?}: {start}");
            assert_eq!(heartbeat["config_hash"], hash, "{extra:?}");
            for event in [&start, &heartbeat] {
                assert_eq!(event["binary_hash"], binary, "{extra:?}");
            }
            let first = first.get_or_insert_with(|| hash.clone());
            assert_eq!(&hash == first, same, "{extra:?}");
        }
    }
}
