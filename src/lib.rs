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

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use agent_core::catalogue::Catalogue;
use agent_core::cert_health::{CertWatch, ExplainTls};
use agent_core::config::{AgentConfig, LogLevel, MetricsSection, SinkSection, SourceSection};
use agent_core::cursor::{CursorStore, replace_private_file};
use agent_core::discover::{self, BuildSource, ServicesSource};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::filter::{FilteredSource, RecordFilter, Scrubbing};
use agent_core::grpc_sink::GrpcSink;
use agent_core::hashes::{self, Hashes};
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::level::{BuildLevel, LevelControl, LeveledSource, Selection};
use agent_core::metrics::{Export, Run as MetricsRun};
use agent_core::otlp_sink::{OtlpConnection, OtlpSink, connect};
use agent_core::own_events::{self, Kind, OwnEventsSource};
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::platform::{Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id};
use agent_core::reload::ReloadRequest;
use agent_core::route::{Net, Proven, RoutedSink, Timing};
use agent_core::scrub::Scrubbers;
use agent_core::sink::Sink;
use agent_core::source::Source;
use agent_core::syslog_sink::SyslogSink;
use agent_core::tap::{Request, Stage};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tokio::time::Instant;
use tracing::Level;

pub mod logging;

/// A multi-thread runtime with every driver on, as `#[tokio::main]` builds.
///
/// # Errors
///
/// Returns the OS error when the runtime's threads or drivers don't start.
pub fn new_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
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
            Self::Validate { .. } | Self::Tap { .. } | Self::Services { .. } => Level::WARN,
        }
    }

    /// Whether SIGHUP reloads the config. For the other commands it ends the process, as a
    /// closed terminal expects.
    #[must_use]
    pub const fn reloads_on_sighup(&self) -> bool {
        matches!(self, Self::Run { .. })
    }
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
            let filtering = Filtering {
                scrubbers: setup.scrubbers(&stats, None)?,
                stats,
                allow_complex: setup.config.pipeline.allow_complex_filters,
            };
            let sources = setup.sources(&platform, &filtering)?;
            build_sink(
                &setup.config.sink,
                &platform.net(),
                None,
                &setup.host,
                &setup.agent,
            )?;
            metrics_destination(&setup)?;
            let mut found: Vec<Detected> = Vec::new();
            if setup.config.discover.is_on() {
                let services = platform.services(&setup.config.catalogue)?;
                let report =
                    discover::discover(&setup.config.catalogue, &services, &setup.config.discover);
                found = unclaimed(report.found, &setup.taken());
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
                }
            }
            if explain {
                for (key, from) in AgentConfig::key_sources(&setup.path)? {
                    say(format_args!("config: {key} from {from}\n"))?;
                }
                for (section, reason) in &setup.chosen {
                    say(format_args!(
                        "{} ({}): {reason}\n",
                        section.name(),
                        section.kind()
                    ))?;
                }
                if setup
                    .chosen
                    .iter()
                    .any(|(section, _)| matches!(section, SourceSection::WindowsEventLog(_)))
                {
                    for line in platform.explain_audit() {
                        say(format_args!("{line}\n"))?;
                    }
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
            run(&platform, config, signal_handler(), false, reload).await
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

/// What a source's filter rules need: where they count their drops, whether complex rules
/// are allowed, and the scrubbers.
#[derive(Clone)]
struct Filtering {
    stats: Arc<PipelineStats>,
    allow_complex: bool,
    scrubbers: Arc<Scrubbers>,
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
            Arc::new(FileTailSource::new(file.to_tail_config(host, agent)))
        }
        other @ (SourceSection::WindowsEventLog(_)
        | SourceSection::Journald(_)
        | SourceSection::HyperiAudit(_)
        | SourceSection::UnifiedLog(_)) => platform
            .build_source(other, host, agent)
            .map_err(|e| e.to_string())?,
    };
    let registry = Arc::clone(&filtering.stats.sources);
    let name = section.name().to_owned();
    let on_drop: agent_core::filter::OnDrop = Arc::new(move || {
        if let Some(stats) = registry.find(&name) {
            stats.note_dropped();
        }
    });
    let scrubbing = Scrubbing {
        scrubbers: Arc::clone(&filtering.scrubbers),
        fallback: Some(filtering.scrubbers.mode()),
    };
    Ok(
        match RecordFilter::with_scrubbing(
            section.filters(),
            filtering.allow_complex,
            on_drop,
            Some(scrubbing),
        )? {
            Some(filter) => Arc::new(FilteredSource::new(source, filter)),
            None => source,
        },
    )
}

/// A loaded config with everything the platform fills in.
struct Setup {
    path: PathBuf,
    config: AgentConfig,
    state_dir: PathBuf,
    facts: HostFacts,
    host: Host,
    agent: AgentInfo,
    chosen: Vec<(SourceSection, String)>,
}

impl Setup {
    fn load(platform: &dyn Platform, path: Option<PathBuf>) -> Result<Self> {
        let path = path.unwrap_or_else(|| platform.paths().config);
        let read = path.clone();
        Self::load_reading(platform, path, &read)
    }

    /// Loads the config held in `read` as the config at `path`, so `services.d` and the
    /// logs name `path` whichever file was read.
    fn load_reading(platform: &dyn Platform, path: PathBuf, read: &Path) -> Result<Self> {
        let defaults = platform.paths();
        let config = AgentConfig::load_as(read, &path)?;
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
        let chosen = config.sources.as_ref().map_or_else(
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
        Ok(Self {
            path,
            config,
            state_dir,
            facts,
            host,
            agent,
            chosen,
        })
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
        let filtering = filtering.clone();
        let build: BuildLevel = Arc::new(move |level| {
            platform
                .detect_sources(&facts, &collection.at(level))
                .iter()
                .map(|d| build_source(platform.as_ref(), &d.section, &host, &agent, &filtering))
                .collect()
        });
        let start = std::mem::take(sources);
        sources.push(Arc::new(LeveledSource::new(
            Arc::clone(&control),
            build,
            start,
        )));
        Some(control)
    }

    /// Source names the config already uses: an explicit source wins over a discovered one.
    fn taken(&self) -> HashSet<String> {
        self.chosen
            .iter()
            .map(|(s, _)| s.name().to_owned())
            .collect()
    }

    /// The source that finds and reads catalogue services, when the config turns it on.
    fn services_source(
        &self,
        platform: &Arc<dyn Platform>,
        filtering: &Filtering,
    ) -> Result<Option<Arc<dyn Source>>> {
        if !self.config.discover.is_on() {
            return Ok(None);
        }
        let services = platform.services(&self.config.catalogue)?;
        if services.is_empty() {
            return Ok(None);
        }
        let (platform, host, agent) = (Arc::clone(platform), self.host.clone(), self.agent.clone());
        let filtering = filtering.clone();
        let build: BuildSource = Arc::new(move |section: &SourceSection| {
            build_source(platform.as_ref(), section, &host, &agent, &filtering)
        });
        Ok(Some(Arc::new(ServicesSource::new(
            services,
            self.config.discover.clone(),
            Duration::from_secs(self.config.discover.rescan_secs),
            build,
            self.taken(),
        ))))
    }
}

/// The discovered sources that will run: those whose name no listed source takes.
fn unclaimed(found: Vec<Detected>, taken: &HashSet<String>) -> Vec<Detected> {
    found
        .into_iter()
        .filter(|d| !taken.contains(d.section.name()))
        .collect()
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
    let (config, id) = match action {
        ServicesAction::List { config } => (config, None),
        ServicesAction::Show { id, config } => (config, Some(id)),
    };
    let catalogue = catalogue_for(platform, config)?;
    let Some(id) = id else {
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
    let entry = catalogue
        .entry(&id)
        .with_context(|| format!("no service `{id}` in the catalogue"))?;
    say(format_args!("{}", entry.source))?;
    Ok(())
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

/// Hands the process to the service control manager, which stops the agent through `run`'s
/// token.
#[cfg(windows)]
fn run_service(platform: Arc<dyn Platform>, path: Option<PathBuf>) -> Result<()> {
    let log = platform.paths().state.join("agent.log");
    own_events::global().set_local(agent_windows::service::event_log_writer());
    agent_windows::service::run_as_service(
        log,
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
    let result = run(&platform, path, signal_handler(), true, reload).await;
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
    /// Watches the client certificate's expiry, when the sink has one.
    cert: Option<Arc<CertWatch>>,
    /// Steps the default selection's level, when the config lists no sources.
    level: Option<Arc<LevelControl>>,
    /// The connection `metrics.otlp` names, when the config sets one.
    metrics_otlp: Option<OtlpConnection>,
    /// What the sources and the sink's scrub rules scrub with.
    scrubbers: Arc<Scrubbers>,
}

/// Reads the config in `read` as the config at `path`, and builds its sources and sink. Filter
/// drops and scrub finds count in `stats`.
fn build(
    platform: &Arc<dyn Platform>,
    path: &Path,
    read: &Path,
    stats: &Arc<PipelineStats>,
) -> Result<Built> {
    let setup = Setup::load_reading(platform.as_ref(), path.to_owned(), read)?;
    let filtering = Filtering {
        stats: Arc::clone(stats),
        allow_complex: setup.config.pipeline.allow_complex_filters,
        scrubbers: setup.scrubbers(stats, Some(&setup.state_dir))?,
    };
    let mut sources = setup.sources(platform, &filtering)?;
    let level = setup.leveled(platform, &mut sources, &filtering);
    sources.extend(setup.services_source(platform, &filtering)?);
    let sink = build_sink(
        &setup.config.sink,
        &platform.net(),
        None,
        &setup.host,
        &setup.agent,
    )?;
    let cert = setup
        .config
        .client_identity()
        .map(|path| Arc::new(CertWatch::new(path.to_path_buf())));
    let sink: Arc<dyn Sink> = Arc::new(ExplainTls::new(sink, cert.clone()));
    let metrics_otlp = metrics_destination(&setup)?;
    Ok(Built {
        setup,
        sources,
        sink,
        cert,
        level,
        metrics_otlp,
        scrubbers: filtering.scrubbers,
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
    /// Everything in the config but the log, with the sources chosen and the service
    /// definitions. None when it could not be written down, which no reload equals.
    fingerprint: Option<serde_json::Value>,
    log: LogLevel,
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
    /// Watches the sink's client certificate, whose expiry the metrics report.
    cert: Option<Arc<CertWatch>>,
}

impl Current {
    fn of(setup: &Setup) -> Self {
        let fingerprint = serde_json::to_value(&setup.config)
            .ok()
            .and_then(|mut config| {
                config.as_object_mut()?.remove("log");
                Some(serde_json::json!({
                    "config": config,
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
            metrics: setup.config.metrics.clone(),
            transport: setup.config.sink.kind(),
            destination: None,
            otlp: None,
            cert: None,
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
            ..Self::of(&built.setup)
        }
    }

    /// Whether the log level is all `next` changes. A reload that changes nothing is not that:
    /// it restarts the pipeline, which re-reads the files the config names.
    fn only_the_log_differs(&self, next: &Self) -> bool {
        self.fingerprint.is_some() && self.fingerprint == next.fingerprint && self.log != next.log
    }
}

/// What a pipeline is built with besides its config.
struct Shared<'a> {
    platform: &'a Arc<dyn Platform>,
    stats: &'a Arc<PipelineStats>,
    /// When the agent started, so a restarted pipeline reports the agent's uptime.
    started: Instant,
    limits: Option<&'a str>,
    /// The tap, opened once at boot so every pipeline a reload builds keeps its viewers.
    tap: Option<Arc<agent_core::tap::Tap>>,
    /// `tap.enabled` at boot, the value in force until the next restart.
    tap_enabled: bool,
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
        ..
    } = built;
    let hashes = Hashes::of(&setup.config);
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
        .reporting(Arc::clone(&sink))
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
    let store = CursorStore::open(AgentConfig::cursor_dir(&setup.state_dir))
        .context("opening the cursor store")?;
    let mut pipeline_config = setup.config.pipeline_config();
    pipeline_config.tap.clone_from(&shared.tap);
    pipeline_config.spool = setup.config.spool_config(&setup.state_dir);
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
    let pipeline = Pipeline::new(
        sources,
        sink,
        store,
        AgentConfig::reject_file(&setup.state_dir),
        start_record(
            &setup.host,
            &setup.agent,
            start,
            refused,
            shared.limits,
            &hashes,
        ),
        pipeline_config,
        Arc::clone(shared.stats),
    );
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
        tracing::error!(
            config = %path.display(),
            error = %format!("{why:#}"),
            "config reload refused; still running the current config"
        );
    };
    let built = match build_once(state, path, |read| {
        build(platform, path, read, shared.stats)
    }) {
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
    let next = Current::of_built(&built);
    if running.only_the_log_differs(&next) {
        tracing::info!(level = ?next.log, "config reloaded; only the log level changed, so the pipeline keeps running");
        logging::apply(next.log);
        running.log = next.log;
        return None;
    }
    match assemble(built, shared, Start::Reload, None) {
        Ok(pipeline) => {
            logging::apply(next.log);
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
    let stopped = run_pipelines(
        platform,
        path,
        shutdown,
        service,
        reload,
        &counts,
        &mut export,
    )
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
    let path = path.unwrap_or_else(|| platform.paths().config);
    let state_dir = platform.paths().state;
    let (built, refused) = with_last_good(&state_dir, &path, |read| {
        build(platform, &path, read, counts)
    })?;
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
        tap,
        tap_enabled,
    };
    let mut running = Current::of_built(&built);
    logging::apply(running.log);
    let config = built.setup.path.display().to_string();
    let (mut pipeline, mut level) = assemble(built, &shared, Start::Boot, refused.as_deref())?;

    tracing::info!(config = %config, version = agent_core::VERSION, "agent starting");
    #[cfg(target_os = "linux")]
    agent_linux::notify::started();
    loop {
        // A child token, so a reload can stop this pipeline and leave the agent running.
        let stop = shutdown.child_token();
        if let Some(level) = &level {
            level.spawn(stop.clone());
        }
        export
            .run(
                &MetricsRun {
                    config: &running.metrics,
                    transport: running.transport,
                    otlp: running.otlp.as_ref(),
                    destination: running.destination.as_ref(),
                    cert: running.cert.as_ref(),
                    platform: Some(platform),
                },
                counts,
                stop.clone(),
            )
            .await;
        let mut current = pin!(pipeline.run(stop.clone()));
        let (next, next_running) = loop {
            tokio::select! {
                outcome = &mut current => {
                    outcome.context("pipeline stopped")?;
                    tracing::info!("agent stopped");
                    return Ok(());
                }
                () = reload.requested() => {
                    tell_systemd_reloading();
                    match reload_config(platform, &path, &state_dir, &mut running, &shared) {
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
/// and `agent` are what an OTLP sink names on its resource.
fn build_sink(
    sink: &SinkSection,
    net: &Arc<dyn Net>,
    proven: Option<Proven>,
    host: &Host,
    agent: &AgentInfo,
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
            let built = match proven {
                Some(proven) => SyslogSink::pinned(config, proven),
                None => SyslogSink::new(config),
            };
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
        SinkSection::Otlp(otlp) => Arc::new(
            OtlpSink::new(&otlp.to_sink_config(), host, agent).context("building the otlp sink")?,
        ),
        SinkSection::File(file) => {
            let rotation = Rotation {
                max_bytes: file.max_bytes,
                keep: file.keep,
            };
            Arc::new(FileSink::new(NdjsonFile::new(&file.path, rotation)))
        }
        SinkSection::Routes(routes) => {
            let build = |s: &SinkSection, proven: Option<Proven>| {
                build_sink(s, net, proven, host, agent).map_err(|e| format!("{e:#}"))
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

/// This install's id, with the host id and name it was minted on.
const INSTANCE: &str = "instance-id";

/// This install's id, kept in `state`. A host with a machine id keeps it across a rename, and
/// a copy minted under another machine id is replaced, since a cloned VM carries the state
/// folder of the one it came from. With no machine id the name is the only signal, so a
/// rename replaces it too.
fn instance_id(state: &Path, host: &Host) -> String {
    let host_id = host.id.as_deref().unwrap_or("-");
    let minted_on = format!("{host_id} {}", host.name);
    if let Ok(kept) = std::fs::read_to_string(state.join(INSTANCE)) {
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

/// Builds from the config at `path`, and keeps a copy of it once it builds. With no file,
/// policy and the environment alone, there is nothing to copy.
fn build_once<T>(state: &Path, path: &Path, make: impl Fn(&Path) -> Result<T>) -> Result<T> {
    let built = make(path)?;
    if !path.exists() {
        return Ok(built);
    }
    if let Err(e) = keep_copy(state, path, &state.join(LAST_GOOD)) {
        tracing::warn!(error = %e, "the config builds, but no copy of it was kept");
    }
    Ok(built)
}

/// Builds from the config at `path`, keeping a copy of it once it builds. When it fails and a
/// copy is kept, builds from the copy and returns why the config was refused.
fn with_last_good<T>(
    state: &Path,
    path: &Path,
    make: impl Fn(&Path) -> Result<T>,
) -> Result<(T, Option<String>)> {
    let copy = state.join(LAST_GOOD);
    match build_once(state, path, &make) {
        Ok(built) => Ok((built, None)),
        Err(refused) if copy.exists() => {
            let reason = format!("{refused:#}");
            let built = make(&copy).map_err(|e| {
                tracing::error!(error = %format!("{e:#}"), "the last config that started is refused too");
                refused
            })?;
            tracing::error!(
                agent_event = Kind::ConfigRefused.name(),
                config = %path.display(),
                error = %reason,
                "config refused; running the last config that started"
            );
            Ok((built, Some(reason)))
        }
        Err(refused) => {
            tracing::error!(
                agent_event = Kind::ConfigRefused.name(),
                config = %path.display(),
                error = %format!("{refused:#}"),
                "config refused, and no earlier config is kept to run"
            );
            Err(refused)
        }
    }
}

fn keep_copy(state: &Path, path: &Path, copy: &Path) -> std::io::Result<()> {
    let body = std::fs::read(path)?;
    if std::fs::read(copy).is_ok_and(|kept| kept == body) {
        return Ok(());
    }
    replace_private_file(state, LAST_GOOD, &body)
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
            serde_json::json!({ "message": "agent started", "version": agent_core::VERSION })
        }
        (Start::Boot, Some(reason)) => serde_json::json!({
            "message": "agent started on its last good config",
            "version": agent_core::VERSION,
            "config_refused": reason,
        }),
    };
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
        sequence: None,
        event,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use agent_core::config::FileSection;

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

    #[test]
    fn a_refused_config_runs_the_last_one_that_built_and_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let config = dir.path().join("agent.yaml");
        let make = |p: &Path| -> Result<String> {
            let text = std::fs::read_to_string(p)?;
            if text.starts_with("good") {
                Ok(text)
            } else {
                bail!("bad config: {text}")
            }
        };
        let cases = [
            ("bad with no copy kept", "bad 0", Err("bad config: bad 0")),
            ("good is kept", "good 1", Ok(("good 1", None))),
            (
                "bad runs the copy",
                "bad 2",
                Ok(("good 1", Some("bad config: bad 2"))),
            ),
            ("good replaces the copy", "good 3", Ok(("good 3", None))),
        ];
        for (name, text, want) in cases {
            std::fs::write(&config, text).unwrap();
            let got = with_last_good(&state, &config, make);
            match (got, want) {
                (Ok((built, refused)), Ok((built_want, refused_want))) => {
                    assert_eq!(built, built_want, "{name}");
                    assert_eq!(refused.as_deref(), refused_want, "{name}");
                }
                (Err(e), Err(want)) => assert_eq!(e.to_string(), want, "{name}"),
                (got, _) => panic!("{name}: {:?}", got.map(|(b, _)| b)),
            }
        }
        std::fs::write(state.join(LAST_GOOD), "broken copy").unwrap();
        std::fs::write(&config, "bad 4").unwrap();
        assert_eq!(
            with_last_good(&state, &config, make)
                .unwrap_err()
                .to_string(),
            "bad config: bad 4",
            "a copy that fails too gives the config's own error"
        );
    }

    /// A config tailing logs into a file sink, with `extra` appended.
    fn reload_config_text(dir: &Path, extra: &str) -> String {
        format!(
            "state_dir: '{d}/state'\nsources:\n  - {{ type: file, name: logs, paths: ['{d}/*.log'] }}\nsink: {{ type: file, path: '{d}/out.ndjson' }}\n{extra}",
            d = dir.display()
        )
    }

    #[test]
    fn a_reload_restarts_unless_only_the_log_level_changed_or_the_config_is_refused() {
        #[derive(Debug, PartialEq)]
        enum Reloaded {
            Restarts,
            KeepsRunning,
        }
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
        let shared = Shared {
            platform: &platform,
            stats: &counts,
            started: Instant::now(),
            limits: None,
            tap: None,
            tap_enabled: true,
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
        ];
        let mut good = std::fs::read(state_dir.join(LAST_GOOD)).unwrap();
        for (name, extra, want, level) in cases {
            write(extra);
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
            if name.contains("refused") || name.contains("bad") {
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
            let built = match build(&platform, &config, &config, &counts) {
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
            tap: Some(Arc::clone(&tap)),
            tap_enabled: true,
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
            (Start::Boot, None, "agent started", false),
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
            tap: None,
            tap_enabled: true,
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
        let until = Instant::now() + Duration::from_secs(10);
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

    #[test]
    fn a_discovered_source_a_listed_one_takes_is_not_counted() {
        let detected = |name: &str| Detected {
            section: SourceSection::File(FileSection::new(name, vec!["/x".into()])),
            reason: String::new(),
        };
        let found = vec![detected("iis-w3c"), detected("mssql-errorlog")];
        let taken = HashSet::from(["iis-w3c".to_owned()]);

        let left: Vec<String> = unclaimed(found, &taken)
            .iter()
            .map(|d| d.section.name().to_owned())
            .collect();
        assert_eq!(left, vec!["mssql-errorlog"]);
    }
}
