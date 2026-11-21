// Project:   hyperi-agent
// File:      src/lib.rs
// Purpose:   Command handling and the wiring of sources and sinks for this OS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Command handling and the wiring of sources and sinks for this OS.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agent_core::config::{AgentConfig, SinkSection, SourceSection};
use agent_core::cursor::CursorStore;
use agent_core::discover::{self, BuildSource, ServicesSource};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::grpc_sink::GrpcSink;
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::platform::{Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use agent_core::sink::Sink;
use agent_core::source::Source;
use agent_core::syslog_sink::SyslogSink;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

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
        /// Run under the Windows service control manager, as the installed service does.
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
    agent_core::secret::set_file_check(agent_windows::acl::check);
    let platform = platform();
    match args.command {
        Command::Validate { config, explain } => {
            let setup = Setup::load(platform.as_ref(), config)?;
            let sources = setup.sources(&platform)?;
            build_sink(&setup.config)?;
            let mut found: Vec<Detected> = Vec::new();
            if setup.config.discover.is_on() {
                let services = platform.services(&setup.config.catalogue)?;
                let report =
                    discover::discover(&setup.config.catalogue, &services, &setup.config.discover);
                found = unclaimed(report.found, &setup.taken());
                if explain {
                    if services.is_empty() {
                        println!(
                            "discover: this build has no service catalogue for {}",
                            setup.facts.os
                        );
                    }
                    for defined in &report.defined {
                        println!("discover: {defined}");
                    }
                    for Detected { section, reason } in &found {
                        println!("{} ({}): {reason}", section.name(), section.kind());
                    }
                    for skipped in &report.skipped {
                        println!("skipped: {skipped}");
                    }
                }
            }
            if explain {
                for (section, reason) in &setup.chosen {
                    println!("{} ({}): {reason}", section.name(), section.kind());
                }
            }
            let heartbeat = match setup.config.pipeline.heartbeat_secs {
                0 => String::new(),
                secs => format!(", plus a heartbeat every {secs}s"),
            };
            println!(
                "{}: ok, {} sources{heartbeat}",
                setup.path.display(),
                sources.len() + found.len()
            );
            Ok(())
        }
        Command::Run {
            config,
            service: false,
        } => run(&platform, config, scalo::shutdown::install_signal_handler()).await,
        Command::Run {
            config,
            service: true,
        } => run_service(platform, config),
    }
}

/// Builds the source for one section: the core's own types, or this OS's.
fn build_source(
    platform: &dyn Platform,
    section: &SourceSection,
    host: &Host,
    agent: &AgentInfo,
) -> Result<Arc<dyn Source>, String> {
    match section {
        SourceSection::File(file) => Ok(Arc::new(FileTailSource::new(
            file.to_tail_config(host, agent),
        ))),
        other @ (SourceSection::WindowsEventLog(_) | SourceSection::Journald(_)) => platform
            .build_source(other, host, agent)
            .map_err(|e| e.to_string()),
    }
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
        let defaults = platform.paths();
        let path = path.unwrap_or(defaults.config);
        let config = AgentConfig::load(&path)?;
        let state_dir = config.state_dir.clone().unwrap_or(defaults.state);
        let facts = platform.host();
        let host = Host {
            id: facts.id.clone(),
            name: facts.name.clone(),
            os: facts.os.clone(),
            via: None,
        };
        let id = config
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
                    .detect_sources(&facts)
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

    fn sources(&self, platform: &Arc<dyn Platform>) -> Result<Vec<Arc<dyn Source>>> {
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
                build_source(platform.as_ref(), section, &self.host, &self.agent)
                    .map_err(anyhow::Error::msg)?,
            );
        }
        Ok(sources)
    }

    /// Source names the config already uses: an explicit source wins over a discovered one.
    fn taken(&self) -> HashSet<String> {
        self.chosen
            .iter()
            .map(|(s, _)| s.name().to_owned())
            .collect()
    }

    /// The source that finds and reads catalogue services, when the config turns it on.
    fn services_source(&self, platform: &Arc<dyn Platform>) -> Result<Option<Arc<dyn Source>>> {
        if !self.config.discover.is_on() {
            return Ok(None);
        }
        let services = platform.services(&self.config.catalogue)?;
        if services.is_empty() {
            return Ok(None);
        }
        let (platform, host, agent) = (Arc::clone(platform), self.host.clone(), self.agent.clone());
        let build: BuildSource = Arc::new(move |section: &SourceSection| {
            build_source(platform.as_ref(), section, &host, &agent)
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

/// Hands the process to the service control manager, which stops the agent through `run`'s
/// token.
#[cfg(windows)]
fn run_service(platform: Arc<dyn Platform>, path: Option<PathBuf>) -> Result<()> {
    let log = platform.paths().state.join("agent.log");
    agent_windows::service::run_as_service(
        log,
        Box::new(move |shutdown| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime
                .block_on(run(&platform, path, shutdown))
                .map_err(|e| format!("{e:#}"))
        }),
    )
    .map_err(anyhow::Error::msg)
}

#[cfg(not(windows))]
fn run_service(_platform: Arc<dyn Platform>, _path: Option<PathBuf>) -> Result<()> {
    bail!("--service runs under the Windows service control manager, which this OS does not have")
}

async fn run(
    platform: &Arc<dyn Platform>,
    path: Option<PathBuf>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let setup = Setup::load(platform.as_ref(), path)?;
    let stats = Arc::new(PipelineStats::default());
    let mut sources = setup.sources(platform)?;
    sources.extend(setup.services_source(platform)?);
    if setup.config.pipeline.heartbeat_secs > 0 {
        let every = Duration::from_secs(setup.config.pipeline.heartbeat_secs);
        let beat = HeartbeatSource::new(
            every,
            Arc::clone(&stats),
            setup.host.clone(),
            setup.agent.clone(),
        );
        sources.push(Arc::new(beat));
    }
    let sink = build_sink(&setup.config)?;
    let store = CursorStore::open(AgentConfig::cursor_dir(&setup.state_dir))
        .context("opening the cursor store")?;
    let pipeline = Pipeline::new(
        sources,
        sink,
        store,
        AgentConfig::reject_file(&setup.state_dir),
        start_record(&setup.host, &setup.agent),
        setup.config.pipeline_config(),
        stats,
    );

    tracing::info!(config = %setup.path.display(), version = agent_core::VERSION, "agent starting");
    pipeline.run(shutdown).await.context("pipeline stopped")?;
    tracing::info!("agent stopped");
    Ok(())
}

fn build_sink(config: &AgentConfig) -> Result<Arc<dyn Sink>> {
    Ok(match &config.sink {
        SinkSection::Http(http) => {
            Arc::new(HttpSink::new(http.to_sink_config()).context("building the http sink")?)
        }
        SinkSection::Syslog(syslog) => {
            Arc::new(SyslogSink::new(syslog.to_sink_config()).context("building the syslog sink")?)
        }
        SinkSection::Grpc(grpc) => {
            Arc::new(GrpcSink::new(&grpc.to_sink_config()).context("building the gRPC sink")?)
        }
        SinkSection::File(file) => {
            let rotation = Rotation {
                max_bytes: file.max_bytes,
                keep: file.keep,
            };
            Arc::new(FileSink::new(NdjsonFile::new(&file.path, rotation)))
        }
    })
}

fn start_record(host: &Host, agent: &AgentInfo) -> Record {
    let collected = time::OffsetDateTime::now_utc();
    let nanos = collected.unix_timestamp_nanos().to_le_bytes();
    Record {
        id: derive_id(&[host.name.as_bytes(), b"agent-start", &nanos]),
        time: Some(collected),
        collected,
        host: host.clone(),
        agent: agent.clone(),
        source: SourceInfo {
            kind: "agent".into(),
            name: "start".into(),
        },
        labels: Labels::default(),
        event: serde_json::json!({ "message": "agent started", "version": agent_core::VERSION }),
    }
}

#[cfg(test)]
mod tests {
    use agent_core::config::FileSection;

    use super::*;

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
