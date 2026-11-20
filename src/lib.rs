// Project:   hyperi-agent
// File:      src/lib.rs
// Purpose:   Command handling and the wiring of sources and sinks for this OS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Command handling and the wiring of sources and sinks for this OS.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agent_core::config::{AgentConfig, SinkSection, SourceSection};
use agent_core::cursor::CursorStore;
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::platform::{Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use agent_core::sink::Sink;
use agent_core::source::Source;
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
pub fn platform() -> Box<dyn Platform> {
    #[cfg(target_os = "linux")]
    return Box::new(agent_linux::LinuxPlatform);
    #[cfg(windows)]
    return Box::new(agent_windows::WindowsPlatform);
    #[cfg(target_os = "macos")]
    return Box::new(agent_macos::MacosPlatform);
}

/// Runs a parsed command.
///
/// # Errors
///
/// Returns the config error, or the error that stopped the agent.
pub async fn dispatch(args: Args) -> Result<()> {
    let platform = platform();
    match args.command {
        Command::Validate { config, explain } => {
            let setup = Setup::load(platform.as_ref(), config)?;
            let sources = setup.sources(platform.as_ref())?;
            build_sink(&setup.config)?;
            if explain {
                for (section, reason) in &setup.chosen {
                    println!("{} ({}): {reason}", section.name(), section.kind());
                }
            }
            println!("{}: ok, {} sources", setup.path.display(), sources.len());
            Ok(())
        }
        Command::Run { config } => run(platform.as_ref(), config).await,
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

    fn sources(&self, platform: &dyn Platform) -> Result<Vec<Arc<dyn Source>>> {
        if self.chosen.is_empty() {
            bail!(
                "no sources: the config lists none and nothing was detected on this {} host",
                self.facts.os
            );
        }
        let mut sources: Vec<Arc<dyn Source>> = Vec::new();
        for (section, _) in &self.chosen {
            let source: Arc<dyn Source> = match section {
                SourceSection::File(file) => Arc::new(FileTailSource::new(
                    file.to_tail_config(&self.host, &self.agent),
                )),
                other @ SourceSection::WindowsEventLog(_) => {
                    platform.build_source(other, &self.host, &self.agent)?
                }
            };
            sources.push(source);
        }
        Ok(sources)
    }
}

async fn run(platform: &dyn Platform, path: Option<PathBuf>) -> Result<()> {
    let setup = Setup::load(platform, path)?;
    let stats = Arc::new(PipelineStats::default());
    let mut sources = setup.sources(platform)?;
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

    let shutdown = scalo::shutdown::install_signal_handler();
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
