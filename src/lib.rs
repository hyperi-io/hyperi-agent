// Project:   hyperi-agent
// File:      src/lib.rs
// Purpose:   Command handling and per-OS wiring of sources and sinks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Command handling and per-OS wiring of sources and sinks.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::config::{AgentConfig, SinkSection, SourceSection};
use agent_core::cursor::CursorStore;
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::record::{AgentInfo, Host, Record, SourceInfo, derive_id};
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
        /// The config file.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Check a config file and exit.
    Validate {
        /// The config file.
        #[arg(short, long)]
        config: PathBuf,
    },
}

/// Runs a parsed command.
///
/// # Errors
///
/// Returns the config error, or the error that stopped the agent.
pub async fn dispatch(args: Args) -> Result<()> {
    match args.command {
        Command::Validate { config } => {
            let loaded = load(&config)?;
            let (host, agent) = identity(&loaded);
            build_sources(&loaded, &host, &agent)?;
            build_sink(&loaded)?;
            println!("{}: ok", config.display());
            Ok(())
        }
        Command::Run { config } => run(&config).await,
    }
}

async fn run(path: &Path) -> Result<()> {
    let config = load(path)?;
    let (host, agent) = identity(&config);
    let stats = Arc::new(PipelineStats::default());
    let mut sources = build_sources(&config, &host, &agent)?;
    if config.pipeline.heartbeat_secs > 0 {
        let every = std::time::Duration::from_secs(config.pipeline.heartbeat_secs);
        let beat = HeartbeatSource::new(every, Arc::clone(&stats), host.clone(), agent.clone());
        sources.push(Arc::new(beat));
    }
    let sink = build_sink(&config)?;
    let store = CursorStore::open(config.cursor_dir()).context("opening the cursor store")?;
    let start = start_record(&host, &agent);
    let pipeline = Pipeline::new(
        sources,
        sink,
        store,
        config.reject_file(),
        start,
        config.pipeline_config(),
        stats,
    );

    let shutdown = scalo::shutdown::install_signal_handler();
    tracing::info!(config = %path.display(), version = agent_core::VERSION, "agent starting");
    pipeline.run(shutdown).await.context("pipeline stopped")?;
    tracing::info!("agent stopped");
    Ok(())
}

fn load(path: &Path) -> Result<AgentConfig> {
    AgentConfig::load(path).map_err(anyhow::Error::from)
}

fn identity(config: &AgentConfig) -> (Host, AgentInfo) {
    let name =
        hostname::get().map_or_else(|_| "unknown".into(), |n| n.to_string_lossy().into_owned());
    let id = config.agent.id.clone().unwrap_or_else(|| name.clone());
    let agent = AgentInfo {
        version: agent_core::VERSION.into(),
        id,
    };
    (
        Host {
            name,
            os: std::env::consts::OS.into(),
            via: None,
        },
        agent,
    )
}

fn build_sources(
    config: &AgentConfig,
    host: &Host,
    agent: &AgentInfo,
) -> Result<Vec<Arc<dyn Source>>> {
    let mut sources: Vec<Arc<dyn Source>> = Vec::new();
    for section in &config.sources {
        match section {
            SourceSection::File(file) => {
                sources.push(Arc::new(FileTailSource::new(
                    file.to_tail_config(host, agent),
                )));
            }
            SourceSection::WindowsEventLog(_) if cfg!(windows) => {
                bail!(
                    "source `{}`: windows_event_log is not in this build yet",
                    section.name()
                );
            }
            SourceSection::WindowsEventLog(_) => bail!(
                "source `{}` is {}, which needs Windows; this build is for {}",
                section.name(),
                section.kind(),
                std::env::consts::OS
            ),
        }
    }
    Ok(sources)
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
        event: serde_json::json!({ "message": "agent started", "version": agent_core::VERSION }),
    }
}
