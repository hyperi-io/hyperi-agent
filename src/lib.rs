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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::catalogue::Catalogue;
use agent_core::cert_health::{CertWatch, ExplainTls};
use agent_core::config::{AgentConfig, SinkSection, SourceSection};
use agent_core::cursor::{CursorStore, replace_private_file};
use agent_core::discover::{self, BuildSource, ServicesSource};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::grpc_sink::GrpcSink;
use agent_core::heartbeat::HeartbeatSource;
use agent_core::http_sink::HttpSink;
use agent_core::pipeline::{Pipeline, PipelineStats};
use agent_core::platform::{Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use agent_core::route::{Net, Proven, RoutedSink, Timing};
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
    /// List the service catalogue, or print one service's definition.
    Services {
        /// What to print.
        #[command(subcommand)]
        action: ServicesAction,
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
    agent_core::secret::set_file_check(agent_windows::acl::check);
    let platform = platform();
    match args.command {
        Command::Validate { config, explain } => {
            let setup = Setup::load(platform.as_ref(), config)?;
            let sources = setup.sources(&platform)?;
            build_sink(&setup.config.sink, &platform.net(), None)?;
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
                if setup
                    .chosen
                    .iter()
                    .any(|(section, _)| matches!(section, SourceSection::WindowsEventLog(_)))
                {
                    for line in platform.explain_audit() {
                        println!("{line}");
                    }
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
        Command::Services { action } => services(platform.as_ref(), action),
        Command::Run {
            config,
            service: false,
        } => {
            run(
                &platform,
                config,
                scalo::shutdown::install_signal_handler(),
                false,
            )
            .await
        }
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
        let path = path.unwrap_or_else(|| platform.paths().config);
        let read = path.clone();
        Self::load_reading(platform, path, &read)
    }

    /// Loads the config held in `read` as the config at `path`, so `services.d` and the
    /// logs name `path` whichever file was read.
    fn load_reading(platform: &dyn Platform, path: PathBuf, read: &Path) -> Result<Self> {
        let defaults = platform.paths();
        let config = AgentConfig::load(read)?;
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

/// Prints the catalogue, or one definition's YAML.
fn services(platform: &dyn Platform, action: ServicesAction) -> Result<()> {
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
            println!(
                "{}\t{}\t{}\t{}{replaces}",
                entry.id, entry.os, entry.name, entry.origin
            );
        }
        return Ok(());
    };
    let entry = catalogue
        .entry(&id)
        .with_context(|| format!("no service `{id}` in the catalogue"))?;
    print!("{}", entry.source);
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
    agent_windows::service::run_as_service(
        log,
        Box::new(move |shutdown| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime
                .block_on(run(&platform, path, shutdown, true))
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
    service: bool,
) -> Result<()> {
    #[cfg(feature = "fips")]
    agent_core::fips::init().context("starting the FIPS crypto module")?;
    let path = path.unwrap_or_else(|| platform.paths().config);
    let ((setup, mut sources, sink, cert), refused) =
        with_last_good(&platform.paths().state, &path, |read| {
            let setup = Setup::load_reading(platform.as_ref(), path.clone(), read)?;
            let mut sources = setup.sources(platform)?;
            sources.extend(setup.services_source(platform)?);
            let sink = build_sink(&setup.config.sink, &platform.net(), None)?;
            let cert = setup
                .config
                .client_identity()
                .map(|path| Arc::new(CertWatch::new(path.to_path_buf())));
            let sink: Arc<dyn Sink> = Arc::new(ExplainTls::new(sink, cert.clone()));
            Ok((setup, sources, sink, cert))
        })?;
    let limits = service
        .then(|| limit_resources(setup.config.pipeline.cpu_cap_percent))
        .flatten();
    let stats = Arc::new(PipelineStats::default());
    if setup.config.pipeline.heartbeat_secs > 0 {
        let every = Duration::from_secs(setup.config.pipeline.heartbeat_secs);
        let audit = Arc::clone(platform);
        let mut beat = HeartbeatSource::new(
            every,
            Arc::clone(&stats),
            setup.host.clone(),
            setup.agent.clone(),
        )
        .with_audit(move || audit.audit())
        .reporting(Arc::clone(&sink));
        if let Some(cert) = cert {
            beat = beat.with_cert_watch(cert);
        }
        sources.push(Arc::new(beat));
    }
    let _ = agent_core::heartbeat::INSTANCE.set(instance_id(&setup.state_dir, &setup.host));
    let store = CursorStore::open(AgentConfig::cursor_dir(&setup.state_dir))
        .context("opening the cursor store")?;
    let pipeline = Pipeline::new(
        sources,
        sink,
        store,
        AgentConfig::reject_file(&setup.state_dir),
        start_record(
            &setup.host,
            &setup.agent,
            refused.as_deref(),
            limits.as_deref(),
        ),
        setup.config.pipeline_config(),
        stats,
    );

    tracing::info!(config = %setup.path.display(), version = agent_core::VERSION, "agent starting");
    #[cfg(target_os = "linux")]
    agent_linux::notify::started();
    pipeline.run(shutdown).await.context("pipeline stopped")?;
    tracing::info!("agent stopped");
    Ok(())
}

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

/// The sink for `sink`. Given `proven`, it connects only to the address a route proved.
fn build_sink(
    sink: &SinkSection,
    net: &Arc<dyn Net>,
    proven: Option<Proven>,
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
        SinkSection::File(file) => {
            let rotation = Rotation {
                max_bytes: file.max_bytes,
                keep: file.keep,
            };
            Arc::new(FileSink::new(NdjsonFile::new(&file.path, rotation)))
        }
        SinkSection::Routes(routes) => {
            let build = |s: &SinkSection, proven: Option<Proven>| {
                build_sink(s, net, proven).map_err(|e| format!("{e:#}"))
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
                was_id == "-" && was_name == host.name
            };
            if same_host {
                if was_name != host.name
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

/// Builds from the config at `path`, keeping a copy of it once it builds. When it fails and a
/// copy is kept, builds from the copy and returns why the config was refused.
fn with_last_good<T>(
    state: &Path,
    path: &Path,
    make: impl Fn(&Path) -> Result<T>,
) -> Result<(T, Option<String>)> {
    let copy = state.join(LAST_GOOD);
    match make(path) {
        Ok(built) => {
            if let Err(e) = keep_copy(state, path, &copy) {
                tracing::warn!(error = %e, "the config builds, but no copy of it was kept");
            }
            Ok((built, None))
        }
        Err(refused) if copy.exists() => {
            let reason = format!("{refused:#}");
            let built = make(&copy).map_err(|_| refused)?;
            tracing::error!(
                config = %path.display(),
                error = %reason,
                "config refused; running the last config that started"
            );
            Ok((built, Some(reason)))
        }
        Err(refused) => Err(refused),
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
    refused: Option<&str>,
    limits: Option<&str>,
) -> Record {
    let collected = time::OffsetDateTime::now_utc();
    let nanos = collected.unix_timestamp_nanos().to_le_bytes();
    let mut event = refused.map_or_else(
        || serde_json::json!({ "message": "agent started", "version": agent_core::VERSION }),
        |reason| {
            serde_json::json!({
                "message": "agent started on its last good config",
                "version": agent_core::VERSION,
                "config_refused": reason,
            })
        },
    );
    if let (Some(limits), Some(map)) = (limits, event.as_object_mut()) {
        map.insert("limits".into(), limits.into());
    }
    if let (Some(fields), Some(instance)) =
        (event.as_object_mut(), agent_core::heartbeat::INSTANCE.get())
    {
        fields.insert("instance".into(), instance.as_str().into());
    }
    Record {
        id: derive_id(&[
            agent_core::record::id_scope(host).as_bytes(),
            b"agent-start",
            &nanos,
        ]),
        time: Some(collected),
        collected,
        host: host.clone(),
        agent: agent.clone(),
        source: SourceInfo {
            kind: "agent".into(),
            name: "start".into(),
        },
        labels: Labels::default(),
        sequence: None,
        event,
    }
}

#[cfg(test)]
mod tests {
    use agent_core::config::FileSection;

    use super::*;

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
