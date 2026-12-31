// Project:   hyperi-agent
// File:      crates/agent-core/tests/common/mod.rs
// Purpose:   Builds a pipeline over real files for the integration tests
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Builds a pipeline over real files for the integration tests.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::cursor::{Cursor, CursorStore, StreamId};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::{
    Encoding, FileTailConfig, FileTailSource, Format, Identity, Links, Start,
};
use agent_core::pipeline::{Pipeline, PipelineConfig, PipelineStats};
use agent_core::record::{AgentInfo, Host, Record, SourceInfo};
use agent_core::sink::Sink;
use agent_core::source::Source;
use agent_core::spool::SpoolConfig;
use scalo::grippo::regex::Regex;
use tokio_util::sync::CancellationToken;

/// A temp directory holding logs to tail, the agent's state and the sink's output.
pub struct Fixture {
    pub dir: tempfile::TempDir,
    /// One writer for the output file across every start. A killed pipeline's in-flight
    /// `spawn_blocking` write still completes, and a second writer with its own file offset
    /// would overwrite it mid-line.
    out_file: NdjsonFile,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("logs")).unwrap();
        let out_file = NdjsonFile::new(
            dir.path().join("out").join("events.ndjson"),
            Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        );
        Self { dir, out_file }
    }

    pub fn log(&self, name: &str) -> PathBuf {
        self.dir.path().join("logs").join(name)
    }

    pub fn out(&self) -> PathBuf {
        self.dir.path().join("out").join("events.ndjson")
    }

    /// The one writer of the output file.
    pub fn out_file(&self) -> NdjsonFile {
        self.out_file.clone()
    }

    /// Short waits, and a spool of `max_kib` in 64 KiB segments, synced every 20 ms.
    pub fn spooled(&self, max_kib: u64) -> PipelineConfig {
        PipelineConfig {
            attempt_timeout: Duration::from_secs(1),
            spool: Some(SpoolConfig {
                dir: self.dir.path().join("state").join("spool"),
                max_bytes: max_kib << 10,
                sync_interval: Duration::from_millis(20),
                segment_bytes: 64 << 10,
            }),
            ..pipeline_config()
        }
    }

    pub fn rejects(&self) -> PathBuf {
        self.dir.path().join("state").join("rejects.ndjson")
    }

    pub fn tail_config(&self, pattern: &str) -> FileTailConfig {
        FileTailConfig {
            name: "logs".into(),
            paths: vec![
                self.dir
                    .path()
                    .join("logs")
                    .join(pattern)
                    .display()
                    .to_string(),
            ],
            include: Vec::new(),
            exclude: Vec::new(),
            poll: Duration::from_millis(20),
            scan: Duration::from_millis(20),
            start: Start::Oldest,
            max_line_bytes: 1024,
            multiline: None,
            facts: None,
            piece_wait: Duration::from_millis(agent_core::file_tail::DEFAULT_MAX_WAIT_MS),
            format: Format::Plain,
            release_after_idle_polls: 5,
            close_after_idle_polls: u32::MAX,
            links: Links::Skip,
            max_events_per_sec: None,
            owners: Vec::new(),
            ignore_older: None,
            clean_removed: Duration::from_secs(3600),
            encoding: Encoding::Auto,
            // Auto is a fingerprint on Windows, which waits for 1024 bytes the short test files never reach.
            identity: Identity::Native,
            dataset: agent_core::tags::sources().custom_file,
            host: host(),
            agent: agent(),
        }
    }

    /// Starts a pipeline tailing with `tail` into the NDJSON sink.
    pub fn start(&self, tail: FileTailConfig) -> Running {
        let sink = FileSink::new(self.out_file.clone());
        self.start_with(tail, Arc::new(sink), pipeline_config())
    }

    /// As `start`, with a stop that waits out a slow disk, so what it wrote is not read again.
    pub fn start_patient(&self, tail: FileTailConfig) -> Running {
        let sink = FileSink::new(self.out_file.clone());
        let config = PipelineConfig {
            stop_grace: WAIT,
            ..pipeline_config()
        };
        self.start_with(tail, Arc::new(sink), config)
    }

    /// Starts a pipeline whose batches hold all of a test's lines. Every batch costs a synced
    /// write of the output and of the cursor, so a few hundred lines in batches of 7 take
    /// dozens of syncs, and on a slow disk that outlasts the test's wait.
    pub fn start_bulk(&self, tail: FileTailConfig) -> Running {
        let sink = FileSink::new(NdjsonFile::new(
            self.out(),
            Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        ));
        let config = PipelineConfig {
            max_events: 500,
            ..pipeline_config()
        };
        self.start_with(tail, Arc::new(sink), config)
    }

    /// Starts a pipeline tailing with `tail` into `sink`.
    pub fn start_with(
        &self,
        tail: FileTailConfig,
        sink: Arc<dyn Sink>,
        config: PipelineConfig,
    ) -> Running {
        self.start_sources(vec![Arc::new(FileTailSource::new(tail))], sink, config)
    }

    /// Starts a pipeline over `sources` into `sink`.
    pub fn start_sources(
        &self,
        sources: Vec<Arc<dyn Source>>,
        sink: Arc<dyn Sink>,
        config: PipelineConfig,
    ) -> Running {
        self.start_counting(sources, sink, config, Arc::default())
    }

    /// Starts a pipeline over `sources` into `sink`, counting into `stats`.
    pub fn start_counting(
        &self,
        sources: Vec<Arc<dyn Source>>,
        sink: Arc<dyn Sink>,
        config: PipelineConfig,
        stats: Arc<PipelineStats>,
    ) -> Running {
        let store = CursorStore::open(self.dir.path().join("state").join("cursors")).unwrap();
        let pipeline = Pipeline::new(
            sources,
            sink,
            store,
            NdjsonFile::new(
                self.rejects(),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            start_record(),
            config,
            stats,
        );
        let shutdown = CancellationToken::new();
        let run = pipeline.run(shutdown.clone());
        // A test on one thread can have set a metrics recorder for that thread alone.
        let one_thread = tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::CurrentThread;
        if one_thread {
            return Running {
                shutdown,
                task: tokio::spawn(run),
                runtime: OwnRuntime(None),
            };
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        Running {
            shutdown,
            task: runtime.spawn(run),
            runtime: OwnRuntime(Some(runtime)),
        }
    }

    /// The stored cursors, less the one saying a source has listed its patterns.
    fn stored(&self) -> impl Iterator<Item = (StreamId, Cursor)> {
        CursorStore::open(self.dir.path().join("state").join("cursors"))
            .unwrap()
            .load()
            .unwrap()
            .into_iter()
            .filter(|(stream, _)| !stream.0.ends_with("@listed"))
    }

    /// Whether the store says a source has listed its patterns.
    pub fn has_listed(&self) -> bool {
        CursorStore::open(self.dir.path().join("state").join("cursors"))
            .unwrap()
            .load()
            .unwrap()
            .into_keys()
            .any(|stream| stream.0.ends_with("@listed"))
    }

    /// The streams with a stored cursor.
    pub fn stored_streams(&self) -> Vec<String> {
        self.stored().map(|(stream, _)| stream.0).collect()
    }

    /// The offset each stored cursor stands at: the first 8 bytes of a file tail cursor.
    pub fn stored_offsets(&self) -> Vec<u64> {
        self.stored()
            .filter_map(|(_, c)| Some(u64::from_le_bytes(*c.0.first_chunk::<8>()?)))
            .collect()
    }

    /// The messages the sink wrote for file records, in order, start records left out.
    pub fn delivered(&self) -> Vec<String> {
        read_records(&self.out())
            .into_iter()
            .filter(|r| &*r.stamp.source.kind == "file")
            .map(|r| r.event["message"].as_str().unwrap_or_default().to_owned())
            .collect()
    }
}

/// How long a test waits for a drain. It ends as soon as its condition holds, and a hosted CI
/// runner's disk can make each 7-record batch's two flushes twenty times slower for a minute.
pub const WAIT: Duration = Duration::from_secs(90);

/// Short waits so the tests run in milliseconds.
pub fn pipeline_config() -> PipelineConfig {
    PipelineConfig {
        max_events: 7,
        max_wait: Duration::from_millis(20),
        backoff_min: Duration::from_millis(10),
        backoff_max: Duration::from_millis(50),
        stop_grace: Duration::from_secs(2),
        ..PipelineConfig::default()
    }
}

/// A self-signed certificate for `names` on an ECDSA P-384 key, which the default `cnsa2`
/// profile verifies.
pub fn self_signed(names: Vec<String>) -> rcgen::CertifiedKey<rcgen::KeyPair> {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let cert = rcgen::CertificateParams::new(names)
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    rcgen::CertifiedKey { cert, signing_key }
}

/// The messages of file records in `records`, in order.
pub fn messages(records: &[Record]) -> Vec<String> {
    records
        .iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .map(|r| r.event["message"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// A loopback address that refuses connections while the socket is kept, as no other test can
/// take its port.
pub fn closed_port() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket
        .bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
        .unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

pub struct Running {
    pub shutdown: CancellationToken,
    pub task: tokio::task::JoinHandle<Result<(), agent_core::pipeline::PipelineError>>,
    runtime: OwnRuntime,
}

/// A pipeline's own runtime, as ending one is the only way to wait for a write it had started.
struct OwnRuntime(Option<tokio::runtime::Runtime>);

impl Drop for OwnRuntime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

impl Running {
    /// Graceful stop.
    pub async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap().unwrap();
    }

    /// Ends the pipeline with no shutdown: what a crash leaves on disk is all the next start gets.
    /// The token is cancelled after the abort, so the source's blocking tail thread, which a
    /// process death would take with it, stops instead of polling into the next start. So does a
    /// cursor write.
    pub async fn kill(mut self) {
        self.task.abort();
        let ended = self.task.await;
        self.shutdown.cancel();
        match ended {
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Ok(Err(e)) => panic!("the pipeline had failed: {e}"),
            Err(_) | Ok(Ok(())) => {}
        }
        if let Some(runtime) = self.runtime.0.take() {
            let end = move || runtime.shutdown_timeout(Duration::from_secs(10));
            tokio::task::spawn_blocking(end).await.unwrap();
        }
    }
}

pub fn append(path: &Path, lines: &[String]) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
    file.sync_all().unwrap();
}

/// The lines of `path` that end in a newline. The sink may be mid-append, and a final line
/// with no newline yet is not whole.
pub fn whole_lines(path: &Path) -> Vec<String> {
    let bytes = fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    text.rsplit_once('\n')
        .map_or_default(|(whole, _)| whole)
        .lines()
        .map(str::to_owned)
        .collect()
}

pub fn read_records(path: &Path) -> Vec<Record> {
    whole_lines(path)
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Polls `check` until it holds or `limit` passes.
pub async fn eventually(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let until = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < until {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

pub fn lines(prefix: &str, range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("{prefix}-{i:05}")).collect()
}

pub fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

/// A file source's record with `message`, on a host whose name has a space.
pub fn record(message: &str) -> Record {
    let when = time::OffsetDateTime::UNIX_EPOCH
        .replace_nanosecond(123_456_789)
        .unwrap();
    Record {
        id: format!("id-{message}"),
        time: Some(when),
        collected: when,
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: Host {
                id: None,
                name: "web 01".into(),
                os: "linux".into(),
                via: None,
            },
            agent: AgentInfo {
                version: "0.0.0".into(),
                id: "test".into(),
            },
            source: SourceInfo {
                kind: "file".into(),
                name: "logs".into(),
            },
        }),
        labels: agent_core::record::Interned::default(),
        tags: agent_core::tags::Tags::default(),
        sequence: None,
        threat: None,
        event: serde_json::json!({ "message": message }),
    }
}

pub fn host() -> Host {
    Host {
        id: None,
        name: "test-host".into(),
        os: std::env::consts::OS.into(),
        via: None,
    }
}

pub fn agent() -> AgentInfo {
    AgentInfo {
        version: agent_core::VERSION.into(),
        id: "test".into(),
    }
}

fn start_record() -> Record {
    Record {
        id: "start".into(),
        time: None,
        collected: time::OffsetDateTime::now_utc(),
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: host(),
            agent: agent(),
            source: SourceInfo {
                kind: "agent".into(),
                name: "start".into(),
            },
        }),
        labels: agent_core::record::Interned::default(),
        tags: agent_core::tags::Tags::default(),
        sequence: None,
        threat: None,
        event: serde_json::json!({ "message": "agent started" }),
    }
}

/// What the agent logged at info and above, kept for tests that check a failure is reported
/// once. Events are told apart by the temp path they name, as one subscriber serves every
/// test in the binary. Only the Linux disk-full tests use it.
#[cfg(target_os = "linux")]
pub mod logs {
    use std::fmt::Write as _;
    use std::sync::{Mutex, Once, PoisonError};

    use tracing::field::{Field, Visit};
    use tracing::{Level, Metadata, span};

    static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct Capture;

    struct Fields<'a>(&'a mut String);

    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() <= Level::INFO
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = format!("{} ", event.metadata().level());
            event.record(&mut Fields(&mut text));
            EVENTS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(text);
        }

        fn enter(&self, _: &span::Id) {}

        fn exit(&self, _: &span::Id) {}
    }

    /// Starts capturing. Safe to call from every test.
    pub fn capture() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = tracing::subscriber::set_global_default(Capture);
        });
    }

    /// The captured events that mention both `marker` and `phrase`.
    pub fn matching(marker: &str, phrase: &str) -> Vec<String> {
        EVENTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|e| e.contains(marker) && e.contains(phrase))
            .cloned()
            .collect()
    }
}
