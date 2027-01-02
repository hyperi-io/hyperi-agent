// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/discover.rs
// Purpose:   Service discovery: the three steps, overrides, selection and rescan
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    DiscoverSection, FileSection, IdentitySection, ServiceOverride, ServiceSelection,
    SourceSection, StartSection,
};
use agent_core::cursor::{Cursors, StoredCursors, StreamId};
use agent_core::discover::{
    BuildSource, Installed, LogSource, Logs, Missing, Service, ServicesSource, discover,
};
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::pipeline::{PipelineConfig, PipelineStats};
use agent_core::source::{Source, SourceCtx, SourceError};
use agent_core::source_stats::SourceRegistry;

use crate::common::{Fixture, WAIT, agent, append, eventually, host, pipeline_config};

/// A service laid out on disk: an `installed` file listing its copies, one `<copy>.conf`
/// each, `log_dir = <dir>` lines in that config naming where its logs go, a `part = <name>`
/// line naming the log when it is not `main`, and a `refused = <why>` line per path the
/// config names that the service would not read. An `unsafe = <why>` line fails the log folder
/// check. Looking for it panics while a `panic` file is
/// there, and can't tell whether it is installed while an `unsure` one is. Each look adds a line to
/// `looks`.
struct DirService {
    root: PathBuf,
}

impl Service for DirService {
    fn id(&self) -> &'static str {
        "testsvc"
    }

    fn installed(&self) -> Result<Vec<Installed>, Missing> {
        append(&self.root.join("looks"), &["look".into()]);
        assert!(!self.root.join("panic").exists(), "a parser gave up");
        if self.root.join("unsure").exists() {
            return Err("its key is closed".to_owned().into());
        }
        let list = fs::read_to_string(self.root.join("installed"))
            .map_err(|_| Missing::sure("no install marker"))?;
        Ok(list
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| Installed {
                instance: (l != "-").then(|| l.to_owned()),
                detail: format!("marker lists {l}"),
            })
            .collect())
    }

    fn config_of(&self, installed: &Installed) -> Result<PathBuf, String> {
        let name = installed.instance.as_deref().unwrap_or("default");
        let path = self.root.join(format!("{name}.conf"));
        if path.is_file() {
            Ok(path)
        } else {
            Err(format!("no {}", path.display()))
        }
    }

    fn logs_from(&self, _installed: &Installed, config: &Path) -> Result<Logs, Missing> {
        let text = fs::read_to_string(config).map_err(|e| e.to_string())?;
        let paths: Vec<String> = text
            .lines()
            .filter_map(|l| l.strip_prefix("log_dir = "))
            .map(|dir| format!("{dir}/*.log"))
            .collect();
        if let Some(why) = text.lines().find_map(|l| l.strip_prefix("unsafe = ")) {
            return Err(Missing::sure(why));
        }
        if paths.is_empty() {
            return Err("no log_dir line".to_owned().into());
        }
        let mut file = FileSection::new("", paths);
        file.start = StartSection::Oldest;
        // Fingerprinting, the Windows default, waits for 1024 bytes and these logs are shorter.
        file.identity = IdentitySection::Native;
        file.poll_ms = 20;
        file.scan_ms = 20;
        Ok(Logs {
            sources: vec![LogSource {
                part: text
                    .lines()
                    .find_map(|l| l.strip_prefix("part = "))
                    .unwrap_or("main")
                    .into(),
                section: SourceSection::File(file),
                logs: Vec::new(),
            }],
            refused: text
                .lines()
                .filter_map(|l| l.strip_prefix("refused = "))
                .map(str::to_owned)
                .collect(),
            ..Logs::default()
        })
    }
}

/// Waits until a look that began after this call has been acted on, which is when the one after
/// it begins.
async fn looked(root: &Path) {
    let looks = || fs::read_to_string(root.join("looks")).map_or(0, |looks| looks.lines().count());
    let from = looks();
    assert!(eventually(WAIT, || looks() >= from + 2).await, "no rescan");
}

fn catalogue() -> Catalogue {
    Catalogue::built_in().unwrap()
}

fn section(services: ServiceSelection) -> DiscoverSection {
    DiscoverSection {
        services,
        ..DiscoverSection::default()
    }
}

fn listed() -> DiscoverSection {
    DiscoverSection {
        by_profile: ["testsvc".to_owned()].into(),
        ..DiscoverSection::default()
    }
}

fn names(report: &agent_core::discover::Report) -> Vec<String> {
    report
        .found
        .iter()
        .map(|d| d.section.name().to_owned())
        .collect()
}

fn paths(detected: &agent_core::platform::Detected) -> Vec<String> {
    let SourceSection::File(file) = &detected.section else {
        panic!("not a file source")
    };
    file.paths.clone()
}

#[test]
fn each_copy_goes_through_the_three_steps_and_a_failed_step_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let services: Vec<Arc<dyn Service>> = vec![Arc::new(DirService { root: root.into() })];

    let report = discover(&catalogue(), &services, &listed(), &HashSet::new());
    assert!(report.found.is_empty());
    assert_eq!(
        report.skipped,
        vec!["testsvc: not installed: no install marker"]
    );
    fs::write(root.join("unsure"), "").unwrap();
    let report = discover(&catalogue(), &services, &listed(), &HashSet::new());
    assert_eq!(report.skipped, ["testsvc: its key is closed"]);
    fs::remove_file(root.join("unsure")).unwrap();

    fs::write(root.join("installed"), "a\nb\nc\nd\n").unwrap();
    fs::write(root.join("d.conf"), "log_dir = /x\npart = log\n").unwrap();
    fs::write(
        root.join("a.conf"),
        format!(
            "log_dir = {}\nrefused = /x/e.log not read\n",
            root.join("logs").display()
        ),
    )
    .unwrap();
    fs::write(root.join("c.conf"), "port = 1\n").unwrap();
    let report = discover(&catalogue(), &services, &listed(), &HashSet::new());
    assert_eq!(names(&report), vec!["testsvc-a-main", "testsvc-d-log"]);
    assert_eq!(
        paths(&report.found[0]),
        vec![format!("{}/*.log", root.join("logs").display())]
    );
    for (found, says) in report
        .found
        .iter()
        .zip(["names its main log", "names its log"])
    {
        assert!(found.reason.ends_with(says), "{}", found.reason);
    }
    assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
    assert_eq!(
        report.skipped[0], "testsvc-a: /x/e.log not read",
        "a path refused beside a found log is still named"
    );
    assert!(report.skipped[1].starts_with("testsvc-b: installed, but its config was not found"));
    assert!(report.skipped[2].starts_with("testsvc-c: no log read from"));
}

#[test]
fn an_override_replaces_the_config_step_or_the_logs_step() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("installed"), "-\n").unwrap();
    let elsewhere = root.join("elsewhere.conf");
    fs::write(&elsewhere, "log_dir = /srv/custom\n").unwrap();
    let services: Vec<Arc<dyn Service>> = vec![Arc::new(DirService { root: root.into() })];

    let mut config_only = listed();
    config_only.overrides = BTreeMap::from([(
        "testsvc".into(),
        ServiceOverride {
            config: Some(elsewhere),
            paths: Vec::new(),
            ..ServiceOverride::default()
        },
    )]);
    let report = discover(&catalogue(), &services, &config_only, &HashSet::new());
    assert_eq!(names(&report), vec!["testsvc-main"]);
    assert_eq!(paths(&report.found[0]), vec!["/srv/custom/*.log"]);

    let mut fixed = listed();
    fixed.overrides = BTreeMap::from([(
        "testsvc".into(),
        ServiceOverride {
            config: None,
            paths: vec!["/var/fixed/*.txt".into()],
            filters: Some(vec![
                serde_json::from_value(serde_json::json!({ "expression": "true" })).unwrap(),
            ]),
            ..ServiceOverride::default()
        },
    )]);
    let report = discover(&catalogue(), &services, &fixed, &HashSet::new());
    assert_eq!(names(&report), vec!["testsvc-files"]);
    assert_eq!(paths(&report.found[0]), vec!["/var/fixed/*.txt"]);
    let filters = report.found[0].section.filters();
    assert_eq!(filters.len(), 1, "the override's filters go with its paths");

    for (section, unnamed) in [(&config_only, Some("custom.file")), (&fixed, None)] {
        for (named, want) in [(None, unnamed), (Some("acme.app"), Some("acme.app"))] {
            let mut section = section.clone();
            let over = section.overrides.get_mut("testsvc").unwrap();
            over.dataset = named.map(str::to_owned);
            let report = discover(&catalogue(), &services, &section, &HashSet::new());
            let SourceSection::File(file) = &report.found[0].section else {
                panic!("a file source");
            };
            assert_eq!(file.dataset.as_deref(), want, "{named:?}");
        }
    }

    fs::write(root.join("installed"), "a\nb\n").unwrap();
    let report = discover(&catalogue(), &services, &fixed, &HashSet::new());
    assert_eq!(
        names(&report),
        vec!["testsvc-files"],
        "fixed paths are read once, however many copies are installed"
    );
    let report = discover(&catalogue(), &services, &config_only, &HashSet::new());
    assert_eq!(
        names(&report),
        vec!["testsvc-a-main"],
        "and so is one config"
    );
    let twice = "testsvc-b: its main log is not read twice: testsvc-a-main";
    assert!(report.skipped[0].starts_with(twice), "{:?}", report.skipped);
    for copy in ["a", "b"] {
        fs::write(root.join(copy).with_extension("conf"), "log_dir = /x\n").unwrap();
    }
    let report = discover(&catalogue(), &services, &listed(), &HashSet::new());
    assert_eq!(
        names(&report),
        vec!["testsvc-a-main"],
        "two configs, one log"
    );
    assert!(report.skipped[0].starts_with(twice), "{:?}", report.skipped);
    for (section, name, left) in [
        (&config_only, "testsvc-a-main", &["testsvc-b-main"][..]),
        (&fixed, "testsvc-files", &[]),
    ] {
        let taken = HashSet::from([name.to_owned()]);
        let report = discover(&catalogue(), &services, section, &taken);
        assert_eq!(names(&report), left, "{name} is a listed source");
    }
    fs::write(root.join("b.conf"), "log_dir = /x\nlog_dir = /y\n").unwrap();
    let report = discover(&catalogue(), &services, &listed(), &HashSet::new());
    assert_eq!(names(&report), vec!["testsvc-a-main", "testsvc-b-main"]);
    assert_eq!(paths(&report.found[1]), vec!["/y/*.log"]);
}

#[test]
fn a_service_is_read_where_all_are_or_a_profile_names_it_unless_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("installed"), "-\n").unwrap();
    fs::write(root.join("default.conf"), "log_dir = /x\n").unwrap();
    let services: Vec<Arc<dyn Service>> = vec![Arc::new(DirService { root: root.into() })];

    let (none, all) = (
        section(ServiceSelection::None),
        section(ServiceSelection::All),
    );
    let without = |section: &DiscoverSection| DiscoverSection {
        left_out: ["testsvc".to_owned()].into(),
        ..section.clone()
    };
    let cases = [
        (without(&all), 0),
        (without(&listed()), 0),
        (none, 0),
        (all, 1),
        (listed(), 1),
    ];
    for (selection, expected) in cases {
        let report = discover(&catalogue(), &services, &selection, &HashSet::new());
        assert_eq!(report.found.len(), expected, "{selection:?}");
    }
}

/// `DirService` at `root`, rescanned every 50 ms, read into `fixture`'s file sink.
fn discovering(root: &Path) -> ServicesSource {
    let services: Vec<Arc<dyn Service>> = vec![Arc::new(DirService {
        root: root.to_owned(),
    })];
    let build: BuildSource = Arc::new(|section: &SourceSection| match section {
        SourceSection::File(file) => {
            let source: Arc<dyn Source> =
                Arc::new(FileTailSource::new(file.to_tail_config(&host(), &agent())));
            Ok(source)
        }
        _ => Err("not in this test".into()),
    });
    ServicesSource::new(
        services,
        listed(),
        Duration::from_millis(50),
        build,
        HashSet::new(),
    )
}

fn run(fixture: &Fixture, discovered: ServicesSource) -> crate::common::Running {
    run_all(fixture, vec![Arc::new(discovered)])
}

fn run_all(fixture: &Fixture, sources: Vec<Arc<dyn Source>>) -> crate::common::Running {
    let sink = FileSink::new(NdjsonFile::new(
        fixture.out(),
        Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        },
    ));
    fixture.start_sources(sources, Arc::new(sink), pipeline_config())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rescan_restarts_a_service_whose_logs_changed_and_stops_one_that_went() {
    let fixture = Fixture::new();
    let root = fixture.dir.path().join("svc");
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir_all(&one).unwrap();
    fs::create_dir_all(&two).unwrap();
    let conf = |dirs: &[&Path]| -> String {
        use std::fmt::Write as _;
        dirs.iter().fold(String::new(), |mut text, dir| {
            let _ = writeln!(text, "log_dir = {}", dir.display());
            text
        })
    };
    fs::write(root.join("default.conf"), conf(&[&one])).unwrap();
    fs::write(root.join("installed"), "-\n").unwrap();
    append(&one.join("app.log"), &["first".into()]);
    let other = FileTailSource::new(fixture.tail_config("*.log"));
    let running = run_all(
        &fixture,
        vec![Arc::new(discovering(&root)), Arc::new(other)],
    );
    assert!(eventually(Duration::from_secs(10), || fixture.delivered() == ["first"]).await);
    // A restart takes its cursor from memory, which has it only after the file does. Commits go
    // one at a time, so another source's later one shows the first line's (offset 6) is there.
    assert!(eventually(WAIT, || fixture.stored_offsets().contains(&6)).await);
    append(&fixture.log("other.log"), &["other-line".into()]);
    assert!(eventually(WAIT, || fixture.stored_offsets().contains(&11)).await);

    fs::write(root.join("default.conf"), conf(&[&one, &two])).unwrap();
    append(&two.join("app.log"), &["second".into()]);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 3).await);

    fs::write(root.join("installed"), "").unwrap();
    looked(&root).await;
    append(&one.join("app.log"), &["after it went".into()]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["first", "other-line", "second"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_restarted_with_lines_in_the_batch_sends_each_of_them_once() {
    let fixture = Fixture::new();
    let root = fixture.dir.path().join("svc");
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir_all(&one).unwrap();
    fs::create_dir_all(&two).unwrap();
    let conf = format!("log_dir = {}\n", one.display());
    fs::write(root.join("default.conf"), &conf).unwrap();
    fs::write(root.join("installed"), "-\n").unwrap();
    append(&one.join("app.log"), &["first".into()]);
    let stats = Arc::new(PipelineStats::default());
    // The batch stays open until the stop, so the restart happens around it.
    let config = PipelineConfig {
        max_wait: Duration::from_mins(10),
        ..pipeline_config()
    };
    let sink = FileSink::new(fixture.out_file());
    let running = fixture.start_counting(
        vec![Arc::new(discovering(&root))],
        Arc::new(sink),
        config,
        Arc::clone(&stats),
    );
    let read = |lines: u64| {
        let source = stats.sources.find("testsvc-main");
        source.is_some_and(|s| s.snapshot("testsvc-main").read >= lines)
    };
    assert!(eventually(WAIT, || read(1)).await);

    append(&two.join("app.log"), &["second".into()]);
    let both = format!("{conf}log_dir = {}\n", two.display());
    fs::write(root.join("default.conf"), both).unwrap();
    // `first` again and `second`.
    assert!(eventually(WAIT, || read(3)).await);
    running.stop().await;
    let mut delivered = fixture.delivered();
    delivered.sort();
    assert_eq!(delivered, ["first", "second"]);
}

/// A child that runs until shutdown, or fails at once when its log is named `fails`.
struct Child(String);

impl Source for Child {
    fn name(&self) -> &str {
        &self.0
    }

    fn owns(&self, _stream: &StreamId) -> bool {
        false
    }

    fn spawn(&self, ctx: SourceCtx) -> tokio::task::JoinHandle<Result<(), SourceError>> {
        let name = self.0.clone();
        tokio::spawn(async move {
            if name.ends_with("fails") {
                return Err(SourceError {
                    source_name: name,
                    message: "journalctl ended".into(),
                });
            }
            ctx.registry.source(&name).note_read();
            ctx.shutdown.cancelled().await;
            ctx.registry.source(&name).note_dropped();
            Ok(())
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_that_fails_is_noted_at_once_and_starts_again_while_the_others_read_on() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("installed"), "a\nb\nc\n").unwrap();
    fs::write(root.join("a.conf"), "log_dir = /x\npart = reads\n").unwrap();
    fs::write(root.join("c.conf"), "log_dir = /z\npart = configured\n").unwrap();
    fs::write(
        root.join("b.conf"),
        "log_dir = /y\npart = fails\nrefused = /x/e.log not read\n",
    )
    .unwrap();
    let services: Vec<Arc<dyn Service>> = vec![Arc::new(DirService { root: root.into() })];
    let made = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&made);
    let build: BuildSource = Arc::new(move |section: &SourceSection| {
        counter.fetch_add(1, Ordering::Relaxed);
        let child: Arc<dyn Source> = Arc::new(Child(section.name().to_owned()));
        Ok(child)
    });
    let registry = Arc::new(SourceRegistry::default());
    let count = |name: &str| {
        let stats = registry.find(name);
        stats.map(|stats| stats.snapshot(name))
    };
    let start = |rescan: Duration| {
        let source = ServicesSource::new(
            services.clone(),
            listed(),
            rescan,
            Arc::clone(&build),
            HashSet::from(["testsvc-c-configured".to_owned()]),
        );
        let (out, _receiver) = tokio::sync::mpsc::channel(1);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let task = source.spawn(SourceCtx {
            cursors: Cursors::new(),
            stored: StoredCursors::default(),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::clone(&registry),
        });
        (task, shutdown)
    };

    // The rescan is longer than the test waits, so only the failure itself can be what is noted.
    let (task, shutdown) = start(WAIT * 10);
    let noted = || {
        count("testsvc-b-fails").is_some_and(|s| s.errors > 0)
            && count("testsvc-a-reads").is_some_and(|s| s.read > 0)
    };
    assert!(eventually(WAIT, noted).await);
    let reads = count("testsvc-a-reads").unwrap();
    assert_eq!((reads.read, reads.dropped), (1, 0), "still running");
    assert_eq!(
        count("discover").and_then(|s| s.last_error).as_deref(),
        Some("testsvc-b: /x/e.log not read"),
        "a log not read is said by the running agent"
    );
    shutdown.cancel();
    let ended = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert!(ended.is_ok(), "{ended:?}");

    let before = count("testsvc-b-fails").unwrap().errors;
    let (task, shutdown) = start(WAIT * 10);
    let again = || count("testsvc-b-fails").is_some_and(|s| s.errors >= before + 3);
    assert!(eventually(WAIT, again).await, "it starts again by itself");
    assert!(!task.is_finished());
    let reads = count("testsvc-a-reads").unwrap();
    assert_eq!(reads.read, 2, "one record a start, and one start each time");
    assert_eq!(
        made.load(Ordering::Relaxed),
        4,
        "a restart looks for nothing again"
    );
    shutdown.cancel();
    let ended = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert!(ended.is_ok(), "{ended:?}");
    assert!(
        count("testsvc-c-configured").is_none(),
        "a source the config names is not run twice"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_look_that_finds_out_nothing_leaves_the_services_found_running() {
    let fixture = Fixture::new();
    let root = fixture.dir.path().join("svc");
    let logs = root.join("logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(
        root.join("default.conf"),
        format!("log_dir = {}\n", logs.display()),
    )
    .unwrap();
    fs::write(root.join("installed"), "-\n").unwrap();
    append(&logs.join("app.log"), &["before".into()]);
    let running = run(&fixture, discovering(&root));
    assert!(eventually(WAIT, || fixture.delivered() == ["before"]).await);

    let mut wanted = vec!["before".to_owned()];
    let config = fs::read(root.join("default.conf")).unwrap();
    fs::write(root.join("default.conf"), "log").unwrap();
    for (from, to) in [
        // Its config is half written.
        ("installed", "nothing"),
        ("installed", "panic"),
        ("installed", "unsure"),
        // Its config is gone, and nothing says that the service is.
        ("default.conf", "moved.conf"),
    ] {
        if from == "installed" {
            fs::copy(root.join(from), root.join(to)).unwrap();
        } else {
            fs::rename(root.join(from), root.join(to)).unwrap();
        }
        looked(&root).await;
        wanted.push(format!("beside {to}"));
        append(&logs.join("app.log"), &wanted[wanted.len() - 1..]);
        assert!(
            eventually(WAIT, || fixture.delivered() == wanted).await,
            "{to}"
        );
        if from == "installed" {
            fs::remove_file(root.join(to)).unwrap();
            fs::write(root.join("default.conf"), &config).unwrap();
        }
    }
    fs::write(root.join("default.conf"), "unsafe = open to all\n").unwrap();
    looked(&root).await;
    append(&logs.join("app.log"), &["planted".into()]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), wanted);
}

/// Copy `web` can't be told, and its name opens that of `web-old`, which is gone. With the second
/// part their sources share a name, so the first is numbered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_is_gone_stops_beside_one_whose_name_opens_its_own_and_reads_on() {
    for (part, is_there) in [("", true), ("part = old-main\n", true), ("", false)] {
        one_copy_gone(part, is_there).await;
    }
}

async fn one_copy_gone(part: &str, is_there: bool) {
    let fixture = Fixture::new();
    let (root, running) = web_and_web_old(&fixture, part).await;

    if is_there {
        fs::write(root.join("web.conf"), "log").unwrap();
    } else {
        fs::remove_file(root.join("web.conf")).unwrap();
    }
    // Renamed into place, as a look at an empty list would find `web` gone too.
    fs::write(root.join("installed.new"), "web\n").unwrap();
    fs::rename(root.join("installed.new"), root.join("installed")).unwrap();
    looked(&root).await;
    append(&root.join("web-old/app.log"), &["gone".into()]);
    append(&root.join("web/app.log"), &["reads on".into()]);
    assert!(eventually(WAIT, || fixture.delivered().len() > 2).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.stop().await;
    assert_eq!(fixture.delivered()[2..], ["reads on"], "{part} {is_there}");
}

/// The sources share a name, which `web-old` has and `web` would get with `web-old` out of the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_cannot_be_told_keeps_its_name_from_another() {
    let fixture = Fixture::new();
    let (root, running) = web_and_web_old(&fixture, "part = old-main\n").await;
    fs::write(root.join("web-old.conf"), "log").unwrap();
    looked(&root).await;
    append(&root.join("web-old/app.log"), &["old reads on".into()]);
    append(&root.join("web/app.log"), &["web reads on".into()]);
    assert!(eventually(WAIT, || fixture.delivered().len() > 3).await);
    running.stop().await;
    let mut after = fixture.delivered().split_off(2);
    after.sort();
    assert_eq!(after, ["old reads on", "web reads on"]);
}

/// `web-old` goes and `web` reads its log from then on, under the source that runs and after a
/// restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_another_copy_takes_over_is_read_for_as_long_as_that_one_may_be_there() {
    let fixture = Fixture::new();
    let (root, running) = web_and_web_old(&fixture, "").await;
    // No look sees one change without the other.
    fs::write(root.join("unsure"), "").unwrap();
    looked(&root).await;
    let old = fs::read(root.join("web-old.conf")).unwrap();
    fs::write(root.join("web.conf"), &old).unwrap();
    fs::write(root.join("installed"), "web\n").unwrap();
    fs::remove_file(root.join("unsure")).unwrap();
    looked(&root).await;
    fs::write(root.join("web.conf"), "log").unwrap();
    looked(&root).await;
    append(&root.join("web-old/app.log"), &["reads on".into()]);
    assert!(eventually(WAIT, || fixture.delivered().len() > 2).await);
    running.stop().await;
    fs::write(root.join("web.conf"), &old).unwrap();
    append(
        &root.join("web-old/app.log"),
        &["written while stopped".into()],
    );
    let running = run(&fixture, discovering(&root));
    assert!(eventually(WAIT, || fixture.delivered().len() > 3).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered()[2..],
        ["reads on", "written while stopped"]
    );
}

/// Copies `web` and `web-old` once both are read, the first with `part` in its config.
async fn web_and_web_old(fixture: &Fixture, part: &str) -> (PathBuf, crate::common::Running) {
    let root = fixture.dir.path().join("svc");
    for copy in ["web", "web-old"] {
        let logs = root.join(copy);
        fs::create_dir_all(&logs).unwrap();
        let part = if copy == "web" { part } else { "" };
        let config = format!("log_dir = {}\n{part}", logs.display());
        fs::write(root.join(format!("{copy}.conf")), config).unwrap();
        append(&logs.join("app.log"), &[format!("{copy} before")]);
    }
    fs::write(root.join("installed"), "web\nweb-old\n").unwrap();
    let running = run(fixture, discovering(&root));
    assert!(eventually(WAIT, || fixture.delivered().len() == 2).await);
    (root, running)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_installed_after_start_is_read_from_the_next_rescan() {
    let fixture = Fixture::new();
    let root = fixture.dir.path().join("svc");
    fs::create_dir_all(root.join("logs")).unwrap();
    let discovered = discovering(&root);
    // A child of any source type keeps its cursors, and another source's do not come with it.
    for (stream, owned) in [
        ("file:testsvc-app:fp-1", true),
        ("windows_event_log:testsvc-admin:AD FS/Admin", true),
        ("journald:testsvc-unit", true),
        ("discover:names", true),
        ("file:other-app:fp-1", false),
        ("file:testsvcx-app:fp-1", false),
        ("testsvc-app", false),
    ] {
        assert_eq!(
            discovered.owns(&agent_core::cursor::StreamId(stream.into())),
            owned,
            "{stream}"
        );
    }
    let running = run(&fixture, discovered);

    tokio::time::sleep(Duration::from_millis(200)).await;
    append(
        &root.join("logs").join("app.log"),
        &["installed later".into()],
    );
    fs::write(
        root.join("default.conf"),
        format!("log_dir = {}\n", root.join("logs").display()),
    )
    .unwrap();
    fs::write(root.join("installed"), "-\n").unwrap();

    assert!(eventually(Duration::from_secs(10), || !fixture.delivered().is_empty()).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["installed later"]);
}

/// The real file system, as a site definition's probes read it.
#[cfg(unix)]
struct Disk;

#[cfg(unix)]
impl agent_core::catalogue::Probe for Disk {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_text(&self, path: &Path) -> Result<String, agent_core::catalogue::Unread> {
        fs::read_to_string(path).map_err(|e| agent_core::catalogue::Unread::Failed(e.to_string()))
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let names = fs::read_dir(path).map_err(|e| e.to_string())?;
        Ok(names
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect())
    }

    fn trust_folder(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }

    fn var(&self, _name: &str) -> Option<String> {
        None
    }
}

/// A site definition of `id`, installed while `<root>/marker` exists, reading `<root>/logs`.
#[cfg(unix)]
fn site(root: &Path, id: &str) -> String {
    format!(
        "id: {id}\nname: Site {id}\nos: linux\ninstalled:\n  - file: '{}'\nlogs:\n  - part: app\n    file: '{}/*.log'\n",
        root.join("marker").display(),
        root.join("logs").display()
    )
}

#[cfg(unix)]
#[test]
fn a_site_definition_beside_the_config_or_listed_is_read_and_replaces_a_built_in() {
    use agent_core::catalogue::{Handler, Handlers, Origin, Probe};
    use agent_core::config::AgentConfig;
    use agent_core::discover::{Installed, Logs};

    /// Stands in for the Linux handlers, which this test does not select.
    struct Unselected;

    impl Handler for Unselected {
        fn logs_from(
            &self,
            _probe: &dyn Probe,
            _installed: &Installed,
            _config: &Path,
        ) -> Result<Logs, Missing> {
            Err(Missing::sure("not selected"))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("services.d")).unwrap();
    fs::create_dir_all(root.join("extra")).unwrap();
    fs::write(root.join("services.d/nginx.yaml"), site(root, "nginx")).unwrap();
    fs::write(root.join("services.d/notes.txt"), "not a definition").unwrap();
    let acme = site(root, "acme-billing") + "    dataset: acme.billing\n";
    let again = format!(
        "  - part: again\n    file: '{}/*.log'\n",
        root.join("logs").display()
    );
    fs::write(root.join("extra/acme.yaml"), acme + &again).unwrap();
    fs::write(root.join("marker"), "").unwrap();
    let config = format!(
        "sink: {{ type: file, path: '{}' }}\nsources: [{{ type: file, name: a, paths: ['/x/*.log'] }}]\n\
         profiles: [acme-billing, nginx]\ndiscover: {{ definitions: ['{}/*.yaml'] }}\n",
        root.join("out.ndjson").display(),
        root.join("extra").display()
    );
    fs::write(root.join("agent.yaml"), &config).unwrap();
    let loaded = AgentConfig::load(&root.join("agent.yaml")).unwrap();
    let catalogue = &loaded.catalogue;
    let nginx = catalogue.entry("nginx").unwrap();
    let file = root.join("services.d/nginx.yaml");
    assert_eq!(nginx.origin, Origin::Site(file.clone()));
    assert_eq!(
        nginx.replaces,
        Some(Origin::BuiltIn("catalogue/linux/nginx.yaml"))
    );
    let reads = |more: &str| {
        let config = format!("{more}\n{config}");
        fs::write(root.join("agent.yaml"), config).unwrap();
        AgentConfig::load(&root.join("agent.yaml"))
    };
    #[cfg(target_os = "linux")]
    {
        assert_eq!(loaded.collection.idle("linux", &[], catalogue), [""; 0]);
        assert!(loaded.discover.selects("acme-billing") && loaded.discover.selects("nginx"));
        // A definition of its own goes by its id, and the one of a service by its overlay too.
        let left = reads("leave_out: [web, acme-billing]").unwrap().discover;
        assert!(!left.selects("acme-billing") && !left.selects("nginx"));
        // Services the agent has on Windows alone, defined here by the site.
        for id in ["iis", "hyper-v"] {
            fs::write(root.join(format!("extra/{id}.yaml")), site(root, id)).unwrap();
        }
        let config = config.replace("[acme-billing, nginx]", "[web, hypervisor]");
        let named = |more: &str| {
            fs::write(root.join("agent.yaml"), format!("{more}\n{config}")).unwrap();
            AgentConfig::load(&root.join("agent.yaml")).unwrap()
        };
        let on = named("");
        assert!(on.discover.selects("iis") && on.discover.selects("hyper-v"));
        assert_eq!(on.collection.idle("linux", &[], &on.catalogue), [""; 0]);
        let left = named("leave_out: [web]").discover;
        assert!(!left.selects("iis") && left.selects("hyper-v"));
        for id in ["iis", "hyper-v"] {
            fs::remove_file(root.join(format!("extra/{id}.yaml"))).unwrap();
        }
    }
    let why = reads("leave_out: [acme]").unwrap_err().to_string();
    assert!(why.contains("leave_out[0]: `acme` is no level"), "{why}");
    fs::write(root.join("agent.yaml"), &config).unwrap();
    // A kept copy elsewhere, read in the config's place, still takes the config's services.d.
    fs::create_dir_all(root.join("state")).unwrap();
    fs::copy(root.join("agent.yaml"), root.join("state/kept.yaml")).unwrap();
    let kept = AgentConfig::load_as(&root.join("state/kept.yaml"), &root.join("agent.yaml"));
    assert_eq!(
        kept.unwrap().catalogue.entry("nginx").unwrap().origin,
        Origin::Site(file.clone())
    );

    let probe: Arc<dyn Probe> = Arc::new(Disk);
    let handlers: Handlers = ["bind", "postgresql"]
        .into_iter()
        .map(|name| (name, Arc::new(Unselected) as Arc<dyn Handler>))
        .collect();
    let services = catalogue.services("linux", &probe, &handlers).unwrap();
    let report = discover(catalogue, &services, &loaded.discover, &HashSet::new());
    // `profiles` turns on definitions for the host's own OS, and these are for Linux.
    if cfg!(not(target_os = "linux")) {
        assert!(report.found.is_empty() && report.defined.is_empty());
        return;
    }
    let mut found: Vec<(&str, Option<&str>)> = (report.found.iter())
        .map(|one| match &one.section {
            SourceSection::File(file) => (file.name.as_str(), file.dataset.as_deref()),
            other => (other.name(), None),
        })
        .collect();
    found.sort_unstable();
    let want = [
        ("acme-billing-app", Some("acme.billing")),
        ("nginx-app", Some("custom.file")),
    ];
    assert_eq!(found, want);
    let twice = "acme-billing: its again log is not read twice: acme-billing-app reads it";
    assert!(
        report.skipped.iter().any(|why| why == twice),
        "{:?}",
        report.skipped
    );
    assert_eq!(
        report.defined,
        [
            format!(
                "nginx: defined by {}, in place of the one built in from catalogue/linux/nginx.yaml",
                file.display()
            ),
            format!(
                "acme-billing: defined by {}",
                root.join("extra/acme.yaml").display()
            ),
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_site_definition_that_fails_a_check_stops_the_load_naming_the_file_and_the_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join("agent.yaml");
    let defs = root.join("services.d");
    fs::create_dir_all(&defs).unwrap();
    fs::create_dir_all(root.join("more")).unwrap();
    fs::write(root.join("more/nginx.yaml"), site(root, "nginx")).unwrap();
    let (cfg, more) = (config.display(), root.join("more"));
    let listed = |pattern: &str| vec![pattern.to_owned()];
    // (file written to services.d, its text, discover.definitions, the whole error)
    let cases: [(&str, String, Vec<String>, String); 11] = [
        (
            "a.yaml",
            "id: a\n".to_owned(),
            Vec::new(),
            format!(
                "{}: missing field `name` at line 1, column 1",
                defs.join("a.yaml").display()
            ),
        ),
        (
            "b.yaml",
            String::new(),
            listed("relative/*.yaml"),
            format!(
                "{cfg}: discover.definitions[0]: `relative/*.yaml` is relative: nothing resolves a path against the working directory"
            ),
        ),
        (
            "b.yaml",
            String::new(),
            listed("/no/such/def.yaml"),
            format!("{cfg}: discover.definitions[0]: /no/such/def.yaml does not exist"),
        ),
        (
            "c.yaml",
            site(root, "nginx"),
            listed(&format!("{}/*.yaml", more.display())),
            format!(
                "{}: id: `nginx` is defined in {} too",
                more.join("nginx.yaml").display(),
                defs.join("c.yaml").display()
            ),
        ),
        (
            "d.yaml",
            site(root, "d") + "  - { part: app, file: /x/b.log, dataset: acme.b }\n",
            Vec::new(),
            format!(
                "{}: logs[1].dataset: part `app` has two datasets: name each its own",
                defs.join("d.yaml").display()
            ),
        ),
        (
            "d.yaml",
            site(root, "d")
                + "    dataset: custom.file\n  - { part: app, file: /x/b.log }\n  - { part: app, file: /x/c.log, dataset: acme.c }\n",
            Vec::new(),
            format!(
                "{}: logs[2].dataset: part `app` has two datasets: name each its own",
                defs.join("d.yaml").display()
            ),
        ),
        (
            "d.yaml",
            "id: d\nname: D\nos: windows\ninstalled:\n  - service: d\nlogs:\n  - { part: ev, eventlog: { channel: Acme/Admin }, dataset: acme.ev }\n".to_owned(),
            Vec::new(),
            format!(
                "{}: logs[0].dataset: an Event Log record has its channel's own name",
                defs.join("d.yaml").display()
            ),
        ),
        (
            "d.yaml",
            site(root, "d") + "    dataset: hyperi.d\n",
            Vec::new(),
            format!(
                "{}: logs[0].dataset: `hyperi.d` starts with `hyperi.`, which the agent keeps for its own records",
                defs.join("d.yaml").display()
            ),
        ),
        (
            "web.yaml",
            site(root, "web"),
            Vec::new(),
            format!(
                "{}: id: `web` is a level or an overlay in `profiles`",
                defs.join("web.yaml").display()
            ),
        ),
        (
            "high.yaml",
            site(root, "high"),
            Vec::new(),
            format!(
                "{}: id: `high` is a level or an overlay in `profiles`",
                defs.join("high.yaml").display()
            ),
        ),
        (
            "open.yaml",
            site(root, "open"),
            Vec::new(),
            // macOS names the resolved path and also refuses group write, so only the start is fixed.
            format!(
                "{}: Incorrect permissions: ",
                defs.join("open.yaml").display()
            ),
        ),
    ];
    for (name, text, definitions, want) in cases {
        for stale in fs::read_dir(&defs).unwrap() {
            fs::remove_file(stale.unwrap().path()).unwrap();
        }
        if !text.is_empty() {
            fs::write(defs.join(name), text).unwrap();
        }
        if name == "open.yaml" {
            fs::set_permissions(defs.join(name), fs::Permissions::from_mode(0o666)).unwrap();
        }
        let why = Catalogue::load(&config, &definitions)
            .unwrap_err()
            .to_string();
        if name == "open.yaml" {
            assert!(why.starts_with(&want) && why.contains("o=rw"), "{why}");
        } else {
            assert_eq!(why, want, "{name}");
        }
    }
}

#[cfg(unix)]
#[test]
fn the_catalogue_of_a_config_is_read_without_the_rest_of_it() {
    use agent_core::catalogue::Origin;
    use agent_core::config::AgentConfig;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("extra")).unwrap();
    fs::write(root.join("extra/acme.yaml"), site(root, "acme-billing")).unwrap();
    let config = root.join("agent.yaml");
    let text = format!(
        "discover: {{ definitions: ['{}/*.yaml'] }}\npipeline: {{ max_events: 0 }}\n",
        root.join("extra").display()
    );
    fs::write(&config, text).unwrap();

    let refused = AgentConfig::load(&config).unwrap_err().to_string();
    assert!(refused.contains("sink"), "{refused}");
    let catalogue = Catalogue::from_config(&config).unwrap();
    let acme = catalogue.entry("acme-billing").unwrap();
    assert_eq!(acme.origin, Origin::Site(root.join("extra/acme.yaml")));
}
