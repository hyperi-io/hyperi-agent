// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/checks_source.rs
// Purpose:   The periodic checks through a real pipeline, over a host and a clock the test sets
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The periodic checks through a real pipeline, over a host and a clock the test sets.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use agent_core::catalogue::Catalogue;
use agent_core::checks::facts::{Fact, FactRequest, Found, Kind, Method, Target, TargetId};
use agent_core::checks::source::{ChecksSource, Settings};
use agent_core::checks::state::stamp;
use agent_core::config::ConfigError;
use agent_core::config::{ChecksSection, CollectionSection, SourceSection, TlsChecksSection};
use agent_core::cursor::{CursorStore, Cursors};
use agent_core::discover::{Service, escape_glob};
use agent_core::platform::{BuildError, DefaultPaths, Detected, HostFacts, Platform};
use agent_core::record::{AgentInfo, Host, Record};
use agent_core::rules::NoiseFilter;
use agent_core::secret::{Distrust, Untrusted};
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use agent_core::source::{Envelope, Source, SourceCtx};
use agent_core::source_stats::SourceRegistry;
use serde_json::{Value, json};
use time::{Duration as Span, OffsetDateTime};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::checks::{record_problems, schema};
use crate::checks_service::FoundService;
use crate::common::{Fixture, Running, WAIT, agent, eventually, host, pipeline_config};

/// A host whose facts are those the clock was last read with, so no scan sees half a change.
#[derive(Default)]
struct FakeHost {
    facts: Mutex<Vec<Fact>>,
    asked: AtomicUsize,
    /// The file an account that is not an administrator can change.
    open: Mutex<Option<&'static str>>,
    /// Whether an nginx runs that discovery can't place.
    runs: AtomicBool,
    /// The read that hangs, and how many threads it holds.
    stuck: (Mutex<(Option<&'static str>, usize)>, Condvar),
}

impl FakeHost {
    fn set_stuck(&self, read: Option<&'static str>) {
        self.stuck.0.lock().unwrap().0 = read;
        self.stuck.1.notify_all();
    }

    fn held(&self) -> usize {
        self.stuck.0.lock().unwrap().1
    }

    fn hang_at(&self, read: &str) {
        let (stuck, freed) = &self.stuck;
        let mut now = stuck.lock().unwrap();
        now.1 += 1;
        now = freed.wait_while(now, |now| now.0 == Some(read)).unwrap();
        now.1 -= 1;
    }
}

impl Platform for FakeHost {
    fn host(&self) -> HostFacts {
        unimplemented!("the checks take the host they are given")
    }

    fn paths(&self) -> DefaultPaths {
        unimplemented!("the checks take the paths they are given")
    }

    fn detect_sources(&self, _: &HostFacts, _: &CollectionSection) -> Vec<Detected> {
        Vec::new()
    }

    fn build_source(
        &self,
        _: &SourceSection,
        _: &Host,
        _: &AgentInfo,
        _: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        unimplemented!("the checks are no config's source")
    }

    fn device_name(&self, name: &str) -> String {
        self.hang_at("setup");
        name.to_owned()
    }

    fn check_facts(&self, request: &FactRequest<'_>) -> Vec<Fact> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.hang_at("settings");
        let facts = self.facts.lock().unwrap();
        let is_asked = |fact: &&Fact| match request {
            FactRequest::Tls { .. } => fact.check.starts_with("tls."),
            FactRequest::Site(checks) => checks.iter().any(|check| check.id == fact.check),
        };
        facts.iter().filter(is_asked).cloned().collect()
    }

    fn services(&self, _: &Catalogue) -> Result<Vec<Arc<dyn Service>>, ConfigError> {
        Ok(vec![Arc::new(FoundService("nginx", vec![]))])
    }

    fn is_running(&self, names: &[String], _: &[String]) -> bool {
        self.runs.load(Ordering::SeqCst) && names.contains(&"nginx".to_owned())
    }

    fn check_admin_only(&self, path: &Path) -> Result<(), Untrusted> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match *self.open.lock().unwrap() {
            Some(name) if path.ends_with(name) => Err(Untrusted {
                why: Distrust::Writable,
                detail: format!("{name}: others may change it"),
            }),
            _ => Ok(()),
        }
    }
}

/// Keeps what the checks send while it is not shut, and takes everything else.
#[derive(Default)]
struct Taker {
    is_shut: AtomicBool,
    refused: AtomicUsize,
    taken: Mutex<Vec<Record>>,
}

impl Sink for Taker {
    fn deliver<'a>(&'a self, batch: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
        let checks: Vec<Record> = (batch.iter())
            .filter(|record| &*record.stamp.source.name == "checks")
            .cloned()
            .collect();
        let answer = if !checks.is_empty() && self.is_shut.load(Ordering::SeqCst) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            Delivery::Retry {
                after: None,
                reason: "shut".into(),
            }
        } else {
            self.taken.lock().unwrap().extend(checks);
            Delivery::Delivered
        };
        Box::pin(async move { answer })
    }
}

/// A record's control, reason and status code.
type Told = (String, String, String);

/// The same as a test writes it.
type Row<'a> = (&'a str, &'a str, &'a str);

fn told(rows: &[Row]) -> Vec<Told> {
    let row =
        |&(control, reason, code): &Row| (control.to_owned(), reason.to_owned(), code.to_owned());
    rows.iter().map(row).collect()
}

struct Rig {
    config: std::path::PathBuf,
    catalogue: Catalogue,
    left_out: BTreeSet<String>,
    fixture: Fixture,
    host: Arc<FakeHost>,
    sink: Arc<Taker>,
    /// The time, and what the host's settings are at it.
    world: Arc<Mutex<(OffsetDateTime, Vec<Fact>)>>,
}

/// 2026-12-28 02:00:00 UTC, and `after` that.
fn at(after: Span) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_798_423_200).unwrap() + after
}

impl Rig {
    fn new(facts: Vec<Fact>) -> Self {
        Self {
            config: "/etc/hyperi-agent/agent.yaml".into(),
            catalogue: Catalogue::default(),
            left_out: BTreeSet::new(),
            fixture: Fixture::new(),
            host: Arc::default(),
            sink: Arc::default(),
            world: Arc::new(Mutex::new((at(Span::ZERO), facts))),
        }
    }

    fn set(&self, after: Span, facts: Vec<Fact>) {
        *self.world.lock().unwrap() = (at(after), facts);
    }

    fn source(&self, boot: &str, section: ChecksSection) -> ChecksSource {
        let settings = Settings {
            section,
            config: Some(self.config.clone()),
            program: Some("/usr/bin/hyperi-agent".into()),
            boot: boot.into(),
            checker_hash: Some("a".repeat(64)),
            catalogue: self.catalogue.clone(),
            left_out: self.left_out.clone(),
            ..Settings::default()
        };
        let (world, fake) = (Arc::clone(&self.world), Arc::clone(&self.host));
        let looks = AtomicI64::new(0);
        // Each look is a little later, as each scan has an id by its own time.
        let clock = move || {
            let (now, facts) = world.lock().unwrap().clone();
            *fake.facts.lock().unwrap() = facts;
            now + Span::nanoseconds(looks.fetch_add(1, Ordering::SeqCst))
        };
        ChecksSource::new(settings, Arc::clone(&self.host) as _, host(), agent())
            .every(Duration::ZERO)
            .clocked(Arc::new(clock))
    }

    fn start(&self, boot: &str, section: ChecksSection) -> Running {
        let source = Arc::new(self.source(boot, section));
        let sink = Arc::clone(&self.sink) as Arc<dyn Sink>;
        (self.fixture).start_sources(vec![source], sink, pipeline_config())
    }

    /// Runs the checks until a shut sink refuses their records, then ends them as a crash does.
    async fn run_shut(&self, boot: &str, section: ChecksSection) {
        let refused = || self.sink.refused.load(Ordering::SeqCst);
        let before = refused();
        self.sink.is_shut.store(true, Ordering::SeqCst);
        let running = self.start(boot, section);
        assert!(
            eventually(WAIT, || refused() > before).await,
            "nothing was sent"
        );
        running.kill().await;
        self.sink.is_shut.store(false, Ordering::SeqCst);
    }

    /// What the first scan at the time the clock has now sent, up to the summary `last`.
    async fn scan_to(&self, last: &str) -> Vec<Told> {
        let at = stamp(self.world.lock().unwrap().0);
        let ends = |r: &Record| r.event["time"] == *at && r.event["compliance"]["control"] == last;
        let has_ended = || self.sink.taken.lock().unwrap().iter().any(ends);
        assert!(eventually(WAIT, has_ended).await, "no {last} at {at}");
        let mut taken = std::mem::take(&mut *self.sink.taken.lock().unwrap());
        // A check has one record a target in each scan, the records after `last` included.
        let mut sent = HashSet::new();
        for Record { event, .. } in &taken {
            let one = [&event["report"]["scan_uid"], &event["finding_info"]["uid"]];
            assert!(
                sent.insert(one.map(Value::to_string)),
                "sent twice: {event}"
            );
        }
        let end = taken.iter().position(ends).unwrap();
        taken.truncate(end + 1);
        let schema = schema("record");
        (taken.iter().filter(|r| r.event["time"] == *at))
            .map(|Record { event, stamp, .. }| {
                assert_eq!(record_problems(event, &schema), Vec::<String>::new());
                assert_eq!(&*stamp.source.kind, "agent");
                let text = |path| event.pointer(path).unwrap().as_str().unwrap().to_owned();
                (
                    text("/compliance/control"),
                    text("/report/reason"),
                    text("/compliance/status_code"),
                )
            })
            .collect()
    }

    async fn scan(&self) -> Vec<Told> {
        self.scan_to("tls.summary").await
    }

    /// The checks' stored streams, each with its cursor.
    fn stored(&self) -> BTreeMap<String, Vec<u8>> {
        CursorStore::open(self.fixture.dir.path().join("state").join("cursors"))
            .unwrap()
            .load()
            .unwrap()
            .into_iter()
            .filter(|(stream, _)| stream.0.starts_with("checks:"))
            .map(|(stream, cursor)| (stream.0, cursor.0.to_vec()))
            .collect()
    }

    fn asked(&self) -> usize {
        self.host.asked.load(Ordering::SeqCst)
    }
}

/// A service's TLS versions.
fn versions(service: &str, values: &[&str]) -> Fact {
    let target = Target::new(
        TargetId::new(service).unwrap(),
        service.into(),
        Kind::Service,
    );
    let values = values.iter().map(|&value| value.to_owned()).collect();
    Fact::new(
        target,
        "tls.versions",
        Method::Config,
        Found::Values(values),
    )
}

fn good(service: &str) -> Fact {
    versions(service, &["TLSv1.3"])
}

fn tls_on(profile: impl Into<Value>) -> ChecksSection {
    ChecksSection {
        tls: TlsChecksSection {
            enabled: true,
            profile: profile.into(),
            live: false,
        },
        ..ChecksSection::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_that_runs_where_discovery_cant_place_it_is_told_of_unless_left_out() {
    for (left_out, wanted) in [(None, 5), (Some("apache"), 5), (Some("nginx"), 0)] {
        let mut rig = Rig::new(vec![good("postfix")]);
        rig.left_out = left_out.map(str::to_owned).into_iter().collect();
        rig.host.runs.store(true, Ordering::SeqCst);
        let running = rig.start("boot-1", tls_on("cnsa2-strict"));
        let told = rig.scan().await;
        let lost = told
            .iter()
            .filter(|(control, _, code)| code == "not_found" && control != "tls.summary");
        assert_eq!(lost.count(), wanted, "{told:?}");
        running.kill().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_check_is_told_at_start_and_daily_and_a_change_when_it_comes() {
    let rig = Rig::new(vec![good("nginx"), good("postfix")]);
    let running = rig.start("boot-1", tls_on("cnsa2-strict"));
    let start = [
        ("tls.versions", "start", "met"),
        ("tls.versions", "start", "met"),
        ("tls.summary", "start", "met"),
    ];
    assert_eq!(rig.scan().await, told(&start));

    let steps: [(i64, &[&str], &[Row]); 3] = [
        (1, &["TLSv1.3"], &[("tls.summary", "interval", "met")]),
        (
            2,
            &["TLSv1", "TLSv1.3"],
            &[
                ("tls.versions", "change", "not_allowed"),
                ("tls.summary", "interval", "fail"),
            ],
        ),
        (
            24,
            &["TLSv1.3"],
            &[
                ("tls.versions", "change", "met"),
                ("tls.versions", "daily", "met"),
                ("tls.summary", "interval", "met"),
            ],
        ),
    ];
    for (hour, nginx, want) in steps {
        rig.set(
            Span::hours(hour),
            vec![versions("nginx", nginx), good("postfix")],
        );
        assert_eq!(rig.scan().await, told(want), "hour {hour}");
    }
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_no_sink_took_go_again_after_a_restart_and_the_state_waits_for_them() {
    let rig = Rig::new(vec![good("nginx")]);
    rig.run_shut("boot-1", tls_on("cnsa2")).await;
    assert_eq!(rig.stored(), BTreeMap::new());

    let running = rig.start("boot-1", tls_on("cnsa2"));
    let start = [
        ("tls.versions", "start", "met"),
        ("tls.summary", "start", "met"),
    ];
    assert_eq!(rig.scan().await, told(&start));
    running.stop().await;
    let held = rig.stored();
    let streams: Vec<&str> = held.keys().map(String::as_str).collect();
    assert_eq!(streams, ["checks:tls", "checks:tls/nginx/tls.versions"]);

    rig.set(Span::hours(1), vec![versions("nginx", &["SSLv3"])]);
    rig.run_shut("boot-1", tls_on("cnsa2")).await;
    assert_eq!(rig.stored(), held);

    let running = rig.start("boot-1", tls_on("cnsa2"));
    let change = [
        ("tls.versions", "change", "not_allowed"),
        ("tls.summary", "interval", "fail"),
    ];
    assert_eq!(rig.scan().await, told(&change));
    running.stop().await;
    assert_ne!(rig.stored(), held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_goes_away_over_a_restart_or_with_its_set_is_told_once() {
    let rig = Rig::new(vec![good("nginx"), good("postfix")]);
    let running = rig.start("boot-1", tls_on("cnsa2"));
    assert_eq!(rig.scan().await.len(), 3);
    running.stop().await;

    rig.set(Span::minutes(5), vec![good("nginx")]);
    let running = rig.start("boot-2", tls_on("cnsa2"));
    let gone = [
        ("tls.versions", "start", "met"),
        ("tls.versions", "start", "removed"),
        ("tls.summary", "start", "met"),
    ];
    assert_eq!(rig.scan().await, told(&gone));
    rig.set(Span::minutes(10), vec![good("nginx")]);
    let quiet = [("tls.summary", "interval", "met")];
    assert_eq!(rig.scan().await, told(&quiet));
    running.stop().await;
    let postfix = "checks:tls/postfix/tls.versions";
    assert!(!rig.stored().contains_key(postfix));

    let asked = rig.asked();
    rig.set(Span::minutes(15), vec![good("nginx")]);
    let running = rig.start("boot-2", ChecksSection::default());
    let closed = [
        ("tls.versions", "change", "removed"),
        ("tls.summary", "interval", "none_apply"),
    ];
    assert_eq!(rig.scan().await, told(&closed));
    let is_closed = || rig.stored().into_keys().eq(["checks:tls".to_owned()]);
    assert!(eventually(WAIT, is_closed).await, "{:?}", rig.stored());
    running.stop().await;
    assert_eq!(rig.asked() - asked, 2, "more than the trust check ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_set_back_makes_the_state_count_as_none() {
    let rig = Rig::new(vec![good("nginx")]);
    let running = rig.start("boot-1", tls_on("cnsa2"));
    let first = rig.scan().await;
    rig.set(Span::hours(-1), vec![good("nginx")]);
    assert_eq!(rig.scan().await, first);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_that_cannot_run_sends_one_summary_and_leaves_the_state() {
    let dir = tempfile::tempdir().unwrap();
    let definition = include_str!("../../../../catalogue/linux/nginx.yaml");
    std::fs::write(dir.path().join("web.yaml"), definition).unwrap();
    let mut rig = Rig::new(vec![good("nginx")]);
    rig.config = dir.path().join("agent.yaml");
    let named = escape_glob(&dir.path().join("web.yaml").display().to_string());
    rig.catalogue = Catalogue::load(&rig.config, &[named]).unwrap();
    let running = rig.start("boot-1", tls_on("cnsa2"));
    assert_eq!(rig.scan().await.len(), 2);
    running.stop().await;
    let held = rig.stored();

    // The profile as a reload brings it, then each file another account can change.
    let broken = json!({ "schema": 1, "name": "site-web", "version": "1", "groups": "x99999" });
    let cases = [
        (tls_on(broken), None, "profile_error"),
        (tls_on("cnsa2"), Some("agent.yaml"), "untrusted"),
        (tls_on("cnsa2"), Some("hyperi-agent"), "untrusted"),
        (tls_on("cnsa2"), Some("web.yaml"), "untrusted"),
    ];
    for (minute, (section, open, code)) in (1i64..).zip(cases) {
        *rig.host.open.lock().unwrap() = open;
        rig.set(Span::minutes(minute), vec![versions("nginx", &["SSLv3"])]);
        let running = rig.start("boot-1", section);
        let refused = [("tls.summary", "interval", code)];
        assert_eq!(rig.scan().await, told(&refused), "{open:?}");
        running.stop().await;
        assert_eq!(rig.stored(), held, "{open:?}");
    }

    *rig.host.open.lock().unwrap() = None;
    rig.set(Span::minutes(9), vec![good("nginx")]);
    let ours = json!([{ "id": "tls.versions", "title": "Ours", "want": { "present": true } }]);
    let section = ChecksSection {
        site: ours,
        ..tls_on("cnsa2")
    };
    let running = rig.start("boot-1", section);
    let only_the_site = [
        ("tls.summary", "interval", "met"),
        ("site.summary", "start", "checks_error"),
    ];
    assert_eq!(rig.scan_to("site.summary").await, told(&only_the_site));
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sites_own_check_is_judged_beside_the_tls_checks() {
    let mut fact = good("ssh-root-login");
    fact.check = "site.ssh-root-login".into();
    fact.found = Found::Values(vec!["yes".into()]);
    let rig = Rig::new(vec![fact]);
    let section = ChecksSection {
        site: json!([{
            "id": "site.ssh-root-login",
            "title": "SSH root login",
            "read": { "setting": { "file": "/etc/ssh/sshd_config", "format": "words", "key": "PermitRootLogin" } },
            "want": { "one_of": "no" },
        }, {
            "id": "site.nginx-tokens",
            "title": "nginx version in replies",
            "read": { "setting": { "service": "nginx", "key": "server_tokens" } },
            "want": { "one_of": "off" },
        }, {
            "id": "site.agent",
            "title": "Agent version",
            "read": { "package": { "name": "hyperi-agent" } },
            "want": { "present": true },
        }]),
        ..ChecksSection::default()
    };
    let running = rig.start("boot-1", section);
    let want = [
        ("site.ssh-root-login", "start", "not_allowed"),
        // No nginx is installed, and the host has no answer on packages.
        ("site.nginx-tokens", "start", "not_found"),
        ("site.agent", "start", "error"),
        ("site.summary", "start", "fail"),
    ];
    assert_eq!(rig.scan_to("site.summary").await, told(&want));
    running.stop().await;
}

/// Frees the host's threads when a test ends, as its runtime waits for them after a panic too.
struct Freed<'a>(&'a FakeHost);

impl Drop for Freed<'_> {
    fn drop(&mut self) {
        self.0.set_stuck(None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_scan_that_hangs_is_told_at_every_interval_and_no_other_starts_until_it_ends() {
    for read in ["setup", "settings"] {
        let rig = Rig::new(vec![good("nginx")]);
        let registry = Arc::<SourceRegistry>::default();
        let start = || {
            let (out, sent) = tokio::sync::mpsc::channel(8);
            let shutdown = CancellationToken::new();
            let task = rig.source("boot-1", tls_on("cnsa2")).spawn(SourceCtx {
                cursors: Cursors::default(),
                stored: agent_core::cursor::StoredCursors::default(),
                out,
                shutdown: shutdown.clone(),
                start_no: 1,
                registry: Arc::clone(&registry),
            });
            (sent, shutdown, task)
        };
        let _freed = Freed(&rig.host);
        // The held thread keeps the paused clock from moving on its own.
        let next = async |sent: &mut tokio::sync::mpsc::Receiver<Envelope>| {
            let since = std::time::Instant::now();
            while sent.is_empty() {
                assert!(!sent.is_closed(), "{read}: the source ended");
                assert!(since.elapsed() < WAIT, "{read}: nothing was sent");
                tokio::task::yield_now().await;
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            sent.recv().await
        };
        // The clock moves once, to where the scan is due, as its limit runs while its thread starts.
        let hangs = async || {
            // The source sets its next scan by the clock as it first runs.
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(3_600)).await;
            let since = std::time::Instant::now();
            while rig.host.held() == 0 {
                assert!(since.elapsed() < WAIT, "{read}: no scan started");
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let told = |envelope: Option<Envelope>| {
            let event = envelope.unwrap().record.unwrap().event;
            let part = |path| event.pointer(path).unwrap().as_str().unwrap().to_owned();
            assert_eq!(part("/compliance/control"), "tls.summary", "{read}");
            assert_eq!(part("/compliance/status_code"), "error", "{read}");
            part("/message")
        };

        rig.host.set_stuck(Some(read));
        let (mut sent, shutdown, task) = start();
        hangs().await;
        let asked = rig.asked();
        tokio::time::advance(Duration::from_secs(50)).await;
        tokio::task::yield_now().await;
        assert!(sent.try_recv().is_err(), "{read}");
        tokio::time::advance(Duration::from_secs(11)).await;
        let why = told(sent.recv().await);
        assert!(why.ends_with("took over 60 seconds"), "{read}: {why}");

        // A reload stops this source and starts another.
        shutdown.cancel();
        task.await.unwrap().unwrap();
        let (mut sent, shutdown, task) = start();
        // A source checks its files as it is made, and nothing after that.
        let asked = asked + 2;
        let why = told(next(&mut sent).await);
        assert!(
            why.ends_with("an earlier scan has not ended"),
            "{read}: {why}"
        );
        // A host with nothing more to say would read as one that is not checked.
        for _ in 0..3 {
            let why = told(next(&mut sent).await);
            assert!(why.ends_with("has not ended"), "{read}: {why}");
        }
        assert_eq!((rig.host.held(), rig.asked()), (1, asked), "{read}");

        // The next one starts over, as the state never saw the one that hung.
        rig.host.set_stuck(None);
        let first = sent.recv().await.unwrap().record.unwrap().event;
        assert_eq!(first["report"]["reason"], "start", "{read}");
        assert_eq!(first["compliance"]["control"], "tls.versions", "{read}");

        rig.host.set_stuck(Some("settings"));
        hangs().await;
        shutdown.cancel();
        task.await.unwrap().unwrap();
        rig.host.set_stuck(None);
    }
}

#[tokio::test(start_paused = true)]
async fn off_by_default_nothing_is_sent_and_the_host_is_never_asked() {
    let rig = Rig::new(vec![versions("nginx", &["SSLv3"])]);
    let (out, mut sent) = tokio::sync::mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let source = rig.source("boot-1", ChecksSection::default());
    let task = source.spawn(source_ctx(out, shutdown.clone()));
    // Another host's checks are on, so its records show the first had the time to send some.
    let other = Rig::new(vec![good("nginx")]);
    let (out, mut others) = tokio::sync::mpsc::channel(8);
    let on = other.source("boot-1", tls_on("cnsa2"));
    let running = on.spawn(source_ctx(out, shutdown.clone()));
    for _ in 0..6 {
        assert!(others.recv().await.is_some());
    }
    assert!(sent.try_recv().is_err());
    assert_eq!(rig.asked(), 0);
    shutdown.cancel();
    task.await.unwrap().unwrap();
    running.await.unwrap().unwrap();
}

fn source_ctx(out: tokio::sync::mpsc::Sender<Envelope>, shutdown: CancellationToken) -> SourceCtx {
    SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::default(),
        out,
        shutdown,
        start_no: 1,
        registry: Arc::default(),
    }
}

/// A scan at start and one each interval of the config, with every result once a day.
#[tokio::test(start_paused = true)]
async fn a_scan_runs_each_interval_and_a_day_on_sends_every_result() {
    let rig = Rig::new(vec![]);
    let from = Instant::now();
    let section = ChecksSection {
        interval_secs: 7_200,
        ..tls_on("cnsa2")
    };
    let host = Arc::clone(&rig.host);
    let clock = move || {
        *host.facts.lock().unwrap() = vec![good("nginx")];
        at(Span::try_from(from.elapsed()).unwrap())
    };
    let settings = Settings {
        section,
        config: Some(rig.config.clone()),
        program: Some("/usr/bin/hyperi-agent".into()),
        boot: "boot-1".into(),
        checker_hash: Some("a".repeat(64)),
        ..Settings::default()
    };
    let source = ChecksSource::new(
        settings,
        Arc::clone(&rig.host) as _,
        crate::common::host(),
        agent(),
    )
    .clocked(Arc::new(clock));
    let (out, mut sent) = tokio::sync::mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let task = source.spawn(source_ctx(out, shutdown.clone()));

    // The time of each record in hours, and what it is.
    let mut said = Vec::new();
    while said.len() < 17 {
        let event = sent.recv().await.unwrap().record.unwrap().event;
        let text = |path| event.pointer(path).unwrap().as_str().unwrap().to_owned();
        let hours = (from.elapsed().as_secs_f64() / 3_600.0).round();
        said.push((hours, text("/compliance/control"), text("/report/reason")));
    }
    let row = |hours: u32, control: &str, reason: &str| {
        (f64::from(hours), control.to_owned(), reason.to_owned())
    };
    let mut want = vec![
        row(0, "tls.versions", "start"),
        row(0, "tls.summary", "start"),
    ];
    want.extend((1..12).map(|n| row(n * 2, "tls.summary", "interval")));
    want.extend([
        row(24, "tls.versions", "daily"),
        row(24, "tls.summary", "interval"),
    ]);
    want.extend([
        row(26, "tls.summary", "interval"),
        row(28, "tls.summary", "interval"),
    ]);
    assert_eq!(said, want);
    shutdown.cancel();
    task.await.unwrap().unwrap();
}
