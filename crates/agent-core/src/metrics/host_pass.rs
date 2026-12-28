// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/host_pass.rs
// Purpose:   Reads the host each interval and sends what it read
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads the host each interval and sends what it read, as one pass. A pass that isn't taken is
//! dropped, as the next one has the same counts and later figures.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use scalo::transport::SendResult;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::request::{Starts, request};
use super::service_pass::{count_dropped, mask};
use super::{HostFilters, host_series};
use crate::host::{Disk, Extras, HostReading, Mount};
use crate::otlp_sink::OtlpConnection;
use crate::pass::Pass;
use crate::platform::Platform;

/// How long everything but the filesystems may take to read.
const HOST_LIMIT: Duration = Duration::from_secs(10);

/// How long the filesystems may take, read side by side.
const FILESYSTEM_LIMIT: Duration = Duration::from_secs(2);

/// The reads besides each filesystem's, which are always asked. A volume that hangs on Windows can
/// hold the last two.
const HOST: &str = "the host's own figures";
const DISKS: &str = "the disks";
const MOUNTS: &str = "the list of filesystems";

/// The most reads of earlier passes that may still be out. Past it only the filesystems that
/// answered last time are asked, as each has a thread.
const MOST_STUCK: usize = 64;

/// Half of what 32 bits count.
const HALF: u64 = 1 << 31;

/// The most disks whose counts are remembered, those that are gone or didn't answer too.
const MOST_WRAPS: usize = 1000;

/// What one pass leaves for the next, a reload's included.
#[derive(Default)]
pub(super) struct Kept {
    /// Shared with the thread that builds the request, which a pass that is stopped leaves to end.
    starts: Arc<Mutex<Starts>>,
    /// When the host started, as it last said.
    booted: Option<SystemTime>,
    /// The reads started, by what they read. One that never returns keeps its thread, so it is
    /// never joined by another.
    reads: HashMap<String, Pass>,
    /// How many of them were still out when this pass began.
    stuck: usize,
    /// What didn't answer the last time it was asked, to say so once.
    silent: BTreeSet<String>,
    /// What answered the last time it was asked.
    answered: BTreeSet<String>,
    /// What has been said once and for all.
    said: BTreeSet<String>,
    /// The collector didn't take the last pass.
    refused: bool,
    wraps: Wraps,
}

/// The counts of a disk an OS keeps in 32 bits, so that they wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Narrow {
    /// Windows's operations.
    Operations,
    /// Linux's times, in milliseconds.
    Times,
    Neither,
}

const NARROW: Narrow = if cfg!(windows) {
    Narrow::Operations
} else if cfg!(target_os = "linux") {
    Narrow::Times
} else {
    Narrow::Neither
};

/// The narrow counts of each disk, carried on past each wrap.
#[derive(Default)]
struct Wraps(HashMap<String, Carried>);

/// One disk's counts at the last pass.
#[derive(Default)]
struct Carried {
    /// Those of 64 bits, which never fall while it is the same disk.
    wide: [u64; 4],
    /// Each narrow one, and what it had wrapped away.
    narrow: [(u64, u64); 3],
}

/// `now` with what had wrapped away before it. A fall from the top half of 32 bits to the bottom
/// half is a wrap, and any other is a reset.
fn carry((last, before): &mut (u64, u64), now: u64) -> u64 {
    if now < HALF && (HALF..2 * HALF).contains(last) {
        *before += 2 * HALF;
    } else if now < *last {
        *before = 0;
    }
    *last = now;
    now + *before
}

impl Wraps {
    fn unwrap(&mut self, disks: &mut [Disk], narrow: Narrow) {
        // One missing may only have failed to answer this once.
        if self.0.len() > MOST_WRAPS {
            let seen: BTreeSet<&str> = disks.iter().map(|disk| disk.name.as_str()).collect();
            self.0.retain(|name, _| seen.contains(name.as_str()));
        }
        if narrow == Narrow::Neither {
            return;
        }
        for disk in disks {
            let had = self.0.entry(disk.name.clone()).or_default();
            let operations =
                |count: Option<u64>| count.filter(|_| narrow != Narrow::Operations).unwrap_or(0);
            let wide = [
                disk.read.bytes,
                disk.written.bytes,
                operations(disk.read.operations),
                operations(disk.written.operations),
            ];
            // Another disk under the same name, whose narrow counts wrapped nothing.
            if wide.iter().zip(had.wide).any(|(now, was)| *now < was) {
                *had = Carried::default();
            }
            had.wide = wide;
            let [read, written, busy] = &mut had.narrow;
            for (work, had) in [(&mut disk.read, read), (&mut disk.written, written)] {
                if narrow == Narrow::Operations {
                    work.operations = work.operations.map(|now| carry(had, now));
                } else {
                    work.time = work.time.map(|time| carried(time, had));
                }
            }
            if narrow == Narrow::Times {
                disk.busy = disk.busy.map(|time| carried(time, busy));
            }
        }
    }
}

/// `time` carried in milliseconds, the unit it wraps in, with what is under one kept.
fn carried(time: Duration, had: &mut (u64, u64)) -> Duration {
    let millis = u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
    time + Duration::from_millis(carry(had, millis).saturating_sub(millis))
}

impl Kept {
    /// Forgets the reads that returned, and counts those that didn't.
    fn begin(&mut self) {
        self.reads.retain(|_, pass| pass.running());
        self.stuck = self.reads.len();
    }

    /// Has `read` run on a thread of its own. None while an earlier read of `name` is still out.
    fn ask<T: Send + 'static>(
        &mut self,
        name: &str,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<oneshot::Receiver<T>> {
        let is_new = ![HOST, DISKS, MOUNTS].contains(&name) && !self.answered.contains(name);
        let full = self.stuck >= MOST_STUCK && is_new;
        if full || self.reads.get_mut(name).is_some_and(Pass::running) {
            return None;
        }
        let (tell, told) = oneshot::channel();
        let pass = Pass::spawn("host-metrics", move || {
            let _ = tell.send(read());
        });
        self.reads.insert(name.to_owned(), pass);
        Some(told)
    }

    /// What was `asked` of `name`, called `place` in the log, if it answers by `deadline`.
    async fn answer<T>(
        &mut self,
        (name, place): (&str, &str),
        asked: Option<oneshot::Receiver<T>>,
        deadline: Instant,
    ) -> Option<T> {
        let answer = match asked {
            Some(asked) => tokio::time::timeout_at(deadline, asked).await.ok(),
            None => None,
        };
        let Some(answer) = answer else {
            self.answered.remove(name);
            if self.silent.insert(name.to_owned()) {
                tracing::warn!(what = %place, "left out of the host metrics until it answers");
            }
            return None;
        };
        // An error is a thread that couldn't start or that panicked, which has been said.
        let answer = answer.ok()?;
        self.answered.insert(name.to_owned());
        if self.silent.remove(name) {
            tracing::info!(what = %place, "answers the host metrics again");
        }
        Some(answer)
    }

    /// Says `why` something is left out, once in the agent's life.
    fn say(&mut self, why: &str) {
        if !self.said.contains(why) {
            self.said.insert(why.to_owned());
            tracing::info!("host metrics: {why}");
        }
    }
}

/// The host half of the metrics, for one pipeline run.
pub(super) struct HostMetrics {
    pub(super) platform: Arc<dyn Platform>,
    pub(super) filters: Arc<HostFilters>,
    pub(super) extras: Extras,
    pub(super) connection: OtlpConnection,
}

impl HostMetrics {
    /// Sends a pass every `period` until `stop`, which never waits on a read.
    pub(super) async fn run(
        self,
        period: Duration,
        kept: Arc<tokio::sync::Mutex<Kept>>,
        stop: CancellationToken,
    ) {
        // Held for the whole run, so a run that is ending is done before the next begins.
        let mut held = kept.lock().await;
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let passes = async {
            loop {
                tick.tick().await;
                self.pass(&mut held).await;
            }
        };
        let _: Option<()> = stop.run_until_cancelled(passes).await;
        drop(held);
    }

    async fn pass(&self, kept: &mut Kept) {
        if let Some(request) = self.read(kept).await {
            let sent = self.connection.transport.export_metrics(request).await;
            if sent.is_ok() {
                (kept.starts.lock().unwrap_or_else(PoisonError::into_inner)).sent();
            }
            note(&sent, &mut kept.refused, "host metrics");
        }
    }

    /// Reads the host and makes the request, with what didn't answer in time left out.
    async fn read(&self, kept: &mut Kept) -> Option<ExportMetricsServiceRequest> {
        kept.begin();
        // The disks are read about now, however long the rest takes.
        let asked_at = SystemTime::now();
        let (platform, extras) = (Arc::clone(&self.platform), self.extras);
        // The time is from before the read, as counting the processes can take a while.
        let figures = kept.ask(HOST, move || {
            let before = SystemTime::now();
            let reading = platform.read_host(extras);
            // The first read of a Mac's CPU time is where that begins.
            let began = (reading.cpu_from).filter(|&from| from <= SystemTime::now());
            (began.map_or(before, |from| from.max(before)), reading)
        });
        let platform = Arc::clone(&self.platform);
        let disks = kept.ask(DISKS, move || platform.read_disks());
        let platform = Arc::clone(&self.platform);
        let mounts = kept.ask(MOUNTS, move || platform.mounts());
        let deadline = Instant::now() + HOST_LIMIT;
        let answer = kept.answer((HOST, HOST), figures, deadline).await;
        let (now, mut reading) = answer.unwrap_or_else(|| (asked_at, HostReading::default()));
        kept.booted = reading.booted.or(kept.booted);
        let disks = kept.answer((DISKS, DISKS), disks, deadline).await;
        let has_disks = disks.is_some();
        let (disks, no_disks) = disks.unwrap_or_default();
        reading.disks = disks;
        let answer = kept.answer((MOUNTS, MOUNTS), mounts, deadline).await;
        let has_mounts = answer.is_some();
        let mounts = answer.unwrap_or_default();
        for why in std::mem::take(&mut reading.left_out) {
            kept.say(why);
        }
        for why in no_disks {
            kept.say(&why);
        }
        let (mut reading, mounts, is_cut) = self.filtered(reading, mounts).await?;
        if is_cut {
            kept.say(super::TOO_MANY);
        }
        // No answer isn't no disk, so what is known of each is kept for when they answer.
        if has_disks {
            kept.wraps.unwrap(&mut reading.disks, NARROW);
        }
        if has_mounts {
            // One that is gone has nothing left to say.
            let there: BTreeSet<&str> = mounts.iter().map(|mount| mount.id.as_str()).collect();
            let is_there = |name: &String| {
                [HOST, DISKS, MOUNTS].contains(&name.as_str()) || there.contains(name.as_str())
            };
            kept.silent.retain(is_there);
            kept.answered.retain(is_there);
        }

        // Asked all at once, so any number of dead mounts costs one wait.
        let mut asked = Vec::with_capacity(mounts.len());
        for mount in mounts {
            let (platform, path) = (Arc::clone(&self.platform), mount.path.clone());
            let told = kept.ask(&mount.id, move || platform.space(&path));
            asked.push((mount, told));
        }
        let deadline = Instant::now() + FILESYSTEM_LIMIT;
        let mut filesystems = Vec::with_capacity(asked.len());
        for (mount, told) in asked {
            let place = (mount.id.as_str(), mount.mountpoint.as_str());
            match kept.answer(place, told, deadline).await {
                Some(Ok(space)) => filesystems.push((mount, space)),
                Some(Err(e)) => {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        kept.say("a filesystem the agent may not read is left out, and log level debug names it");
                    }
                    tracing::debug!(error = %e, mountpoint = %mount.mountpoint, "no room to report");
                }
                None => {}
            }
        }
        let resource = self.connection.resource.clone();
        let (starts, booted) = (Arc::clone(&kept.starts), kept.booted);
        let build = move || {
            let mut points = host_series::points(&reading, &filesystems, now);
            let mut dropped = BTreeMap::new();
            // A folder, a volume or an interface can be named anything.
            mask(&mut points, &mut dropped);
            count_dropped("host", dropped);
            let mut starts = starts.lock().unwrap_or_else(PoisonError::into_inner);
            request(points, &resource, &mut starts, booted, now)
        };
        off_the_runtime(build).await.flatten()
    }

    /// What the filters let through, and whether some was left out as too many.
    async fn filtered(
        &self,
        mut reading: HostReading,
        mut mounts: Vec<Mount>,
    ) -> Option<(HostReading, Vec<Mount>, bool)> {
        let filters = Arc::clone(&self.filters);
        off_the_runtime(move || {
            let is_cut = filters.keep(&mut reading, &mut mounts);
            (reading, mounts, is_cut)
        })
        .await
    }
}

/// What `work` gives, done off the runtime's threads, which carry the records.
async fn off_the_runtime<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.inspect_err(|e| tracing::warn!(error = %e, "the host metrics missed a pass"))
        .ok()
}

/// Logs the first pass a collector doesn't take, and the first it takes after that.
pub(super) fn note(sent: &SendResult, refused: &mut bool, what: &str) {
    if sent.is_ok() {
        if std::mem::take(refused) {
            tracing::info!("the collector takes the {what} again");
        }
    } else if !std::mem::replace(refused, true) {
        tracing::warn!(answer = ?sent, "the collector didn't take the {what}, which are sent afresh each interval");
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};

    use super::super::service_pass::tests::collector;
    use super::*;
    use crate::cert_health::tests::Captured;
    use crate::config::{CollectionSection, HostMetricsSection, SourceSection};
    use crate::host::{HostReading, Mount, Space, Used};
    use crate::http_sink::{ProxySetting, TlsSettings};
    use crate::otlp_sink::{OtlpProtocol, OtlpSinkConfig, connect};
    use crate::platform::{BuildError, DefaultPaths, Detected, HostFacts, UnsupportedSource};
    use crate::record::{AgentInfo, Host};
    use crate::source::Source;

    /// Where a folder is named after a credential.
    const NAMED: &str = concat!("/srv/ghp", "_1234567890abcdefghijABCDEFGHIJ123456");

    /// A host with a healthy disk at `/` and a dead share at `/share`.
    struct Fake {
        share: Mutex<Receiver<()>>,
        asked: AtomicUsize,
        /// Reads of a filesystem the filters leave out.
        forbidden: AtomicUsize,
    }

    impl Platform for Fake {
        fn host(&self) -> HostFacts {
            unimplemented!()
        }

        fn paths(&self) -> DefaultPaths {
            unimplemented!()
        }

        fn detect_sources(&self, _: &HostFacts, _: &CollectionSection) -> Vec<Detected> {
            Vec::new()
        }

        fn build_source(
            &self,
            section: &SourceSection,
            _: &Host,
            _: &AgentInfo,
            _: &crate::rules::NoiseFilter,
        ) -> Result<Arc<dyn Source>, BuildError> {
            Err(UnsupportedSource::new(section).into())
        }

        fn read_host(&self, _: Extras) -> HostReading {
            HostReading {
                memory: Some(Used { used: 3, free: 1 }),
                left_out: vec!["one figure can't be read"],
                ..HostReading::default()
            }
        }

        fn mounts(&self) -> Vec<Mount> {
            ["/", "/share", "/proc", NAMED]
                .map(|place| Mount {
                    id: place.into(),
                    device: place.into(),
                    mountpoint: place.into(),
                    path: place.into(),
                    fs_type: if place == "/proc" { "proc" } else { "ext4" }.into(),
                    read_only: false,
                })
                .into()
        }

        fn space(&self, path: &Path) -> std::io::Result<Space> {
            if path == Path::new("/proc") {
                self.forbidden.fetch_add(1, Ordering::SeqCst);
            }
            if path == Path::new("/share") {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let _ = self.share.lock().unwrap().recv();
            }
            Ok(Space {
                used: 7,
                free: 3,
                ..Space::default()
            })
        }
    }

    fn fake() -> (Arc<Fake>, HostMetrics, Sender<()>) {
        fake_to("http://127.0.0.1:9".into())
    }

    /// The same, sending to `endpoint`.
    fn fake_to(endpoint: String) -> (Arc<Fake>, HostMetrics, Sender<()>) {
        let (free, share) = channel();
        let fake = Arc::new(Fake {
            share: Mutex::new(share),
            asked: AtomicUsize::new(0),
            forbidden: AtomicUsize::new(0),
        });
        let config = OtlpSinkConfig {
            header_files: BTreeMap::new(),
            stored_count: None,
            endpoint,
            protocol: OtlpProtocol::Http,
            headers: Vec::new(),
            gzip: false,
            timeout: Duration::from_secs(30),
            tls: TlsSettings::default(),
            proxy: ProxySetting::None,
        };
        let host = Host {
            id: None,
            name: "web1".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "1".into(),
            id: "test".into(),
        };
        let host = HostMetrics {
            platform: Arc::clone(&fake) as Arc<dyn Platform>,
            filters: Arc::new(HostFilters::new(&HostMetricsSection::default()).unwrap()),
            extras: Extras::default(),
            connection: connect(&config, &host, &agent).unwrap(),
        };
        (fake, host, free)
    }

    /// The mount points with room in the request.
    fn places(request: &ExportMetricsServiceRequest) -> Vec<String> {
        let text = format!("{request:?}");
        ["/", "/share", "/proc"]
            .into_iter()
            .filter(|place| {
                let value = format!("StringValue(\"{place}\")");
                text.contains(&value)
            })
            .map(str::to_owned)
            .collect()
    }

    /// Waits for `is_so`.
    async fn until(mut is_so: impl FnMut() -> bool) {
        let limit = Instant::now() + Duration::from_secs(30);
        while !is_so() {
            assert!(Instant::now() < limit, "it never came");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_dead_share_leaves_out_itself_alone_and_is_never_asked_twice() {
        let (fake, host, free) = fake();
        let mut kept = Kept::default();
        for pass in 0..2 {
            let sent = host.read(&mut kept).await.expect("a request");
            assert_eq!(places(&sent), ["/"], "pass {pass}");
            assert!(format!("{sent:?}").contains("system.memory.usage"));
            assert_eq!(fake.asked.load(Ordering::SeqCst), 1, "pass {pass}");
        }
        assert!(kept.silent.contains("/share") && kept.said.len() == 1);

        // It answers again.
        drop(free);
        until(|| !kept.reads.get_mut("/share").is_some_and(Pass::running)).await;
        let sent = host.read(&mut kept).await.expect("a request");
        assert_eq!(places(&sent), ["/", "/share"]);
        assert!(kept.silent.is_empty());
        let forbidden = fake.forbidden.load(Ordering::SeqCst);
        assert_eq!(forbidden, 0, "a filter comes before any read");
    }

    #[tokio::test]
    async fn a_host_read_that_never_ends_still_leaves_the_filesystems() {
        let (_fake, host, _free) = fake();
        let mut kept = Kept::default();
        let booted = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        kept.booted = Some(booted);
        let (_end, wait) = channel::<()>();
        let stuck = Pass::spawn("stuck", move || {
            let _ = wait.recv();
        });
        kept.reads.insert(HOST.to_owned(), stuck);
        let sent = host.read(&mut kept).await.expect("a request");
        assert_eq!(places(&sent), ["/"]);
        let text = format!("{sent:?}");
        assert!(!text.contains("system.memory.usage"));
        assert!(!text.contains("ghp_"), "a credential went out: {text}");
        // The boot it last had is still when its counts began.
        assert!(
            text.contains("start_time_unix_nano: 1700000000000000000"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_stop_never_waits_on_a_dead_share() {
        let (fake, host, _free) = fake();
        let kept = Arc::new(tokio::sync::Mutex::new(Kept::default()));
        let stop = CancellationToken::new();
        let run = tokio::spawn(host.run(Duration::from_secs(60), Arc::clone(&kept), stop.clone()));
        until(|| fake.asked.load(Ordering::SeqCst) > 0).await;
        let asked = Instant::now();
        stop.cancel();
        run.await.unwrap();
        assert!(asked.elapsed() < FILESYSTEM_LIMIT, "{:?}", asked.elapsed());
        let still_out = kept
            .lock()
            .await
            .reads
            .get_mut("/share")
            .is_some_and(Pass::running);
        assert!(still_out, "the next run has to know");
    }

    #[test]
    fn a_disks_narrow_counts_go_on_past_a_wrap_and_start_again_with_another_disk() {
        let top = 2 * HALF;
        let disk = |name: &str, bytes, operations, millis: u64| Disk {
            name: name.into(),
            read: crate::host::DiskWork {
                bytes,
                operations: Some(operations),
                time: Some(Duration::from_micros(millis * 1000 + 7)),
            },
            busy: Some(Duration::from_millis(millis)),
            ..Disk::default()
        };
        // What is narrow, then the bytes, operations and milliseconds of each pass, and the
        // operations and milliseconds sent.
        let cases: [(Narrow, &[_]); 3] = [
            (
                Narrow::Operations,
                &[
                    ((1, top - 5, top - 1), (top - 5, top - 1)),
                    ((2, 3, top), (top + 3, top)),
                    ((3, top - 1, top + 1), (2 * top - 1, top + 1)),
                    ((4, 0, top + 2), (2 * top, top + 2)),
                    // Too low to have wrapped.
                    ((5, HALF, top + 3), (2 * top + HALF, top + 3)),
                    ((6, 9, top + 3), (3 * top + 9, top + 3)),
                    ((7, 4, 5), (4, 5)),
                    // Fewer bytes are another disk's, though its operations could have wrapped.
                    ((8, top - 1, top - 1), (top - 1, top - 1)),
                    ((2, 10, 100), (10, 100)),
                ],
            ),
            (
                Narrow::Times,
                &[
                    ((1, top - 5, top - 1), (top - 5, top - 1)),
                    ((1, top - 5, 1), (top - 5, top + 1)),
                    ((1, top + 9, top - 1), (top + 9, 2 * top - 1)),
                    // Fewer operations are another disk's too.
                    ((1, 3, 1), (3, 1)),
                    ((9, 4, top - 1), (4, top - 1)),
                    ((2, 5, 1), (5, 1)),
                ],
            ),
            (
                Narrow::Neither,
                &[
                    ((1, top - 5, top - 1), (top - 5, top - 1)),
                    ((2, 3, 1), (3, 1)),
                ],
            ),
        ];
        for (narrow, passes) in cases {
            let mut wraps = Wraps::default();
            for (read, (operations, millis)) in passes {
                let mut disks = [disk("sda", read.0, read.1, read.2)];
                wraps.unwrap(&mut disks, narrow);
                // A pass without it in between changes nothing.
                wraps.unwrap(&mut [], narrow);
                assert_eq!(
                    disks,
                    [disk("sda", read.0, *operations, *millis)],
                    "{narrow:?} {read:?}"
                );
            }
        }
        let mut wraps = Wraps::default();
        let mut many: Vec<Disk> = (0..=MOST_WRAPS)
            .map(|n| disk(&n.to_string(), 1, 1, 1))
            .collect();
        wraps.unwrap(&mut many, Narrow::Times);
        wraps.unwrap(&mut [], Narrow::Times);
        assert!(wraps.0.is_empty(), "too many are forgotten once gone");
    }

    #[tokio::test]
    async fn no_more_is_asked_once_too_many_reads_never_returned() {
        let mut kept = Kept::default();
        let mut ends = Vec::new();
        // One pass may ask of any number of filesystems, and the next counts those still out.
        for n in 0..=MOST_STUCK {
            let (end, wait) = channel::<()>();
            ends.push(end);
            let asked = kept.ask(&n.to_string(), move || wait.recv().is_ok());
            assert!(asked.is_some(), "{n}");
        }
        kept.begin();
        assert!(kept.ask("another", || ()).is_none());
        kept.answered.insert("healthy".into());
        assert!(
            kept.ask("healthy", || ()).is_some(),
            "one that answers is still asked"
        );
        for own in [HOST, DISKS, MOUNTS] {
            assert!(kept.ask(own, || ()).is_some(), "{own} is always asked");
        }
        drop(ends);
        let until = Instant::now() + Duration::from_secs(10);
        while kept.stuck > 0 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
            kept.begin();
        }
        assert!(kept.ask("another", || ()).is_some());
    }

    #[test]
    fn a_collector_that_refuses_is_said_once() {
        let (log, _logging) = Captured::start();
        let mut refused = false;
        // The answer, and how often each line has been logged by then.
        for (sent, want) in [
            (SendResult::Ok, [0, 0]),
            (SendResult::Backpressured, [1, 0]),
            (SendResult::Backpressured, [1, 0]),
            (SendResult::Ok, [1, 1]),
            (SendResult::Ok, [1, 1]),
        ] {
            note(&sent, &mut refused, "host metrics");
            let said = [
                "didn't take the host metrics",
                "takes the host metrics again",
            ];
            assert_eq!(said.map(|text| log.times(text)), want, "{sent:?}: {log:?}");
        }
    }

    #[tokio::test]
    async fn the_starts_of_a_pass_stand_once_the_collector_took_it() {
        for (answer, want) in [
            (&["200 OK"][..], true),
            (&["503 Service Unavailable"], false),
        ] {
            let (endpoint, _served) = collector(answer).await;
            let (_fake, host, _free) = fake_to(endpoint);
            let mut kept = Kept::default();
            host.pass(&mut kept).await;
            assert_eq!(kept.starts.lock().unwrap().taken, want, "{answer:?}");
        }
    }
}
