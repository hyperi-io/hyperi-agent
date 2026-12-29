// Project:   hyperi-agent
// File:      crates/agent-core/src/metrics/service_pass.rs
// Purpose:   Has the services on this host read each interval and sends what they gave
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Has the services on this host read each interval and sends what they gave, each under a
//! resource of its own.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use scalo::transport::SendResult;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;

use super::request::{Attribute, Attributes, Number, Points, Starts, request};
use super::{Instrument, SERVICE_DROPPED};
use crate::config::{DiscoverSection, ServiceMetricsSection};
use crate::discover::Service;
use crate::otlp_sink::OtlpConnection;
use crate::pass::Pass;
use crate::service_metrics::{
    Answer, FIND_LIMIT, MOST_ANSWER, MOST_POINTS, TOO_MANY, Target, Where, cut, look, scraped,
    shown_page, unread, wanted,
};

/// How long the helper has for every service.
const LIMIT: Duration = Duration::from_secs(20);

/// How long a helper has to go once it is killed. One held in the kernel is left behind.
const REAP_LIMIT: Duration = Duration::from_secs(2);

/// The most pages one helper reads, whose targets fit in what it takes.
const MOST_PAGES: usize = 50;

/// The helper's own command.
pub const HELPER: &str = "service-metrics";

/// A service, and its endpoint or its copy's name.
type Name = (String, String);

/// The endpoint a service's lookup is noted under.
const LOOKED_FOR: &str = "(lookup)";

/// What one pass leaves for the next, a reload's included.
#[derive(Default)]
pub(super) struct Kept {
    /// Shared with the thread that builds the requests, which a pass that is stopped leaves to end.
    services: Arc<Mutex<HashMap<Name, One>>>,
    /// Why each service last gave nothing, to say so once.
    silent: BTreeMap<Name, String>,
    /// The collector didn't take the last pass.
    refused: bool,
    /// By service and the config the user names for it, so a new config is never held up by a read
    /// of the old one.
    looks: BTreeMap<(String, Option<PathBuf>), Look>,
}

/// The last look for one service.
#[derive(Default)]
struct Look {
    /// One that never returns keeps its thread, so it is never joined by another.
    pass: Option<Pass>,
    /// What each copy was last found to have, read on while its config can't be.
    last: BTreeMap<String, Target>,
}

#[derive(Default)]
struct One {
    starts: Starts,
    totals: Totals,
    /// Its points past the most have been said.
    cut: bool,
    /// The collector rejected its last request.
    refused: bool,
}

fn lock(services: &Mutex<HashMap<Name, One>>) -> MutexGuard<'_, HashMap<Name, One>> {
    services.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One target's answer, masked, with when its figures were read.
struct Read {
    points: Result<Points, String>,
    dropped: BTreeMap<String, u64>,
    /// Why the points aren't all it has.
    lacks: Option<String>,
    /// Which of its pages answered.
    page: usize,
    at: Instant,
    clock: SystemTime,
}

/// One service's figures to be sent.
struct Reading {
    name: Name,
    resource: BTreeMap<String, String>,
    points: Points,
    is_cut: bool,
    at: Instant,
    clock: SystemTime,
}

impl Reading {
    fn request(
        self,
        services: &mut HashMap<Name, One>,
    ) -> Option<(Name, ExportMetricsServiceRequest)> {
        let mut points = self.points;
        let one = services.entry(self.name.clone()).or_default();
        if self.is_cut && !std::mem::replace(&mut one.cut, true) {
            let (service, endpoint) = &self.name;
            tracing::warn!(%service, endpoint = %shown_page(endpoint), "too many metrics: past {MOST_POINTS} points, or the most sites, pools or databases, the rest are left out");
        }
        one.totals.rates(&mut points, self.at);
        let sent = request(points, &self.resource, &mut one.starts, None, self.clock)?;
        Some((self.name, sent))
    }
}

/// The totals the last pass read, for the metrics sent as how fast they grow.
#[derive(Default)]
struct Totals(HashMap<(String, Attributes), (u64, Instant)>);

impl Totals {
    /// Turns each total of a rate, read `now`, into how much it grew a second since the last
    /// pass. One with no pass before it, or that went down, gives nothing.
    fn rates(&mut self, points: &mut Points, now: Instant) {
        let mut next = HashMap::new();
        for family in (points.iter_mut()).filter(|f| f.instrument == Instrument::Rate) {
            family.points.retain_mut(|point| {
                let Number::Whole(total) = point.value else {
                    return false;
                };
                let key = (family.name.to_string(), point.attributes.clone());
                let grown = self.0.get(&key).and_then(|&(last, at)| {
                    let over = now.duration_since(at).as_secs_f64();
                    let grown = total.checked_sub(last).filter(|_| over > 0.0)?;
                    #[expect(clippy::cast_precision_loss, reason = "a rate is sent as a fraction")]
                    Some(grown as f64 / over)
                });
                next.insert(key, (total, now));
                if let Some(rate) = grown {
                    point.value = Number::Fraction(rate);
                }
                grown.is_some()
            });
        }
        self.0 = next;
    }
}

/// The service half of the metrics, for one pipeline run.
pub(super) struct ServiceMetrics {
    pub(super) services: Vec<Arc<dyn Service>>,
    pub(super) section: ServiceMetricsSection,
    pub(super) discover: DiscoverSection,
    pub(super) connection: OtlpConnection,
    /// This program.
    pub(super) program: PathBuf,
}

impl ServiceMetrics {
    /// Sends a pass every `period` until `stop`, which ends the helper too.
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
        let mut quiet: BTreeSet<Name> = BTreeSet::new();
        let mut targets: Vec<Target> = scraped(&self.section).collect();
        targets.extend(self.found(kept, &mut quiet, FIND_LIMIT).await);
        let all: Name = ("service metrics".to_owned(), String::new());
        if let Some(why) = cut(&mut targets) {
            kept.note(&all, &why);
            quiet.insert(all.clone());
        }
        let mut answers = match self.ask(&targets).await {
            Ok(answers) => answers,
            Err(e) => {
                kept.note(&all, &e.to_string());
                return;
            }
        };
        let (mut readings, mut seen) = (Vec::new(), BTreeSet::new());
        for (n, target) in targets.iter().enumerate() {
            let name = (target.service.clone(), target.endpoint.clone());
            let Some(read) = answers.remove(&n) else {
                kept.note(&name, "it gave no answer");
                quiet.insert(name);
                continue;
            };
            match read.points {
                Ok(points) => {
                    if let Some(why) = &read.lacks {
                        kept.note(&name, why);
                        quiet.insert(name);
                    } else if !quiet.contains(&name) {
                        kept.answers(&name);
                    }
                    let name = (target.service.clone(), target.endpoint_of(read.page));
                    // Two definitions can name one page, whose counts are taken once.
                    if !seen.insert(name.clone()) {
                        continue;
                    }
                    readings.push(Reading {
                        resource: self.resource(&name),
                        name,
                        points,
                        is_cut: read.dropped.contains_key(TOO_MANY),
                        at: read.at,
                        clock: read.clock,
                    });
                }
                Err(why) => {
                    kept.note(&name, &why);
                    quiet.insert(name);
                }
            }
            count_dropped(&target.service, read.dropped);
        }
        // A service that is gone is forgotten, so its return is news.
        kept.silent.retain(|name, _| quiet.contains(name));
        let there: BTreeSet<Name> = (targets.iter())
            .flat_map(|target| target.endpoints().map(|at| (target.service.clone(), at)))
            .collect();
        let services = Arc::clone(&kept.services);
        // Off the runtime's threads, which carry the records.
        let built = tokio::task::spawn_blocking(move || {
            let mut services = lock(&services);
            services.retain(|name, _| there.contains(name));
            let requests = readings.into_iter();
            let requests: Vec<_> = requests
                .filter_map(|one| one.request(&mut services))
                .collect();
            drop(services);
            requests
        });
        match built.await {
            Ok(requests) => self.send(requests, kept).await,
            Err(e) => kept.note(&all, &e.to_string()),
        }
    }

    /// The catalogue's services here, each looked for within `limit`. One whose config can't be
    /// read now is still read where it was last found, until its config names no page.
    async fn found(
        &self,
        kept: &mut Kept,
        quiet: &mut BTreeSet<Name>,
        limit: Duration,
    ) -> Vec<Target> {
        let until = Instant::now() + limit;
        let mut asked = BTreeMap::new();
        for (service, config) in wanted(&self.services, &self.discover) {
            let key = (service.id().to_owned(), config.clone());
            let last = kept.looks.entry(key.clone()).or_default();
            let told = if last.pass.as_mut().is_some_and(Pass::running) {
                None
            } else {
                let (tell, told) = oneshot::channel();
                last.pass = Some(look(service, config, move |copies| {
                    let _ = tell.send(copies);
                }));
                Some(told)
            };
            asked.insert(key, told);
        }
        (kept.looks).retain(|key, last| {
            asked.contains_key(key) || last.pass.as_mut().is_some_and(Pass::running)
        });
        let mut targets: Vec<Target> = Vec::new();
        for (key, told) in asked {
            let copies = match told {
                Some(told) => tokio::time::timeout_at(until, told).await.ok(),
                None => None,
            };
            let Some(last) = kept.looks.get_mut(&key) else {
                continue;
            };
            let id = key.0;
            // No target has this name, so a lookup and a page can each fail for their own reason.
            let looked = (id.clone(), LOOKED_FOR.to_owned());
            let mut answered = None;
            let mut failed: Vec<(Name, String)> = Vec::new();
            match copies {
                Some(Ok(Ok(copies))) => {
                    let mut had = std::mem::take(&mut last.last);
                    for (copy, target) in copies {
                        let target = target.or_else(|none| {
                            failed.push(((id.clone(), copy.clone()), none.why));
                            had.remove(&copy).filter(|_| !none.is_sure).ok_or(())
                        });
                        if let Ok(target) = target {
                            last.last.insert(copy, target);
                        }
                    }
                    answered = (!last.last.is_empty()).then_some(looked);
                }
                // A host has few of the services, so one it doesn't have is not said.
                Some(Ok(Err(none))) if none.is_sure => last.last.clear(),
                Some(Ok(Err(none))) => failed.push((looked, none.why)),
                Some(Err(_)) | None => failed.push((looked, unread())),
            }
            for target in last.last.values() {
                if !targets.contains(target) {
                    targets.push(target.clone());
                }
            }
            if let Some(name) = answered {
                kept.answers(&name);
            }
            for (name, why) in failed {
                kept.note(&name, &why);
                quiet.insert(name);
            }
        }
        targets
    }

    /// Sends each service's request, so one the collector rejects costs itself alone. Any other
    /// answer is the collector's own trouble, which ends the pass.
    async fn send(&self, requests: Vec<(Name, ExportMetricsServiceRequest)>, kept: &mut Kept) {
        if requests.is_empty() {
            return;
        }
        let mut down = SendResult::Ok;
        for (name, request) in requests {
            let sent = self.connection.transport.export_metrics(request).await;
            let is_its_own = matches!(sent, SendResult::Ok | SendResult::Reject(_));
            if let Some(one) = lock(&kept.services).get_mut(&name) {
                if sent.is_ok() {
                    one.starts.sent();
                }
                if is_its_own {
                    let what = format!("metrics of {}", name.0);
                    super::host_pass::note(&sent, &mut one.refused, &what);
                }
            }
            if !is_its_own {
                down = sent;
                break;
            }
        }
        super::host_pass::note(&down, &mut kept.refused, "service metrics");
    }

    /// Has helpers read `targets`, and gives each answer that came in time by its place.
    ///
    /// Windows loads a counter's DLL into the process that reads it, and one that hangs stops the
    /// next from loading. So each service with counters has a helper of its own.
    async fn ask(&self, targets: &[Target]) -> std::io::Result<HashMap<usize, Read>> {
        let (pages, counters): (Vec<_>, Vec<_>) = (targets.iter().cloned().enumerate())
            .partition(|(_, target)| matches!(target.from, Where::Pages(..)));
        let alone = counters.into_iter().map(|one| vec![one]);
        let mut asked = tokio::task::JoinSet::new();
        for group in alone.chain(pages.chunks(MOST_PAGES).map(<[_]>::to_vec)) {
            asked.spawn(ask_one(self.program.clone(), group));
        }
        let (mut answers, mut failed) = (HashMap::new(), None);
        while let Some(asked) = asked.join_next().await {
            match asked.map_err(std::io::Error::other).flatten() {
                Ok(some) => answers.extend(some),
                Err(e) => failed = Some(e),
            }
        }
        match failed {
            Some(e) if answers.is_empty() => Err(e),
            _ => Ok(answers),
        }
    }

    /// The host's own resource with `service` at `endpoint` as the service.
    fn resource(&self, (service, endpoint): &Name) -> BTreeMap<String, String> {
        let mut resource = self.connection.resource.clone();
        let host = (resource.get("host.id"))
            .or_else(|| resource.get("host.name"))
            .cloned()
            .unwrap_or_default();
        // The version is the agent's.
        resource.remove("service.version");
        resource.insert("service.name".to_owned(), service.clone());
        resource.insert(
            "service.instance.id".to_owned(),
            instance_id(&[&host, service, endpoint]),
        );
        resource
    }
}

/// Runs the helper at `program` over `targets`, each with its place, and gives each answer by it.
async fn ask_one(
    program: PathBuf,
    targets: Vec<(usize, Target)>,
) -> std::io::Result<HashMap<usize, Read>> {
    let mut child = Command::new(program)
        .arg(HELPER)
        // Each server has a helper, and tokio gives one a thread for each CPU by default.
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(std::io::ErrorKind::BrokenPipe.into());
    };
    let most = MOST_ANSWER.saturating_mul(targets.len());
    let (places, targets): (Vec<usize>, Vec<Target>) = targets.into_iter().unzip();
    let list = serde_json::to_vec(&targets)?;
    let mut output = BufReader::new(output.take(most as u64));
    let mut came: Vec<(Vec<u8>, Instant, SystemTime)> = Vec::new();
    let reading = async {
        // One that died has said what it could, which is read all the same.
        let _ = input.write_all(&list).await;
        drop(input);
        loop {
            let mut line = Vec::new();
            match output.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => came.push((line, Instant::now(), SystemTime::now())),
            }
        }
    };
    // What came before the time was up still counts.
    let _ = tokio::time::timeout(LIMIT, reading).await;
    let _ = child.start_kill();
    let _ = tokio::time::timeout(REAP_LIMIT, child.wait()).await;
    // Off the runtime's threads, which carry the records.
    let answers = tokio::task::spawn_blocking(move || {
        (came.into_iter())
            .filter_map(|line| {
                let (n, answer) = read(line)?;
                Some((*places.get(n)?, answer))
            })
            .collect()
    });
    answers.await.map_err(std::io::Error::other)
}

/// The answer on a line of the helper's, by its target's place. None for one cut short.
fn read((line, at, clock): (Vec<u8>, Instant, SystemTime)) -> Option<(usize, Read)> {
    let Answer {
        target,
        mut points,
        mut dropped,
        lacks,
        page,
        age_ms,
    } = serde_json::from_slice(&line).ok()?;
    let age = Duration::from_millis(age_ms);
    if let Ok(points) = &mut points {
        mask(points, &mut dropped);
    }
    let read = Read {
        points,
        dropped,
        lacks,
        page,
        at: at.checked_sub(age).unwrap_or(at),
        clock: clock.checked_sub(age).unwrap_or(clock),
    };
    Some((target, read))
}

impl Kept {
    /// Logs `why` the service called `name` lacks some or all of its metrics, once until that
    /// changes.
    fn note(&mut self, name: &(String, String), why: &str) {
        if self.silent.get(name).is_some_and(|last| last == why) {
            return;
        }
        tracing::warn!(service = %name.0, endpoint = %shown_page(&name.1), error = %why, "some or all of this service's metrics are missing: docs/metrics.md says how to turn them on");
        self.silent.insert(name.clone(), why.to_owned());
    }

    fn answers(&mut self, name: &(String, String)) {
        if self.silent.remove(name).is_some() {
            tracing::info!(service = %name.0, endpoint = %shown_page(&name.1), "its metrics are read again");
        }
    }
}

/// A UUID that is the same for the same `parts`: version 8, RFC 9562's for an id of one's own
/// making, from their SHA-256.
fn instance_id(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut hex = String::with_capacity(36);
    for (n, byte) in digest.iter().take(16).enumerate() {
        if matches!(n, 4 | 6 | 8 | 10) {
            hex.push('-');
        }
        let byte = match n {
            6 => (byte & 0x0f) | 0x80,
            8 => (byte & 0x3f) | 0x80,
            _ => *byte,
        };
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Counts what `service` lost, by reason.
pub(super) fn count_dropped(service: &str, dropped: BTreeMap<String, u64>) {
    for (reason, points) in dropped {
        metrics::counter!(SERVICE_DROPPED, "reason" => reason, "service" => service.to_owned())
            .increment(points);
    }
}

/// Leaves out each point a secret is in, its metric's and labels' names too, and a description
/// with one.
pub(super) fn mask(points: &mut Points, dropped: &mut BTreeMap<String, u64>) {
    const DESCRIPTION: &str = "description";
    // What a name is looked up under, which no label's own name can be.
    const NAME: &str = "a name";
    let field = |name: &str, text: &str| (name.to_owned(), text.to_owned());
    let mut fields: BTreeSet<(String, String)> = BTreeSet::new();
    for family in points.iter() {
        fields.insert(field(DESCRIPTION, &family.description));
        fields.insert(field(NAME, &family.name));
        for (name, value) in family.points.iter().flat_map(|point| &point.attributes) {
            fields.insert(field(NAME, name));
            if let Attribute::Text(text) = value {
                fields.insert(field(name, text));
            }
        }
    }
    let secret = crate::scrub::secret_fields(fields);
    if secret.is_empty() {
        return;
    }
    let mut lost = 0;
    for family in points.iter_mut() {
        if secret.contains(&field(DESCRIPTION, &family.description)) {
            family.description = "".into();
        }
        let had = family.points.len();
        let named = secret.contains(&field(NAME, &family.name));
        family.points.retain(|point| {
            let hit = |(name, value): &(std::borrow::Cow<'_, str>, Attribute)| {
                secret.contains(&field(NAME, name))
                    || matches!(value, Attribute::Text(text) if secret.contains(&field(name, text)))
            };
            !named && !point.attributes.iter().any(hit)
        });
        lost += had - family.points.len();
    }
    if lost > 0 {
        *dropped.entry("secret".to_owned()).or_default() += lost as u64;
    }
}

/// This program, to run its helper. On Linux an upgrade replaces the file under the running
/// agent, and this name still opens the one that runs.
pub(super) fn program() -> std::io::Result<PathBuf> {
    if cfg!(target_os = "linux") {
        Ok(PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::discover::Missing;
    use crate::metrics::request::{Family, Point};
    use crate::metrics::service_series as name;

    fn family(called: &'static str, instrument: Instrument, points: &[(&str, u64)]) -> Family {
        let point = |&(label, value): &(&str, u64)| Point {
            attributes: vec![("db".into(), label.into())],
            value: Number::Whole(value),
            from: None,
        };
        Family {
            name: called.into(),
            instrument,
            unit: "".into(),
            description: "What it is".into(),
            points: points.iter().map(point).collect(),
        }
    }

    /// Each point's label and value.
    fn shown(points: &Points) -> Vec<(String, String)> {
        let one = |point: &Point| {
            let Attribute::Text(label) = &point.attributes[0].1 else {
                panic!("{point:?}")
            };
            let value = match &point.value {
                Number::Whole(n) => n.to_string(),
                Number::Fraction(n) => format!("{n:.1}"),
                other => panic!("{other:?}"),
            };
            (label.clone(), value)
        };
        points.iter().flat_map(|f| &f.points).map(one).collect()
    }

    /// Seconds, each database's total, and what is sent.
    type Seen<'a> = (u64, &'a [(&'a str, u64)], &'a [(&'a str, &'a str)]);

    #[test]
    fn a_rate_is_the_growth_since_the_pass_before() {
        let mut totals = Totals::default();
        let began = Instant::now();
        let passes: [Seen; 4] = [
            (0, &[("a", 100), ("b", 5)], &[]),
            (10, &[("a", 150), ("b", 5)], &[("a", "5.0"), ("b", "0.0")]),
            // The server restarted, and a database came.
            (20, &[("a", 3), ("c", 9)], &[]),
            (30, &[("a", 23), ("c", 9)], &[("a", "2.0"), ("c", "0.0")]),
        ];
        for (at, read, want) in passes {
            let mut points = vec![
                family(name::SQL_TRANSACTIONS, Instrument::Rate, read),
                family(name::SQL_USERS, Instrument::Gauge, &[("all", 7)]),
            ];
            totals.rates(&mut points, began + Duration::from_secs(at));
            let mut sent: Vec<(String, String)> = Vec::new();
            sent.extend(want.iter().map(|(a, b)| ((*a).into(), (*b).into())));
            sent.push(("all".into(), "7".into()));
            assert_eq!(shown(&points), sent, "at {at} s");
        }
    }

    #[test]
    fn a_point_with_a_credential_is_left_out_and_counted() {
        let secret = "postgres://app:hunter2hunter2@db/x";
        let mut points = vec![
            family("a", Instrument::Gauge, &[("plain", 1), (secret, 2)]),
            family("b", Instrument::Gauge, &[("other", 3)]),
        ];
        points[1].description = secret.into();
        // The name alone says what this one is.
        let mut named = family("c", Instrument::Gauge, &[("hunter2", 4)]);
        named.points[0].attributes[0].0 = "password".into();
        points.push(named);
        // A token for a metric's name, and for a label's.
        let token = concat!("ghp_", "1234567890abcdefghijABCDEFGHIJ123456");
        let mut metric = family("d", Instrument::Gauge, &[("e", 5)]);
        metric.name = token.into();
        points.push(metric);
        let mut label = family("f", Instrument::Gauge, &[("g", 6)]);
        label.points[0].attributes[0].0 = token.into();
        points.push(label);
        let mut dropped = BTreeMap::new();
        mask(&mut points, &mut dropped);
        assert_eq!(
            shown(&points),
            [
                ("plain".into(), "1".into()),
                ("other".to_owned(), "3".to_owned())
            ]
        );
        assert_eq!(points[1].description, "");
        assert_eq!(dropped, BTreeMap::from([("secret".to_owned(), 4)]));
    }

    #[test]
    fn an_instance_id_is_a_uuid_that_changes_with_each_part_alone() {
        let id = instance_id(&["host", "nginx", "http://127.0.0.1:8081/"]);
        assert_eq!(
            id,
            instance_id(&["host", "nginx", "http://127.0.0.1:8081/"])
        );
        let parts: Vec<&str> = id.split('-').collect();
        let sizes: Vec<usize> = parts.iter().map(|part| part.len()).collect();
        assert_eq!(sizes, [8, 4, 4, 4, 12], "{id}");
        assert!(parts[2].starts_with('8') && parts[3].starts_with(['8', '9', 'a', 'b']));
        for other in [
            ["other", "nginx", "http://127.0.0.1:8081/"],
            ["host", "apache", "http://127.0.0.1:8081/"],
            ["host", "nginx", "http://127.0.0.1:8082/"],
        ] {
            assert_ne!(id, instance_id(&other));
        }
        // The same text cut in another place is another service.
        assert_ne!(instance_id(&["ab", "c"]), instance_id(&["a", "bc"]));
    }

    /// The service half sending to `endpoint`, with `services` and the helper at `program`.
    fn metrics(
        endpoint: String,
        services: Vec<Arc<dyn Service>>,
        program: PathBuf,
    ) -> ServiceMetrics {
        use crate::otlp_sink::{OtlpProtocol, OtlpSinkConfig, connect};

        let config = OtlpSinkConfig {
            header_files: BTreeMap::new(),
            stored_count: None,
            endpoint,
            protocol: OtlpProtocol::Http,
            headers: Vec::new(),
            gzip: false,
            timeout: Duration::from_secs(30),
            tls: crate::http_sink::TlsSettings::default(),
            proxy: crate::http_sink::ProxySetting::None,
        };
        let host = crate::record::Host {
            id: Some("machine-1".into()),
            name: "web1".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = crate::record::AgentInfo {
            version: "1".into(),
            id: "test".into(),
        };
        ServiceMetrics {
            services,
            section: ServiceMetricsSection::default(),
            discover: DiscoverSection::default(),
            connection: connect(&config, &host, &agent).unwrap(),
            program,
        }
    }

    /// A service whose config is on a share that doesn't answer until told to.
    struct Stuck {
        asked: std::sync::atomic::AtomicUsize,
        share: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Service for Stuck {
        fn id(&self) -> &'static str {
            "stuck"
        }

        fn installed(&self) -> Result<Vec<crate::discover::Installed>, Missing> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = self.share.lock().unwrap().recv();
            Err(Missing::sure("not installed"))
        }

        fn config_of(&self, _: &crate::discover::Installed) -> Result<PathBuf, String> {
            Err("none".into())
        }

        fn logs_from(
            &self,
            _: &crate::discover::Installed,
            _: &std::path::Path,
        ) -> Result<crate::discover::Logs, String> {
            Err("none".into())
        }
    }

    const NAMED: u8 = 0;
    const UNREAD: u8 = 1;
    const GONE: u8 = 2;
    const DENIED: u8 = 3;
    const ABSENT: u8 = 4;

    /// A service whose config names a page, can't be read or names none, as it is told, or that
    /// can't be looked for or isn't there.
    struct Plain(std::sync::atomic::AtomicU8);

    impl Service for Plain {
        fn id(&self) -> &'static str {
            "plain"
        }

        fn installed(&self) -> Result<Vec<crate::discover::Installed>, Missing> {
            match self.0.load(std::sync::atomic::Ordering::SeqCst) {
                DENIED => Err("a key is denied".to_owned().into()),
                ABSENT => Err(Missing::sure("not installed")),
                _ => Ok(vec![crate::discover::Installed {
                    instance: None,
                    detail: String::new(),
                }]),
            }
        }

        fn config_of(&self, _: &crate::discover::Installed) -> Result<PathBuf, String> {
            Err("none".into())
        }

        fn logs_from(
            &self,
            _: &crate::discover::Installed,
            _: &std::path::Path,
        ) -> Result<crate::discover::Logs, String> {
            Err("none".into())
        }

        fn metrics(
            &self,
            _: &crate::discover::Installed,
            _: Option<&std::path::Path>,
        ) -> Option<Result<Target, Missing>> {
            Some(match self.0.load(std::sync::atomic::Ordering::SeqCst) {
                NAMED => Ok(page("plain")),
                state => Err(Missing {
                    why: "it has none".into(),
                    is_sure: state == GONE,
                }),
            })
        }
    }

    fn page(service: &str) -> Target {
        let pages = crate::service_metrics::loopback_pages("http://127.0.0.1:1/x").unwrap();
        Target::pages(
            service,
            crate::service_metrics::PageFormat::Prometheus,
            pages,
        )
    }

    #[tokio::test]
    async fn a_config_that_never_answers_costs_its_own_service_and_is_never_asked_twice() {
        use std::sync::atomic::Ordering::SeqCst;

        let (free, share) = std::sync::mpsc::channel();
        let stuck = Arc::new(Stuck {
            asked: std::sync::atomic::AtomicUsize::new(0),
            share: std::sync::Mutex::new(share),
        });
        let plain = Arc::new(Plain(NAMED.into()));
        let services: Vec<Arc<dyn Service>> =
            vec![Arc::clone(&stuck) as _, Arc::clone(&plain) as _];
        let mut metrics = metrics("http://127.0.0.1:9".into(), services, PathBuf::new());
        let mut kept = Kept::default();
        let limit = Duration::from_secs(1);
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let mut quiet = BTreeSet::new();
            let found = metrics.found(&mut kept, &mut quiet, limit).await;
            assert!(
                quiet.contains(&("stuck".to_owned(), LOOKED_FOR.to_owned())),
                "{quiet:?}"
            );
            if found == [page("plain")] {
                break;
            }
            assert!(
                Instant::now() < until,
                "a stuck service held up another: {found:?}"
            );
        }
        // A look gives its answer just before its thread ends.
        let ended = async |kept: &mut Kept| {
            let key = ("plain".to_owned(), None);
            while (kept.looks.get_mut(&key).and_then(|l| l.pass.as_mut()))
                .is_some_and(Pass::running)
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        // One that can't be looked for, or whose config can't be read, is read where it was.
        let name = ("plain".to_owned(), String::new());
        let looked = ("plain".to_owned(), LOOKED_FOR.to_owned());
        for (state, quieted) in [
            (DENIED, Some(&looked)),
            (NAMED, None),
            (DENIED, Some(&looked)),
            (UNREAD, Some(&name)),
        ] {
            ended(&mut kept).await;
            plain.0.store(state, SeqCst);
            let mut quiet = BTreeSet::new();
            let found = metrics.found(&mut kept, &mut quiet, limit).await;
            assert_eq!(found, [page("plain")], "{state}");
            let ours: Vec<&Name> = quiet.iter().filter(|name| name.0 == "plain").collect();
            assert_eq!(ours, Vec::from_iter(quieted), "{state}");
            // One found again is news the next time it can't be looked for.
            assert_eq!(
                kept.silent.contains_key(&looked),
                state == DENIED,
                "{state}"
            );
        }
        assert_eq!(
            stuck.asked.load(SeqCst),
            1,
            "the first look holds its thread"
        );

        // One that is gone, or whose config names no page any more, is read no more and stays that
        // way. Only a service that isn't there is no news.
        let mut quiet = BTreeSet::new();
        for (state, reads, is_said) in [
            (GONE, 0, true),
            (UNREAD, 0, true),
            (NAMED, 1, false),
            (ABSENT, 0, false),
            (DENIED, 0, true),
        ] {
            ended(&mut kept).await;
            plain.0.store(state, SeqCst);
            quiet.clear();
            let found = metrics.found(&mut kept, &mut quiet, limit).await;
            assert_eq!(found.len(), reads, "{state}");
            let ours = quiet.iter().any(|name| name.0 == "plain");
            assert_eq!(ours, is_said, "{state}");
        }

        // A reload that names another config looks again, and one without it forgets it.
        let own = crate::config::ServiceOverride {
            config: Some("/etc/other".into()),
            ..Default::default()
        };
        metrics.discover.overrides.insert("stuck".into(), own);
        metrics.services.retain(|one| one.id() != "plain");
        let found = metrics
            .found(&mut kept, &mut quiet, Duration::from_millis(200))
            .await;
        assert_eq!(found, []);
        drop(free);
        let is_done = || stuck.asked.load(SeqCst) == 2;
        while !is_done() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(is_done(), "the new config was never looked for");
        // Its last look can be ending still, and goes at the next pass.
        let plain = ("plain".to_owned(), None);
        while kept.looks.contains_key(&plain) && Instant::now() < until {
            let limit = Duration::from_millis(50);
            metrics.found(&mut kept, &mut quiet, limit).await;
        }
        assert!(!kept.looks.contains_key(&plain));
    }

    /// Answers each request on one connection with the next of `answers`, and gives how many came.
    pub async fn collector(
        answers: &'static [&'static str],
    ) -> (String, tokio::task::JoinHandle<usize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            let mut came = 0;
            for status in answers {
                let next = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
                let Ok(Ok((mut stream, _))) = next else { break };
                came += 1;
                let mut asked = Vec::new();
                // The head says how long the body is.
                let (head, body) = loop {
                    let more = stream.read_buf(&mut asked).await.unwrap();
                    assert_ne!(more, 0, "the client went away");
                    let text = String::from_utf8_lossy(&asked).to_lowercase();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end].split("content-length: ").nth(1);
                        let length = length.and_then(|rest| rest.lines().next()?.parse().ok());
                        break (end + 4, length.unwrap_or(0));
                    }
                };
                while asked.len() < head + body {
                    let more = stream.read_buf(&mut asked).await.unwrap();
                    assert_ne!(more, 0, "the client went away");
                }
                let answer =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
            came
        });
        (endpoint, served)
    }

    #[tokio::test]
    async fn a_rejected_request_costs_its_own_service_and_a_down_collector_ends_the_pass() {
        for (answers, want) in [
            (&["400 Bad Request", "200 OK", "200 OK"][..], 3),
            (&["503 Service Unavailable", "200 OK", "200 OK"], 1),
        ] {
            let (endpoint, served) = collector(answers).await;
            let metrics = metrics(endpoint, Vec::new(), PathBuf::new());
            let mut kept = Kept::default();
            let requests = ["one", "two", "three"].map(|service| {
                let name = (service.to_owned(), String::new());
                let reading = Reading {
                    name,
                    resource: BTreeMap::new(),
                    points: vec![family("a", Instrument::Counter, &[("x", 1)])],
                    is_cut: false,
                    at: Instant::now(),
                    clock: SystemTime::now(),
                };
                reading.request(&mut lock(&kept.services)).unwrap()
            });
            metrics.send(requests.into(), &mut kept).await;
            let is_down = want == 1;
            assert_eq!(kept.refused, is_down, "{answers:?}");
            let rejected: Vec<Name> = (lock(&kept.services).iter())
                .filter(|(_, one)| one.refused)
                .map(|(name, _)| name.clone())
                .collect();
            let first = ("one".to_owned(), String::new());
            assert_eq!(rejected, if is_down { vec![] } else { vec![first] });
            // The starts of a request the collector didn't take don't stand.
            let took = ["one", "two", "three"].map(|service| {
                let name = (service.to_owned(), String::new());
                lock(&kept.services)[&name].starts.taken
            });
            assert_eq!(took, [false, !is_down, !is_down], "{answers:?}");
            drop(metrics);
            assert_eq!(served.await.unwrap(), want, "{answers:?}");
        }
    }

    /// A helper that crashes part way still gives what it answered before that.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_helper_that_crashes_keeps_the_answers_it_gave() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("helper");
        let answer = r#"{"target":1,"points":{"Err":"no page"},"dropped":{},"page":0,"age_ms":0}"#;
        let script = format!(
            "#!/bin/sh\ncat >/dev/null\necho '{answer}'\nprintf '{{\"target\":0,\\303'\nkill -9 $$\n"
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut metrics = metrics("http://127.0.0.1:9".into(), Vec::new(), program);
        let targets = [page("one"), page("two")];
        let answers = metrics.ask(&targets).await.unwrap();
        assert_eq!(answers.keys().copied().collect::<Vec<_>>(), [1]);
        assert_eq!(answers[&1].points, Err("no page".to_owned()));

        let name = |service: &str, at: &str| (service.to_owned(), at.to_owned());
        let resource = metrics.resource(&name("one", "x"));
        assert_eq!(resource["service.name"], "one");
        assert_eq!(resource["host.id"], "machine-1");
        assert!(!resource.contains_key("service.version"));
        for other in [name("two", "x"), name("one", "y")] {
            let other = metrics.resource(&other);
            assert_ne!(
                resource["service.instance.id"],
                other["service.instance.id"]
            );
        }

        // Each service with counters has a helper to itself, so all three are its first target.
        let counted = |name: &str| {
            let of = crate::service_metrics::counters::Counted::SqlServer(name.into());
            Target::counters("sqlserver", name, of)
        };
        let script = "#!/bin/sh\ncat >/dev/null\necho '{\"target\":0,\"points\":{\"Err\":\"busy\"},\"dropped\":{},\"page\":0,\"age_ms\":0}'\n";
        std::fs::write(&metrics.program, script).unwrap();
        let targets = [counted("a"), page("one"), counted("b"), page("two")];
        let answers = metrics.ask(&targets).await.unwrap();
        let mut places: Vec<usize> = answers.keys().copied().collect();
        places.sort_unstable();
        assert_eq!(places, [0, 1, 2]);

        metrics.program = dir.path().join("gone");
        assert!(metrics.ask(&targets).await.is_err());
        assert!(metrics.ask(&[]).await.unwrap().is_empty());
    }
}
