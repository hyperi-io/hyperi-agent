// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/mod.rs
// Purpose:   Reads the figures of the services on this host, in a process of its own
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Reads the figures of the services on this host, in a process of its own.
//!
//! Each pass the agent runs `hyperi-agent service-metrics` for its pages, and once more for each
//! service with counters. It writes the targets to its input and reads a line for each as it
//! answers. Windows loads each counter's DLL into the process that reads it, and a page is
//! written by whoever holds the port, so neither is read in the agent.

pub mod counters;
mod exposition;
mod fetch;
pub(crate) mod pages;
mod status;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

pub use fetch::Page;
pub(crate) use fetch::shown_page;

use crate::catalogue::Catalogue;
use crate::config::{DiscoverSection, ScrapeSection, ServiceMetricsSection};
use crate::discover::{Installed, Missing, Service};
use crate::metrics::request::Points;
use crate::pass::Pass;
use crate::platform::Platform;
use counters::Counted;

/// The most the targets the helper is given may total.
const MOST_INPUT: u64 = 1 << 20;

/// The most points of one service in a pass.
pub(crate) const MOST_POINTS: usize = 2000;

/// The most one target's answer may hold.
pub(crate) const MOST_ANSWER: usize = 4 << 20;

/// The most services read on one host.
pub(crate) const MOST_TARGETS: usize = 200;

/// The most characters of a page's address, so that a helper's targets fit in what it reads.
pub(crate) const MOST_URL: usize = 2000;

/// How long the services' configs have to be found and read.
pub(crate) const FIND_LIMIT: Duration = Duration::from_secs(10);

/// Why a point past the most a service may send is left out.
pub(crate) const TOO_MANY: &str = "too_many_points";

/// What a page holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PageFormat {
    /// nginx's `stub_status`.
    StubStatus,
    /// Apache's `server-status?auto`.
    ServerStatus,
    /// The Prometheus text format.
    Prometheus,
}

/// Where a service's figures are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Where {
    /// The first of these pages that answers.
    Pages(PageFormat, Vec<Page>),
    /// Windows performance counters.
    Counters(Counted),
}

/// One service to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Its `service.name`.
    pub service: String,
    /// Tells it from another of the same service on this host.
    pub endpoint: String,
    /// Where its figures are read.
    pub from: Where,
}

impl Target {
    /// `service` at `pages`, of which there is one at least.
    #[must_use]
    pub fn pages(service: &str, format: PageFormat, pages: Vec<Page>) -> Self {
        Self {
            service: service.to_owned(),
            endpoint: pages.first().map_or_default(Page::name),
            from: Where::Pages(format, pages),
        }
    }

    /// `service`'s performance counters, for the copy called `instance` when it has a name.
    #[must_use]
    pub fn counters(service: &str, instance: &str, counted: Counted) -> Self {
        Self {
            service: service.to_owned(),
            endpoint: instance.to_owned(),
            from: Where::Counters(counted),
        }
    }

    /// Every name its figures can go out under, by the page that answers.
    pub(crate) fn endpoints(&self) -> impl Iterator<Item = String> {
        let pages: &[Page] = match &self.from {
            Where::Pages(PageFormat::Prometheus, pages) => pages,
            Where::Pages(..) | Where::Counters(_) => &[],
        };
        std::iter::once(self.endpoint.clone()).chain(pages.iter().map(Page::name))
    }

    /// The name its figures go out under when its page `n` answered. Two processes can share a
    /// port, one at each loopback address, and their counts aren't one count. The status pages of
    /// nginx or Apache are one server's, whichever answers.
    pub(crate) fn endpoint_of(&self, n: usize) -> String {
        match &self.from {
            Where::Pages(PageFormat::Prometheus, pages) => pages.get(n).map(Page::name),
            Where::Pages(..) | Where::Counters(_) => None,
        }
        .unwrap_or_else(|| self.endpoint.clone())
    }
}

/// How many points were left out, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Dropped(pub(crate) BTreeMap<&'static str, u64>);

impl Dropped {
    pub(crate) fn add(&mut self, reason: &'static str) {
        self.add_many(reason, 1);
    }

    pub(crate) fn add_many(&mut self, reason: &'static str, points: usize) {
        *self.0.entry(reason).or_default() += u64::try_from(points).unwrap_or(u64::MAX);
    }
}

/// What the helper says of one target, on a line of its own.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Answer {
    /// Its place among the targets.
    pub(crate) target: usize,
    pub(crate) points: Result<Points, String>,
    pub(crate) dropped: BTreeMap<String, u64>,
    /// Why the points aren't all it has.
    pub(crate) lacks: Option<String>,
    /// Which of the target's pages answered.
    pub(crate) page: usize,
    /// How long before this was written its figures were read, in milliseconds.
    pub(crate) age_ms: u64,
}

/// Runs the helper: reads the targets on `input`, and writes each answer to `output` as it comes.
///
/// # Errors
///
/// The input isn't a list of targets, or the output is gone.
pub async fn helper(
    platform: Arc<dyn Platform>,
    input: impl Read + Send + 'static,
    mut output: impl Write,
) -> std::io::Result<()> {
    // Off the runtime's threads, so an input that never ends leaves the caller's limit working.
    let read_all = tokio::task::spawn_blocking(move || {
        let mut text = String::new();
        input.take(MOST_INPUT).read_to_string(&mut text)?;
        Ok::<_, std::io::Error>(text)
    });
    let text = read_all.await.map_err(std::io::Error::other)??;
    let targets: Vec<Target> = serde_json::from_str(&text)?;
    let mut asked = JoinSet::new();
    for (n, target) in targets.into_iter().enumerate() {
        let platform = Arc::clone(&platform);
        asked.spawn(async move {
            let mut dropped = Dropped::default();
            let mut came = Came {
                page: 0,
                at: Instant::now(),
                lacks: None,
            };
            let points = read(target.from, platform, &mut dropped, &mut came).await;
            Answer {
                target: n,
                points,
                page: came.page,
                lacks: came.lacks,
                age_ms: u64::try_from(came.at.elapsed().as_millis()).unwrap_or(u64::MAX),
                dropped: (dropped.0.into_iter())
                    .map(|(reason, points)| (reason.to_owned(), points))
                    .collect(),
            }
        });
    }
    while let Some(answer) = asked.join_next().await {
        // One that panicked has no answer, which the agent sees.
        let Ok(answer) = answer else { continue };
        output.write_all(&line(answer)?)?;
        output.flush()?;
    }
    Ok(())
}

/// `answer` as a line. One that can't be written, or is too long, is that target's error alone.
pub(crate) fn line(mut answer: Answer) -> serde_json::Result<Vec<u8>> {
    let mut line = match serde_json::to_vec(&answer) {
        Ok(line) if line.len() < MOST_ANSWER => line,
        written => {
            let why =
                written.map_or_else(|e| e.to_string(), |_| "it gives too much text".to_owned());
            answer.points = Err(why);
            serde_json::to_vec(&answer)?
        }
    };
    line.push(b'\n');
    Ok(line)
}

/// Leaves out every family from the first that doesn't fit in `most` points, as part of one reads
/// as a service that lost some of its series.
pub(crate) fn fit(points: &mut Points, most: usize, dropped: &mut Dropped) {
    let (mut left, mut lost, mut full) = (most, 0, false);
    points.retain(|family| {
        let size = family.points.len();
        full |= size > left;
        if full {
            lost += size;
        } else {
            left -= size;
        }
        !full
    });
    if lost > 0 {
        dropped.add_many(TOO_MANY, lost);
    }
}

/// Which page a target's figures came from, when, and why they aren't all.
struct Came {
    page: usize,
    at: Instant,
    lacks: Option<String>,
}

async fn read(
    from: Where,
    platform: Arc<dyn Platform>,
    dropped: &mut Dropped,
    came: &mut Came,
) -> Result<Points, String> {
    match from {
        Where::Pages(format, pages) => read_pages(format, &pages, dropped, came).await,
        Where::Counters(counted) => {
            let read = move || {
                let mut lost = Dropped::default();
                let (values, lacks) = platform.counters(&counted.paths())?;
                let at = Instant::now();
                let mut points = counted.points(values, &mut lost);
                if points.is_empty() {
                    let none = || "Windows has none of its performance counters".to_owned();
                    return Err(lacks.unwrap_or_else(none));
                }
                fit(&mut points, MOST_POINTS, &mut lost);
                Ok((points, lost, lacks, at))
            };
            let answer = tokio::task::spawn_blocking(read).await;
            let (points, lost, lacks, at) = answer.unwrap_or_else(|e| Err(e.to_string()))?;
            *dropped = lost;
            (came.lacks, came.at) = (lacks, at);
            Ok(points)
        }
    }
}

/// The figures of the first of `pages` that has any.
async fn read_pages(
    format: PageFormat,
    pages: &[Page],
    dropped: &mut Dropped,
    came: &mut Came,
) -> Result<Points, String> {
    let mut why = Vec::new();
    let until = Instant::now() + fetch::LIMIT;
    for (n, page) in pages.iter().enumerate() {
        // What is left is shared, so one that hangs leaves time for the next.
        let left = until.saturating_duration_since(Instant::now());
        let share = left / u32::try_from(pages.len() - n).unwrap_or(1);
        let text = match fetch::get(page, share).await {
            Ok(text) => text,
            Err(e) => {
                why.push(e);
                continue;
            }
        };
        *came = Came {
            page: n,
            at: Instant::now(),
            lacks: None,
        };
        // Those of the last page read stand, so none is counted twice.
        *dropped = Dropped::default();
        match parse(format, &text, dropped) {
            Ok(mut points) => {
                fit(&mut points, MOST_POINTS, dropped);
                if !points.is_empty() {
                    return Ok(points);
                }
                let at = shown_page(&page.name());
                why.push(format!(
                    "{at}: its first metric has over {MOST_POINTS} points"
                ));
            }
            Err(e) => why.push(format!("{}: {e}", shown_page(&page.name()))),
        }
    }
    if why.is_empty() {
        why.push("it has no page to ask for".to_owned());
    }
    Err(why.join(", then "))
}

pub(crate) fn parse(
    format: PageFormat,
    page: &str,
    dropped: &mut Dropped,
) -> Result<Points, String> {
    match format {
        PageFormat::StubStatus => {
            status::nginx(page).ok_or_else(|| "it isn't a stub_status page".to_owned())
        }
        PageFormat::ServerStatus => status::apache(page, SystemTime::now())
            .ok_or_else(|| "it isn't a server-status?auto page".to_owned()),
        PageFormat::Prometheus => exposition::families(page, dropped),
    }
}

/// Each installed copy of a service by its name, empty for the only one, and what to read or why
/// there is nothing.
pub(crate) type Copies = Vec<(String, Result<Target, Missing>)>;

/// What the endpoints `section` lists have to read.
pub(crate) fn scraped(section: &ServiceMetricsSection) -> impl Iterator<Item = Target> {
    section.scrape.iter().filter_map(ScrapeSection::target)
}

/// The services this OS has metrics of, and why a definition has none.
#[derive(Default)]
pub struct Measured {
    /// Those to look for on this host.
    pub services: Vec<Arc<dyn Service>>,
    /// Each definition that can't be used.
    pub refused: Vec<String>,
    /// Each site definition that takes the place of one with metrics and names none.
    pub unnamed: Vec<String>,
}

impl Measured {
    /// The services of `catalogue` but those `discover` leaves out. A definition that can't be
    /// used costs its own service alone.
    #[must_use]
    pub fn of(platform: &dyn Platform, catalogue: &Catalogue, discover: &DiscoverSection) -> Self {
        let mut measured = Self::default();
        let here = (catalogue.entries().iter())
            .filter(|entry| entry.os == std::env::consts::OS)
            .filter(|entry| !discover.exclude.contains(&entry.id))
            .filter(|entry| !discover.left_out.contains(&entry.id));
        for entry in here {
            let (id, origin) = (&entry.id, &entry.origin);
            if entry.loses_metrics {
                let why = "takes the place of the agent's own definition and has no `metrics`";
                measured.unnamed.push(format!("{id}: {origin} {why}"));
            }
            if entry.definition.metrics.is_none() {
                continue;
            }
            // As the checks look for one, which never guess at a config.
            match platform.checked_services(&catalogue.only(id)) {
                Ok(services) => measured.services.extend(services),
                Err(e) => measured.refused.push(format!("{id}: {e}")),
            }
        }
        measured
    }
}

/// The `services` to look for, each with the config the user names for it.
pub(crate) fn wanted<'a>(
    services: &'a [Arc<dyn Service>],
    discover: &'a DiscoverSection,
) -> impl Iterator<Item = (&'a Arc<dyn Service>, Option<PathBuf>)> {
    services.iter().map(|service| {
        let own = discover.overrides.get(service.id());
        (service, own.and_then(|own| own.config.clone()))
    })
}

/// What `service` has to read on this host, or why none of it was found.
fn copies_of(service: &dyn Service, config: Option<&Path>) -> Result<Copies, Missing> {
    let copies = service.installed()?.into_iter();
    let one = |copy: Installed| {
        let target = service.metrics(&copy, config)?.and_then(checked);
        Some((copy.instance.unwrap_or_default(), target))
    };
    Ok(copies.filter_map(one).collect())
}

/// `target`, unless a page's address can't be asked for or logged.
fn checked(target: Target) -> Result<Target, Missing> {
    let Where::Pages(_, pages) = &target.from else {
        return Ok(target);
    };
    for page in pages {
        if page.path.chars().count() + page.host.chars().count() > MOST_URL {
            let why = format!("its status page's address is over {MOST_URL} characters");
            return Err(Missing::sure(why));
        }
    }
    Ok(target)
}

/// Looks for `service` on a thread of its own, as its config can be on a share that never answers.
pub(crate) fn look(
    service: &Arc<dyn Service>,
    config: Option<PathBuf>,
    tell: impl FnOnce(Result<Copies, Missing>) + Send + 'static,
) -> Pass {
    let service = Arc::clone(service);
    Pass::spawn("service-metrics", move || {
        tell(copies_of(service.as_ref(), config.as_deref()));
    })
}

/// Why a service whose lookup didn't end has no metrics.
pub(crate) fn unread() -> String {
    let limit = FIND_LIMIT.as_secs();
    format!("its config wasn't read in {limit} seconds")
}

/// Leaves the most targets one pass reads, and says so when that drops any.
pub(crate) fn cut(targets: &mut Vec<Target>) -> Option<String> {
    let is_over = targets.len() > MOST_TARGETS;
    targets.truncate(MOST_TARGETS);
    is_over.then(|| format!("only the first {MOST_TARGETS} are read"))
}

/// What the agent would read on this host, one line each, for `validate --explain`.
#[must_use]
pub fn explain(
    section: &ServiceMetricsSection,
    measured: &Measured,
    discover: &DiscoverSection,
) -> Vec<String> {
    let mut looks: Vec<_> = wanted(&measured.services, discover)
        .map(|(service, config)| {
            let (tell, told) = mpsc::channel();
            let pass = look(service, config, move |copies| {
                let _ = tell.send(copies);
            });
            (service.id(), told, pass)
        })
        .collect();
    // The agent takes them by name, which says what the most targets leave out.
    looks.sort_by_key(|(id, ..)| *id);
    let until = Instant::now() + FIND_LIMIT;
    let read = |target: &Target| {
        let place = match &target.from {
            Where::Pages(..) => shown_page(&target.endpoint),
            Where::Counters(_) => "performance counters".to_owned(),
        };
        format!("metrics: {} from {place}", target.service)
    };
    let (mut found, mut without): (Vec<Target>, Vec<String>) = (Vec::new(), Vec::new());
    for why in measured.refused.iter().chain(&measured.unnamed) {
        without.push(format!("no metrics: {why}"));
    }
    for (id, told, _pass) in looks {
        let left = until.saturating_duration_since(Instant::now());
        let Ok(copies) = told.recv_timeout(left) else {
            without.push(format!("no metrics: {id}: {}", unread()));
            continue;
        };
        let copies = copies.unwrap_or_else(|why| {
            without.push(format!("no metrics: {id}: {why}"));
            Copies::new()
        });
        for (_, target) in copies {
            match target {
                Ok(target) if found.contains(&target) => {}
                Ok(target) => found.push(target),
                Err(none) => without.push(format!("no metrics: {id}: {}", none.why)),
            }
        }
    }
    let mut targets: Vec<Target> = scraped(section).chain(found).collect();
    without.extend(cut(&mut targets).map(|why| format!("no metrics: {why}")));
    let mut lines: Vec<String> = targets.iter().map(read).collect();
    lines.append(&mut without);
    lines
}

impl ScrapeSection {
    /// What to read, or None when `url` isn't a page on this host. The config check says which.
    pub(crate) fn target(&self) -> Option<Target> {
        let pages = loopback_pages(&self.url).ok()?;
        Some(Target::pages(&self.name, PageFormat::Prometheus, pages))
    }
}

/// The page `url` is, at each loopback address it can mean.
///
/// # Errors
///
/// Why it isn't a page on this host.
pub(crate) fn loopback_pages(url: &str) -> Result<Vec<Page>, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if parsed.scheme() != "http" {
        return Err("only an http:// url is read, as a loopback address has no certificate".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("it can't hold a user or a password".into());
    }
    if parsed.fragment().is_some() {
        return Err("it can't have a fragment, the part after a #".into());
    }
    let host = parsed.host_str().unwrap_or_default();
    let ips: Vec<IpAddr> = if host == "localhost" {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else {
        let ip = host.trim_start_matches('[').trim_end_matches(']').parse();
        ip.ok().filter(IpAddr::is_loopback).into_iter().collect()
    };
    if ips.is_empty() {
        return Err(
            "only a service on this host is read: use localhost, 127.0.0.1 or [::1]".into(),
        );
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let query = parsed.query().map(|q| format!("?{q}"));
    let path = format!("{}{}", parsed.path(), query.unwrap_or_default());
    let page = |ip| Page {
        at: SocketAddr::new(ip, port),
        host: format!("{host}:{port}"),
        path: path.clone(),
    };
    Ok(ips.into_iter().map(page).collect())
}

/// What a definition's `metrics` gives for the copy called `instance`. `config` finds its config,
/// which only a page is read out of.
pub(crate) fn target_of(
    from: crate::catalogue::definition::MetricsFrom,
    probe: &dyn crate::catalogue::Probe,
    instance: Option<&str>,
    config: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<Target, Missing> {
    use crate::catalogue::definition::MetricsFrom;
    let instance = instance.unwrap_or_default();
    Ok(match from {
        MetricsFrom::StubStatus => Target::pages(
            "nginx",
            PageFormat::StubStatus,
            pages::nginx(probe, &config()?)?,
        ),
        MetricsFrom::ServerStatus => Target::pages(
            "apache",
            PageFormat::ServerStatus,
            pages::apache(probe, &config()?)?,
        ),
        MetricsFrom::Iis => Target::counters("iis", instance, Counted::Iis),
        MetricsFrom::SqlServer => Target::counters(
            "sqlserver",
            instance,
            Counted::SqlServer(instance.to_owned()),
        ),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::metrics::request::{Attribute, Number};

    /// Each point as `name{attribute=value,...} value`.
    pub fn lines(points: &Points) -> Vec<String> {
        let mut out = Vec::new();
        for family in points {
            for point in &family.points {
                let label = |(key, value): &(std::borrow::Cow<'_, str>, Attribute)| match value {
                    Attribute::Text(text) => format!("{key}={text}"),
                    Attribute::Number(n) => format!("{key}=#{n}"),
                };
                let labels: Vec<String> = point.attributes.iter().map(label).collect();
                let value = match &point.value {
                    Number::Whole(n) => n.to_string(),
                    Number::Fraction(n) => format!("{n:?}"),
                    other => format!("{other:?}"),
                };
                out.push(format!("{}{{{}}} {value}", family.name, labels.join(",")));
            }
        }
        out
    }

    /// `sizes` families with that many points each.
    fn families(sizes: &[usize]) -> Points {
        let one = |(n, &size): (usize, &usize)| crate::metrics::request::Family {
            name: format!("m{n}").into(),
            instrument: crate::metrics::Instrument::Gauge,
            unit: "".into(),
            description: "".into(),
            points: vec![
                crate::metrics::request::Point {
                    attributes: Vec::new(),
                    value: Number::Whole(1),
                    from: None,
                };
                size
            ],
        };
        sizes.iter().enumerate().map(one).collect()
    }

    #[test]
    fn a_metric_that_does_not_fit_goes_whole_and_so_does_what_follows() {
        for (sizes, most, kept, lost) in [
            (&[2, 2][..], 4, 2, None),
            (&[2, 3, 1], 4, 1, Some(4)),
            (&[5], 4, 0, Some(5)),
            (&[], 4, 0, None),
        ] {
            let mut points = families(sizes);
            let mut dropped = Dropped::default();
            fit(&mut points, most, &mut dropped);
            assert_eq!(points.len(), kept, "{sizes:?}");
            assert_eq!(dropped.0.get(TOO_MANY).copied(), lost, "{sizes:?}");
        }
    }

    #[test]
    fn an_answer_that_cannot_be_sent_is_an_error_of_its_target_alone() {
        let answer = |points: Points| Answer {
            target: 3,
            points: Ok(points),
            dropped: BTreeMap::new(),
            lacks: None,
            page: 0,
            age_ms: 0,
        };
        let mut early = families(&[1]);
        early[0].points[0].from =
            SystemTime::UNIX_EPOCH.checked_sub(std::time::Duration::from_secs(1));
        let mut long = families(&[1]);
        long[0].description = "x".repeat(MOST_ANSWER).into();
        for (points, why) in [(early, "UNIX_EPOCH"), (long, "too much text")] {
            let line = line(answer(points)).unwrap();
            assert!(line.ends_with(b"\n") && line.len() < 1000);
            let got: Answer = serde_json::from_slice(&line).unwrap();
            assert_eq!(got.target, 3);
            assert!(got.points.unwrap_err().contains(why), "{why}");
        }
        let line = line(answer(families(&[2]))).unwrap();
        let got: Answer = serde_json::from_slice(&line).unwrap();
        assert_eq!(got.points, Ok(families(&[2])));
    }

    #[test]
    fn explain_names_the_targets_a_pass_reads_and_no_more() {
        let scrapes = |many: usize| ServiceMetricsSection {
            scrape: (0..many)
                .map(|n| ScrapeSection {
                    name: format!("s{n}"),
                    url: "http://127.0.0.1:1/x".into(),
                })
                .collect(),
            ..ServiceMetricsSection::default()
        };
        for (many, left_out) in [(MOST_TARGETS, false), (MOST_TARGETS + 1, true)] {
            let (measured, discover) = (Measured::default(), DiscoverSection::default());
            let lines = explain(&scrapes(many), &measured, &discover);
            let read = lines.iter().filter(|line| line.starts_with("metrics: "));
            assert_eq!(read.count(), MOST_TARGETS);
            let cut = "no metrics: only the first 200 are read";
            assert_eq!(lines.iter().any(|line| line == cut), left_out, "{many}");
        }
    }

    #[test]
    fn a_server_keeps_its_name_whichever_status_page_answers_and_a_scrape_goes_by_page() {
        let pages = loopback_pages("http://localhost:80/status").unwrap();
        assert_eq!(pages.len(), 2);
        for (format, names) in [
            (PageFormat::StubStatus, 1),
            (PageFormat::ServerStatus, 1),
            (PageFormat::Prometheus, 2),
        ] {
            let target = Target::pages("web", format, pages.clone());
            let answered: std::collections::BTreeSet<_> =
                (0..pages.len()).map(|n| target.endpoint_of(n)).collect();
            assert_eq!(answered.len(), names, "{format:?}");
            assert_eq!(answered, target.endpoints().collect(), "{format:?}");
        }
    }

    #[tokio::test]
    async fn the_first_page_with_figures_is_read_and_only_its_losses_count() {
        let answer = |page: &str| {
            let length = page.len();
            format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{page}").into_bytes()
        };
        let gone = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let nothing = answer("a NaN\nb NaN\n");
        let (gone, _asked) = fetch::tests::serve(gone).await;
        let (nothing, _asked) = fetch::tests::serve(nothing).await;
        let many: Vec<String> = (0..=MOST_POINTS)
            .map(|n| format!("m{{n=\"{n}\"}} 1\n"))
            .collect();
        let many = answer(&many.concat());
        let (alone, _asked) = fetch::tests::serve(many.clone()).await;
        let (many, _asked) = fetch::tests::serve(many).await;
        let (good, _asked) = fetch::tests::serve(answer("up 1\nc NaN\n")).await;
        let mut came = Came {
            page: 0,
            at: Instant::now(),
            lacks: None,
        };
        let mut dropped = Dropped::default();
        let pages = [gone.clone(), nothing, many, good];
        let points = read_pages(PageFormat::Prometheus, &pages, &mut dropped, &mut came).await;
        assert_eq!(lines(&points.unwrap()), ["up{} 1.0"]);
        assert_eq!(came.page, 3);
        assert_eq!(dropped.0, BTreeMap::from([("value", 1)]));

        // Nothing listens there any more.
        for (pages, why) in [
            (&[][..], "no page"),
            (&[gone], "127.0.0.1"),
            (&[alone], "its first metric has over 2000 points"),
        ] {
            let read = read_pages(PageFormat::Prometheus, pages, &mut dropped, &mut came).await;
            let got = read.unwrap_err();
            assert!(got.contains(why), "{why}: {got}");
        }
    }

    #[test]
    fn a_scrape_url_is_a_page_on_this_host_or_refused() {
        let pages = loopback_pages("http://localhost:9100/metrics?a=b").unwrap();
        let at: Vec<String> = pages.iter().map(Page::url).collect();
        assert_eq!(
            at,
            [
                "http://127.0.0.1:9100/metrics?a=b",
                "http://[::1]:9100/metrics?a=b"
            ]
        );
        assert_eq!(pages[0].host, "localhost:9100");
        let one = loopback_pages("http://[::1]/metrics").unwrap();
        assert_eq!((one.len(), one[0].at.port()), (1, 80));
        for (url, why) in [
            ("https://127.0.0.1/metrics", "http://"),
            ("http://10.0.0.1/metrics", "this host"),
            ("http://127.0.0.1.example.com/", "this host"),
            ("http://169.254.169.254/", "this host"),
            ("http://a:b@127.0.0.1/", "password"),
            ("/metrics", "relative"),
        ] {
            let got = loopback_pages(url).unwrap_err();
            assert!(got.contains(why), "{url}: {got}");
        }
        // Written another way, it is still this host.
        assert!(loopback_pages("http://2130706433/").is_ok());
    }
}
