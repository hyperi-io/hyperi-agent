// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/source.rs
// Purpose:   A source that checks the host at start and each interval
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A source that checks the host at start and each interval.
//!
//! Before each scan it asks whether an administrator alone can change the config and the
//! program. Where that can't be shown, one summary says so and nothing is judged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::facts::{Fact, FactRequest, Found, Method, Unreadable};
use super::judge::{Device, FULL_EVERY, Scan};
use super::service::{OnHost, READING};
use super::state::{STREAMS, State, head_stream, no_state, rows_prefix};
use super::{Check, HostFiles, Loose, Plan, Read, Refusal, Set, Shared, site};
use crate::catalogue::Catalogue;
use crate::config::{ChecksSection, ServiceOverride};
use crate::cursor::{Cursor, Cursors, StreamId};
use crate::discover::Service;
use crate::platform::Platform;
use crate::record::{AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id, id_scope};
use crate::secret::{Distrust, Untrusted};
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::{hashes, product, tags};

const NAME: &str = "checks";
/// The least time between two scans, a restart included. It is over a second, so a clock being
/// slowed still gives each record of a check its own `time`.
const GAP: Duration = Duration::from_millis(1100);
/// The longest a scan can take, with the wait for an earlier one to end.
const LIMIT: Duration = Duration::from_mins(1);
/// The `checker_hash` of a program that could not read itself.
const NO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Reads the time.
pub type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// What the checks run on.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// The config's `checks` section.
    pub section: ChecksSection,
    /// The file the running config was read from, or None when policy or the environment is the
    /// whole config.
    pub config: Option<PathBuf>,
    /// The program's own file. None fails the trust check.
    pub program: Option<PathBuf>,
    /// This start of the agent, the same over a config reload.
    pub boot: String,
    /// SHA-256 of the program.
    pub checker_hash: Option<String>,
    /// The services discovery can find.
    pub catalogue: Catalogue,
    /// Where a site says a service's config is, by service.
    pub overrides: BTreeMap<String, ServiceOverride>,
    /// The services `leave_out` turns off, which the TLS checks pass over.
    pub left_out: BTreeSet<String>,
}

/// Sends what the checks find, at start and each interval.
#[derive(Clone)]
pub struct ChecksSource {
    settings: Arc<Settings>,
    platform: Arc<dyn Platform>,
    stamp: Interned<Stamp>,
    every: Duration,
    clock: Clock,
    /// What [`Self::loose`] found when the config was loaded, as a file put right since is not
    /// the one in use.
    loaded_loose: Option<(PathBuf, Distrust)>,
}

impl ChecksSource {
    /// Checks the host `platform` runs on.
    #[must_use]
    pub fn new(
        settings: Settings,
        platform: Arc<dyn Platform>,
        host: Host,
        agent: AgentInfo,
    ) -> Self {
        let mut me = Self {
            every: Duration::from_secs(settings.section.interval_secs),
            settings: Arc::new(settings),
            platform,
            stamp: Interned::new(Stamp {
                host,
                agent,
                source: SourceInfo {
                    kind: "agent".into(),
                    name: NAME.into(),
                },
            }),
            clock: Arc::new(OffsetDateTime::now_utc),
            loaded_loose: None,
        };
        if me.is_on(Set::Tls) || me.is_on(Set::Site) {
            me.loaded_loose = me.loose();
        }
        me
    }

    /// Scans each `every`, with the config's interval still the one reported.
    #[must_use]
    pub const fn every(mut self, every: Duration) -> Self {
        self.every = every;
        self
    }

    /// Takes the time from `clock`.
    #[must_use]
    pub fn clocked(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Whether more than an administrator may have controlled a file in use as it was loaded, so
    /// no scan judges anything until the config is loaded again.
    #[must_use]
    pub const fn is_untrusted(&self) -> bool {
        self.loaded_loose.is_some()
    }

    /// How long until the results of a set are due again in full, none where that came while the
    /// scan begun at `begun` ran.
    fn until_full(&self, cursors: &Cursors, begun: OffsetDateTime) -> Option<Duration> {
        let now = (self.clock)();
        let sets = [Set::Tls, Set::Site].into_iter();
        let sets = sets.filter(|set| self.is_on(*set));
        let states = sets.filter_map(|set| State::from_cursors(set, cursors, now));
        let due = states.map(|state| state.full + FULL_EVERY);
        // One that was due before it is of a set that couldn't be judged.
        let due = due.filter(|due| *due > begun).min()?;
        Some(Duration::try_from(due - now).unwrap_or_default())
    }

    fn is_on(&self, set: Set) -> bool {
        let section = &self.settings.section;
        match set {
            Set::Tls => section.tls.enabled,
            Set::Site => section.has_site_checks(),
        }
    }

    /// The first file in use that more than an administrator may control: the config, the
    /// program, then each site definition, which can say where a service's own config is.
    fn loose(&self) -> Option<(PathBuf, Distrust)> {
        let Settings {
            config,
            program,
            catalogue,
            ..
        } = &*self.settings;
        let Some(program) = program else {
            return Some((product::NAME.into(), Distrust::Unread));
        };
        let used = config.as_deref().into_iter().chain([program.as_path()]);
        used.chain(catalogue.site_files()).find_map(|path| {
            let Untrusted { why, detail } = self.platform.check_admin_only(path).err()?;
            tracing::warn!(path = %path.display(), error = %detail, "the checks do not run: an administrator may not control this file alone");
            Some((path.to_owned(), why))
        })
    }
}

impl Source for ChecksSource {
    fn name(&self) -> &'static str {
        NAME
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0.starts_with(STREAMS)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let me = self.clone();
        tokio::spawn(async move {
            let failed = |message: String| SourceError {
                source_name: NAME.into(),
                message,
            };
            let SourceCtx {
                mut cursors,
                out,
                shutdown,
                start_no,
                registry,
                ..
            } = ctx;
            let mut runner = None;
            let mut next = Instant::now() + GAP;
            while [Set::Tls, Set::Site]
                .iter()
                .any(|set| me.is_on(*set) || has_results(*set, &cursors))
            {
                tokio::select! {
                    () = shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep_until(next) => {}
                }
                next = Instant::now() + me.every.max(GAP);
                let ready = if let Some(ready) = &runner {
                    Arc::clone(ready)
                } else {
                    let source = me.clone();
                    let made = tokio::task::spawn_blocking(move || Runner::new(source));
                    let made = tokio::select! {
                        () = shutdown.cancelled() => return Ok(()),
                        made = made => made.map_err(|e| failed(abnormal(&e)))?,
                    };
                    Arc::new(made.map_err(failed)?)
                };
                runner = Some(Arc::clone(&ready));
                let begun = (me.clock)();
                let scan = in_time(LIMIT, &ready, registry.checking(), cursors.clone());
                let scanned = tokio::select! {
                    () = shutdown.cancelled() => return Ok(()),
                    scanned = scan => scanned,
                };
                let sent = match scanned {
                    Ok((after, sent)) => {
                        cursors = after;
                        sent
                    }
                    Err(why) => {
                        tracing::warn!("the checks gave up on a scan: {why}");
                        ready.unfinished(&mut cursors, &why)
                    }
                };
                if let Some(left) = me.until_full(&cursors, begun) {
                    next = next.min(Instant::now() + left.max(GAP));
                }
                for (stream, record, cursor) in sent {
                    let envelope = Envelope {
                        stream,
                        record,
                        cursor,
                        start_no,
                    };
                    tokio::select! {
                        () = shutdown.cancelled() => return Ok(()),
                        sent = out.send(envelope) => if sent.is_err() {
                            return Ok(());
                        },
                    }
                }
            }
            shutdown.cancelled().await;
            Ok(())
        })
    }
}

/// What a scan sent and the cursors after it, or why it did not end within `limit`. It holds
/// `slot` until its thread ends.
async fn in_time(
    limit: Duration,
    runner: &Arc<Runner>,
    slot: Arc<tokio::sync::Mutex<()>>,
    mut held: Cursors,
) -> Result<(Cursors, Vec<Sent>), String> {
    let late = tokio::time::sleep(limit);
    tokio::pin!(late);
    let slot = tokio::select! {
        slot = slot.lock_owned() => slot,
        () = &mut late => return Err("an earlier scan has not ended".into()),
    };
    let runner = Arc::clone(runner);
    let scan = tokio::task::spawn_blocking(move || {
        let sent = runner.scan(&mut held);
        drop(slot);
        sent.map(|sent| (held, sent))
    });
    tokio::select! {
        scanned = scan => scanned.unwrap_or_else(|e| Err(abnormal(&e))),
        () = &mut late => {
            let seconds = limit.as_secs();
            Err(format!("reading the host's settings took over {seconds} seconds"))
        }
    }
}

fn abnormal(error: &tokio::task::JoinError) -> String {
    format!("a scan ended abnormally: {error}")
}

/// Whether a scan of `set` left results.
fn has_results(set: Set, cursors: &Cursors) -> bool {
    let prefix = rows_prefix(set);
    cursors.keys().any(|stream| stream.0.starts_with(&prefix))
}

/// One envelope's stream, record and cursor.
type Sent = (StreamId, Option<Record>, Cursor);

/// What every scan of one start shares.
struct Runner {
    source: ChecksSource,
    shared: Shared,
    plans: [Result<Plan, Box<Refusal>>; 2],
    /// The host by what the agent already knows, until `device` is read.
    known: Device,
    device: OnceLock<Device>,
    services: OnceLock<Vec<Arc<dyn Service>>>,
}

impl Runner {
    fn new(source: ChecksSource) -> Result<Self, String> {
        let shared = Shared::built_in()?;
        let section = &source.settings.section;
        // With the TLS checks off, a profile only names the results that go.
        let unused = ChecksSection::default().tls.profile;
        let is_on = source.is_on(Set::Tls);
        let tls = Plan::tls(&shared, &section.tls.profile);
        let plans = [
            tls.or_else(|refusal| {
                if is_on {
                    Err(refusal)
                } else {
                    Plan::tls(&shared, &unused)
                }
            }),
            Plan::site(&shared, &section.site, hashes::value_hash(&section.site)),
        ];
        let Host { name, os, .. } = &source.stamp.host;
        Ok(Self {
            known: Device::new(name, host_id(&source.stamp.host), os, os),
            device: OnceLock::new(),
            services: OnceLock::new(),
            source,
            shared,
            plans,
        })
    }

    /// Reads what every scan needs of the host, once.
    fn set_up(&self) -> Result<(), String> {
        let ChecksSource {
            platform,
            settings,
            stamp,
            ..
        } = &self.source;
        let host = &stamp.host;
        self.device.get_or_init(|| {
            let name = platform.device_name(&host.name);
            Device::new(&name, host_id(host), &os_name(), &host.os)
        });
        if self.services.get().is_none() {
            let services = platform.checked_services(&settings.catalogue);
            let services = services.map_err(|e| e.to_string())?;
            self.services.get_or_init(|| services);
        }
        Ok(())
    }

    /// Checks each set that is on, and a last time each that went off with results left. Moves
    /// `cursors` on to what the pipeline holds once it has delivered what is returned.
    fn scan(&self, cursors: &mut Cursors) -> Result<Vec<Sent>, String> {
        // The two sets share the time a scan has.
        let ends = std::time::Instant::now() + READING;
        self.set_up()?;
        let now = (self.source.clock)();
        let loaded = self.source.loaded_loose.clone();
        let loose = loaded.or_else(|| self.source.loose());
        let loose = loose.as_ref().map(|(path, why)| Loose { path, why: *why });
        let mut out = Vec::new();
        for (set, plan) in [Set::Tls, Set::Site].into_iter().zip(&self.plans) {
            let on = self.source.is_on(set);
            if !on && !has_results(set, cursors) {
                continue;
            }
            let from = out.len();
            let uid = self.scan_uid(set, now);
            let refused = match (loose, plan) {
                (Some(loose), _) => Some(self.at(now, &uid).untrusted(&self.shared, set, loose)),
                (None, Err(refusal)) => {
                    let before = State::from_cursors(set, cursors, now);
                    Some(self.at(now, &uid).refused(refusal, before.as_ref()))
                }
                (None, Ok(plan)) => {
                    self.judge(set, plan, on, (now, ends), cursors, &mut out);
                    None
                }
            };
            if let Some(summary) = refused.filter(|_| on) {
                let head = head_stream(set);
                let cursor = cursors.get(&head).cloned().unwrap_or_else(no_state);
                out.push((head, Some(self.record(now, summary)), cursor));
            }
            for (stream, _, cursor) in &out[from..] {
                if cursor.is_forget() {
                    cursors.remove(stream);
                } else {
                    cursors.insert(stream.clone(), cursor.clone());
                }
            }
        }
        Ok(out)
    }

    /// One summary for each set that is on, of a scan that did not end in time and `why`. The
    /// results stay.
    fn unfinished(&self, cursors: &mut Cursors, why: &str) -> Vec<Sent> {
        let now = (self.source.clock)();
        let sets = [Set::Tls, Set::Site].into_iter();
        let sent = sets.filter(|set| self.source.is_on(*set)).map(|set| {
            let uid = self.scan_uid(set, now);
            let scan = self.at(now, &uid);
            let summary = scan.unfinished(&self.shared, set, why);
            let head = head_stream(set);
            let cursor = cursors.entry(head.clone()).or_insert_with(no_state);
            (head, Some(self.record(now, summary)), cursor.clone())
        });
        sent.collect()
    }

    /// Reads the facts of `set` and adds what the judge makes of them to `out`. A set that is
    /// off has no facts, so each of its results goes away.
    fn judge(
        &self,
        set: Set,
        plan: &Plan,
        on: bool,
        (now, ends): (OffsetDateTime, std::time::Instant),
        cursors: &Cursors,
        out: &mut Vec<Sent>,
    ) {
        let request = match set {
            Set::Tls => FactRequest::Tls {
                shared: &self.shared,
            },
            Set::Site => FactRequest::Site(&plan.written),
        };
        let mut facts = Vec::new();
        if on {
            facts = self.source.platform.check_facts(&request);
            if set == Set::Tls {
                let left_out = &self.source.settings.left_out;
                let kept: Vec<_> = (self.services.get().into_iter().flatten())
                    .filter(|service| !left_out.contains(service.id()))
                    .cloned()
                    .collect();
                facts = self.on_host(ends, &kept, |host| host.tls_facts(&self.shared, facts));
            } else {
                let own =
                    |host: &OnHost<'_>| site::service_facts(&plan.written, &self.shared, host);
                let found = self.services.get().map_or(&[][..], Vec::as_slice);
                facts.extend(self.on_host(ends, found, own));
            }
            unread(&plan.written, &mut facts);
        }
        let before = State::from_cursors(set, cursors, now);
        let uid = self.scan_uid(set, now);
        let judged = (self.at(now, &uid)).judge(&self.shared, plan, &facts, before.as_ref());
        let prefix = rows_prefix(set);
        let mut rows: BTreeMap<StreamId, Cursor> = (judged.state.results.iter())
            .map(|(row, outcome)| (StreamId(format!("{prefix}{row}")), outcome.cursor()))
            .collect();
        for (row, record) in judged.records {
            let stream = StreamId(format!("{prefix}{row}"));
            let cursor = rows.remove(&stream).unwrap_or_else(Cursor::forget);
            out.push((stream, Some(self.record(now, record)), cursor));
        }
        // A result with nothing to say still moves on when its target is renamed, and one left
        // by a state that counts as none is dropped.
        for (stream, held) in cursors.iter().filter(|(s, _)| s.0.starts_with(&prefix)) {
            match rows.remove(stream) {
                Some(cursor) if cursor != *held => out.push((stream.clone(), None, cursor)),
                Some(_) => {}
                None if out.iter().any(|(told, ..)| told == stream) => {}
                None => out.push((stream.clone(), None, Cursor::forget())),
            }
        }
        let summary = self.record(now, judged.summary);
        out.push((head_stream(set), Some(summary), judged.state.head()));
    }

    fn scan_uid(&self, set: Set, now: OffsetDateTime) -> String {
        let at = now.unix_timestamp_nanos().to_le_bytes();
        derive_id(&[
            self.source.settings.boot.as_bytes(),
            set.as_str().as_bytes(),
            &at,
        ])
    }

    /// What `ask` gets from the services `found` on this host.
    fn on_host(
        &self,
        ends: std::time::Instant,
        found: &[Arc<dyn Service>],
        ask: impl FnOnce(&OnHost<'_>) -> Vec<Fact>,
    ) -> Vec<Fact> {
        ask(&OnHost {
            live: self.source.settings.section.tls.live,
            found,
            overrides: &self.source.settings.overrides,
            files: &HostFiles,
            packages: &|names| self.source.platform.packages(names),
            is_running: &|service| {
                let platform = &self.source.platform;
                platform.is_running(&service.processes, &service.owners)
            },
            ends,
        })
    }

    fn at<'a>(&'a self, now: OffsetDateTime, scan_uid: &'a str) -> Scan<'a> {
        let settings = &self.source.settings;
        Scan {
            now,
            boot: &settings.boot,
            interval_secs: settings.section.interval_secs,
            scan_uid,
            checker_hash: settings.checker_hash.as_deref().unwrap_or(NO_HASH),
            product: (product::NAME, crate::VERSION),
            device: self.device.get().unwrap_or(&self.known),
        }
    }

    fn record(&self, now: OffsetDateTime, event: Value) -> Record {
        let part = |path: &str| event.pointer(path).and_then(Value::as_str);
        let scan = part("/report/scan_uid").unwrap_or_default();
        let finding = part("/finding_info/uid").unwrap_or_default();
        Record {
            id: derive_id(&[
                id_scope(&self.source.stamp.host).as_bytes(),
                STREAMS.as_bytes(),
                scan.as_bytes(),
                finding.as_bytes(),
            ]),
            time: Some(now.truncate_to_second()),
            collected: OffsetDateTime::now_utc(),
            stamp: self.source.stamp,
            labels: Interned::default(),
            tags: tags::sources().agent_checks.into(),
            sequence: None,
            threat: None,
            event,
        }
    }
}

/// Adds an unreadable fact for each of `checks`, a site's own, that no reader answered, so it is
/// told as unknown and never left out.
fn unread(checks: &[Check], facts: &mut Vec<Fact>) {
    for check in checks {
        if facts.iter().any(|fact| fact.check == check.id) {
            continue;
        }
        let method = match &check.read {
            Some(Read::Registry(_)) => Method::Registry,
            Some(Read::Service(_)) => Method::Api,
            _ => Method::Config,
        };
        let why = Found::Unreadable(Unreadable::Error);
        let target = check.site_target();
        facts.extend(target.map(|target| Fact::new(target, &*check.id, method, why)));
    }
}

fn host_id(host: &Host) -> &str {
    host.id.as_deref().unwrap_or(&host.name)
}

/// The OS with its version, such as `Ubuntu 24.04`.
fn os_name() -> String {
    use sysinfo::System;
    let named = if cfg!(target_os = "linux") {
        let version = System::os_version().map(|version| format!(" {version}"));
        System::name().map(|name| name + &version.unwrap_or_default())
    } else {
        System::long_os_version()
    };
    named.unwrap_or_else(|_| std::env::consts::OS.to_owned())
}
