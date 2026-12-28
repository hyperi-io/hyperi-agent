// Project:   hyperi-agent
// File:      crates/agent-core/src/route.rs
// Purpose:   Location routes: send through the first route whose proof holds, else hold
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Location routes: ordered ways to reach one destination, each used only while its proof
//! holds. With none proven the agent holds, and every cursor stays where it is.
//!
//! A `verified` proof is a TLS handshake that trusts the route's pinned CA files and nothing
//! else, so a hijacked DNS answer, a captive portal or a TLS-inspecting proxy fails it. A
//! `checked` proof is the default gateway's MAC and the host's subnet matching the config, plus
//! a TCP connect the destination accepts. A `static` route is never probed.
//!
//! When a TLS proof fails and no route is `verified`, the route's name is looked up again over
//! DNS over HTTPS. A different address that passes the proof is used and the hijack logged. The
//! same address means the path is intercepted, and no answer means a captive portal, so the
//! route holds.

use std::collections::HashSet;
use std::io;
use std::mem::DropGuard;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use reqwest::Url;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::{
    Checker, ConfigError, OtlpProtocolSection, SinkSection, SyslogTransport, TlsSection, names_port,
};
use crate::dns::{self, Doh};
use crate::http_sink::TlsSettings;
use crate::pipeline::jittered;
use crate::record::Record;
use crate::sink::{Delivery, DeliveryFuture, ReadyFuture, Sink};

/// Ordered routes to one destination.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct RoutesSection {
    /// Tried in order: records go through the first route whose proof holds, and with none the
    /// agent holds.
    pub routes: Vec<RouteSection>,
    /// On a network the OS reports as metered: `hold` keeps bulk records until it is not, while
    /// gap records and the agent's own records still go, and `send` sends everything.
    #[serde(default)]
    pub metered: MeteredPolicy,
    /// Filter rules every record passes before a route is chosen, each dropping, masking, scrubbing or keeping a matching record.
    #[serde(default)]
    #[schemars(extend("not" = crate::config::holds_a_label_rule()))]
    pub filters: Vec<crate::config::FilterSection>,
}

/// What a metered network does to bulk records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MeteredPolicy {
    /// Bulk records wait for a network that is not metered.
    #[default]
    Hold,
    /// Every record goes.
    Send,
}

/// Where a route's host is looked up, and the cross-check when its TLS proof fails.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsSection {
    /// DNS servers asked for the route's host in place of the OS resolver, as `10.0.0.53` or
    /// `10.0.0.53:53`, for split-horizon names and split-tunnel VPNs.
    #[serde(default)]
    pub servers: Vec<String>,
    /// DNS over HTTPS resolvers asked when a TLS proof fails and no route is `verified`, each an
    /// `https` URL with an IP for its host. `[]` turns the cross-check off.
    #[serde(default = "default_fallback")]
    pub fallback: Vec<String>,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            fallback: default_fallback(),
        }
    }
}

fn default_fallback() -> Vec<String> {
    dns::FALLBACK.iter().map(|&r| r.to_owned()).collect()
}

/// A route's DNS servers, and its DNS over HTTPS resolvers.
type Lookups = (Vec<SocketAddr>, Vec<Url>);

impl DnsSection {
    /// The servers and resolvers, or the key below `dns` at fault and why.
    fn parse(&self) -> Result<Lookups, (&'static str, String)> {
        let servers = self
            .servers
            .iter()
            .map(|s| {
                let ip = s
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>();
                s.parse::<SocketAddr>()
                    .or_else(|_| ip.map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|_| ("servers", format!("`{s}` is not an IP or IP:port")))
            })
            .collect::<Result<_, _>>()?;
        let fallback = self
            .fallback
            .iter()
            .map(|r| {
                Url::parse(r)
                    .ok()
                    .filter(|u| u.scheme() == "https" && u.host_str().is_some_and(is_ip))
                    .ok_or_else(|| ("fallback", format!("`{r}` is not an https URL to an IP")))
            })
            .collect::<Result<_, _>>()?;
        Ok((servers, fallback))
    }
}

fn is_ip(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
}

/// One way to reach the destination, and how it is proven.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteSection {
    /// Names the route in the log and the heartbeat.
    pub name: String,
    /// The weakest proof the route accepts: `verified`, `checked` or `static`.
    #[serde(default)]
    pub proof: ProofLevel,
    /// Absolute paths of PEM CA files a TLS proof trusts, and nothing else. Defaults to the
    /// sink's `tls.extra_ca` when `tls.exclusive` is set.
    #[serde(default)]
    pub pin: Vec<PathBuf>,
    /// A TLS port on the sink's host, proven in place of a plaintext sink.
    pub beacon: Option<u16>,
    /// The network a `checked` proof matches.
    pub checked: Option<CheckedSection>,
    /// Where the host is looked up, and the DNS over HTTPS cross-check.
    #[serde(default)]
    pub dns: DnsSection,
    /// Where records go while this route is chosen: an `http`, `syslog`, `grpc` or `otlp` sink.
    #[schemars(extend("not" = is_no_route_sink()))]
    pub sink: SinkSection,
}

/// The schema of a sink no route can send to.
fn is_no_route_sink() -> serde_json::Value {
    let types = serde_json::json!({"enum": ["file", "routes", "udp"]});
    serde_json::json!({"properties": {"type": types}})
}

/// How a route is proven, strongest first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProofLevel {
    /// A TLS handshake that trusts only the pinned CA files.
    Verified,
    /// A verified proof, else the gateway and subnet match and the TCP connect is accepted.
    #[default]
    Checked,
    /// Never probed, for DMZ, VDI, OT and diode-fed hosts.
    Static,
}

impl ProofLevel {
    /// The name config uses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Checked => "checked",
            Self::Static => "static",
        }
    }
}

/// The network a `checked` proof matches.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckedSection {
    /// The default gateway's MAC address is one of these, as `00:11:22:33:44:55`.
    pub gateway_mac: Vec<String>,
    /// The host's address toward the gateway is in one of these, as `10.20.0.0/16`.
    pub subnets: Vec<String>,
}

/// The default gateway, as the OS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Gateway {
    /// Its address.
    pub address: IpAddr,
    /// Its hardware address.
    pub mac: [u8; 6],
}

/// The address a route last proved, shared with the sink it sends through. The sink connects
/// there and nowhere else, and has nowhere to connect while it is empty.
#[derive(Debug, Clone)]
pub struct Proven {
    host: Arc<str>,
    address: Arc<Mutex<Option<SocketAddr>>>,
}

impl Proven {
    /// An empty slot for `host`.
    #[must_use]
    pub fn new(host: &str) -> Self {
        Self {
            host: host.into(),
            address: Arc::default(),
        }
    }

    /// The host the route proves, for SNI and the certificate check.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The proven address at the sink's own port, or `None` while the route is unproven.
    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        *self.address.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, address: Option<SocketAddr>) {
        *self.address.lock().unwrap_or_else(PoisonError::into_inner) = address;
    }

    /// Clears the slot if it still holds `refused`. False when a round has proven another
    /// address since, which stands.
    fn clear_if(&self, refused: SocketAddr) -> bool {
        let mut slot = self.address.lock().unwrap_or_else(PoisonError::into_inner);
        slot.take_if(|now| *now == refused).is_some()
    }
}

/// Answers the proven host with the proven address, and every other name with none.
impl scalo::transport::ConnectResolver for Proven {
    fn resolve(&self, host: &str) -> Option<SocketAddr> {
        self.address()
            .filter(|_| host.eq_ignore_ascii_case(&self.host))
    }
}

/// What the OS says of the network as a whole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Link {
    /// Whether the network is metered, or `None` where the OS doesn't say.
    pub metered: Option<bool>,
    /// The OS facility the network's facts came from, for the heartbeat.
    pub source: &'static str,
    /// How far the OS says the network reaches.
    pub reach: Reach,
}

/// How far the OS says the network reaches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// The OS doesn't say.
    #[default]
    Unknown,
    /// No network.
    None,
    /// The local network only.
    Local,
    /// A captive portal stands between the host and the internet.
    Captive,
    /// The internet.
    Internet,
}

/// What routes need from the OS.
pub trait Net: Send + Sync + 'static {
    /// The default gateway, for a `checked` proof.
    fn gateway(&self) -> Option<Gateway>;

    /// Whether the network is metered and how far it reaches. Called from a blocking thread.
    fn link(&self) -> Link {
        Link::default()
    }

    /// A value that changes when the network does, polled where [`Net::watch`] gives no signal.
    fn fingerprint(&self) -> u64 {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        BuildHasherDefault::<DefaultHasher>::default().hash_one(self.gateway())
    }

    /// Wakes `changed` on each network change and wake from sleep until the guard drops. `None`
    /// where the OS gives no signal, and routes poll [`Net::fingerprint`] and the clock instead.
    fn watch(&self, _changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        None
    }

    /// `host`'s addresses, in the order a connect tries them.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }
}

/// The addresses [`Net::resolve`] finds.
pub type ResolveFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// An OS that reports no gateway: only `verified` and `static` routes can be proven.
#[derive(Debug, Default)]
pub struct NoGateway;

impl Net for NoGateway {
    fn gateway(&self) -> Option<Gateway> {
        None
    }
}

/// How long and how often routes are proven.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// One proof's limit.
    pub probe: Duration,
    /// Quiet after a network change before proving again.
    pub settle: Duration,
    /// How long a higher route stays proven before records move up to it.
    pub dwell: Duration,
    /// How often proofs run while a route is chosen, and the longest wait during a hold.
    pub recheck: Duration,
    /// The first wait between proofs during a hold, doubling to `recheck`.
    pub hold_first: Duration,
    /// How often the network is polled where the OS gives no change signal.
    pub poll: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            probe: Duration::from_secs(10),
            settle: Duration::from_secs(2),
            dwell: Duration::from_secs(30),
            recheck: Duration::from_mins(5),
            hold_first: Duration::from_secs(30),
            poll: Duration::from_secs(5),
        }
    }
}

/// Builds the sink a route sends through. Given a [`Proven`], the sink connects only to its
/// address. A `static` route gets none.
pub type BuildSink<'a> = &'a dyn Fn(&SinkSection, Option<Proven>) -> Result<Arc<dyn Sink>, String>;

/// A proof's level, and for a probed route the address it checked at the sink's port.
type Proof = Result<(ProofLevel, Option<SocketAddr>), Failed>;

/// Why a proof failed, and the address a TLS handshake failed at after its connect was accepted.
#[derive(Debug, Clone)]
struct Failed {
    why: String,
    tls_at: Option<SocketAddr>,
}

impl Failed {
    fn new(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            tls_at: None,
        }
    }
}

/// Deliveries that fail in a row before a route counts as unproven.
const FAILS_TO_DROP: u32 = 3;
/// RFC 2439 damping: each flap adds a penalty that halves every `HALF_LIFE`. A route is
/// passed over above `SUPPRESS` until it decays below `REUSE`.
const FLAP: f64 = 1000.0;
const SUPPRESS: f64 = 2000.0;
const REUSE: f64 = 750.0;
const HALF_LIFE: Duration = Duration::from_mins(15);

/// Sends through the first route whose proof holds, and holds when none does.
pub struct RoutedSink {
    shared: Arc<Shared>,
    choice: watch::Receiver<Choice>,
    /// The choice the last delivery used.
    seen: AtomicU64,
    /// The OS's change signal, or the poll standing in for it.
    watching: OnceLock<Box<dyn Send + Sync>>,
}

struct Shared {
    routes: Vec<Route>,
    net: Arc<dyn Net>,
    timing: Timing,
    state: Mutex<State>,
    changed: Arc<Notify>,
    recheck: Notify,
    tx: watch::Sender<Choice>,
    doh: Doh,
    metered: MeteredPolicy,
    /// What the last round read of the network.
    link: Mutex<Link>,
    /// Ids of the records already sent past a metered hold.
    past_hold: Mutex<HashSet<String>>,
    /// Each route's last DNS over HTTPS finding, logged when it changes.
    findings: Mutex<Vec<Option<String>>>,
}

struct Route {
    name: String,
    floor: ProofLevel,
    host: String,
    port: u16,
    proof_port: u16,
    pin: Option<TlsConnector>,
    checked: Option<Checked>,
    /// DNS servers asked in place of the OS resolver.
    servers: Vec<SocketAddr>,
    /// DNS over HTTPS resolvers for the cross-check.
    fallback: Vec<Url>,
    proven: Option<Proven>,
    sink: Arc<dyn Sink>,
    /// Its receiver has taken a batch.
    confirmed: AtomicBool,
}

impl Route {
    /// Where the sink connects once a proof passed at `at`: a beacon proves the host, and the
    /// sink keeps its own port there.
    const fn sink_address(&self, at: SocketAddr) -> SocketAddr {
        if self.proof_port == self.port {
            at
        } else {
            SocketAddr::new(at.ip(), self.port)
        }
    }
}

struct Checked {
    macs: Vec<[u8; 6]>,
    subnets: Vec<IpNet>,
}

/// The route records go through. `version` counts changes, and 0 means no proof has finished.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Choice {
    version: u64,
    route: Option<usize>,
    proof: Option<ProofLevel>,
    /// The network is metered, so only gap records and the agent's own records go.
    bulk_held: bool,
}

/// The default gateway and the host's address toward it.
#[derive(Debug, Clone, Copy)]
struct Facts {
    gateway: Gateway,
    local: IpAddr,
}

impl RoutedSink {
    /// Routes for `section`, each sink built by `build`. Reads every pinned CA file now and
    /// starts nothing: proofs begin with the first delivery.
    ///
    /// # Errors
    ///
    /// A route config validation refuses, or a sink `build` cannot make.
    pub fn new(
        section: &RoutesSection,
        build: BuildSink<'_>,
        net: Arc<dyn Net>,
        timing: Timing,
    ) -> Result<Self, String> {
        let mut routes = Vec::new();
        for route in &section.routes {
            let fail = |e: String| format!("route `{}`: {e}", route.name);
            let end = endpoint(&route.sink).map_err(fail)?;
            if route.proof != ProofLevel::Static
                && let Some(why) = unpinnable(&route.sink, &end.host)
            {
                return Err(fail(why));
            }
            let proven = (route.proof != ProofLevel::Static).then(|| Proven::new(&end.host));
            let pins = pins(route, &end);
            let pin = if pins.is_empty() {
                None
            } else {
                let config = pin_config(&pins, end.tls).map_err(fail)?;
                Some(TlsConnector::from(config))
            };
            let checked = route
                .checked
                .as_ref()
                .map(Checked::parse)
                .transpose()
                .map_err(|(_, e)| fail(e))?;
            let (servers, fallback) = route.dns.parse().map_err(|(_, e)| fail(e))?;
            routes.push(Route {
                name: route.name.clone(),
                floor: route.proof,
                proof_port: route.beacon.unwrap_or(end.port),
                port: end.port,
                host: end.host,
                pin,
                checked,
                servers,
                fallback,
                sink: build(&route.sink, proven.clone()).map_err(fail)?,
                proven,
                confirmed: AtomicBool::new(false),
            });
        }
        let (tx, choice) = watch::channel(Choice::default());
        let names = routes.iter().map(|r| r.name.clone()).collect();
        let state = State::new(names, timing.hold_first);
        let findings = Mutex::new(vec![None; routes.len()]);
        Ok(Self {
            shared: Arc::new(Shared {
                routes,
                net,
                timing,
                state: Mutex::new(state),
                changed: Arc::new(Notify::new()),
                recheck: Notify::new(),
                tx,
                doh: Doh::builtin().map_err(|e| format!("the DNS over HTTPS client: {e}"))?,
                metered: section.metered,
                link: Mutex::default(),
                past_hold: Mutex::default(),
                findings,
            }),
            choice,
            seen: AtomicU64::new(0),
            watching: OnceLock::new(),
        })
    }

    /// Trusts `roots` for the DNS over HTTPS cross-check in place of the built-in roots, for a
    /// resolver of the site's own.
    ///
    /// # Errors
    ///
    /// The client could not be built, or proofs have started.
    pub fn with_doh_roots(mut self, roots: RootCertStore) -> Result<Self, String> {
        let shared = Arc::get_mut(&mut self.shared).ok_or("the routes are being proven")?;
        shared.doh = Doh::trusting(roots)?;
        Ok(self)
    }

    /// The signal a network change or a wake from sleep fires, as the OS's watch does.
    #[must_use]
    pub fn changed(&self) -> Arc<Notify> {
        Arc::clone(&self.shared.changed)
    }

    /// Starts proving routes, and the OS's change signal or a poll in its place. The poll still
    /// runs beside a signal, watching the clock for a wake the OS may not report.
    fn start(&self) {
        self.watching.get_or_init(|| {
            let (net, changed) = (&self.shared.net, &self.shared.changed);
            let watch = net.watch(Arc::clone(changed));
            // After the watch, which is where macOS learns whether the network is metered.
            tokio::spawn(prove_forever(Arc::clone(&self.shared)));
            let poll = poll(
                Arc::clone(net),
                Arc::clone(changed),
                self.shared.timing.poll,
                watch.is_none(),
            );
            let poll = tokio::spawn(poll).abort_handle();
            Box::new((watch, DropGuard::new(poll, |task| task.abort())))
        });
    }

    /// On a metered network: sends the gap records and the agent's own in `batch` not sent yet, and
    /// holds the batch.
    async fn send_essential(&self, route: &Route, batch: &[Record], deadline: Instant) -> Delivery {
        let fresh: Vec<Record> = {
            let sent = lock(&self.shared.past_hold);
            let unsent = batch
                .iter()
                .filter(|r| essential(r) && !sent.contains(&r.id));
            unsent.cloned().collect()
        };
        if !fresh.is_empty() && route.sink.deliver(&fresh, deadline).await == Delivery::Delivered {
            lock(&self.shared.past_hold).extend(fresh.into_iter().map(|r| r.id));
        }
        Delivery::Retry {
            after: None,
            reason: "the network is metered, so bulk records wait for one that is not".into(),
        }
    }
}

/// A record that still goes on a metered network: the agent's own, and gap records.
fn essential(record: &Record) -> bool {
    &*record.stamp.source.kind == "agent"
        || record.event.get("gap") == Some(&serde_json::Value::Bool(true))
}

impl Sink for RoutedSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            self.start();
            let mut choice = self.choice.clone();
            let first = async { choice.wait_for(|c| c.version > 0).await.map(|c| *c) };
            let Ok(Ok(now)) = tokio::time::timeout_at(deadline, first).await else {
                return Delivery::Retry {
                    after: None,
                    reason: "routes: the first proofs have not finished".into(),
                };
            };
            self.seen.store(now.version, Ordering::Relaxed);
            let Some(i) = now.route else {
                let why = lock(&self.shared.state).why.clone();
                return Delivery::Retry {
                    after: None,
                    reason: format!("holding, no route proven: {why}"),
                };
            };
            let route = &self.shared.routes[i];
            if now.bulk_held && !batch.iter().all(essential) {
                return self.send_essential(route, batch, deadline).await;
            }
            let answer = route.sink.deliver(batch, deadline).await;
            let failed = lock(&self.shared.state).delivered(i, &answer, Instant::now());
            if failed {
                // A proven address that refuses is a failed proof: no other address is tried.
                let limit = self.shared.timing.probe;
                if let Some(proven) = &route.proven
                    && let Some(address) = proven.address()
                    && refuses(address, limit, deadline).await
                    && proven.clear_if(address)
                {
                    let why = format!("{address} stopped accepting connections");
                    lock(&self.shared.state).drop_route(i, why, Instant::now());
                }
                self.shared.recheck.notify_one();
            }
            match answer {
                Delivery::Reject { reason } if !route.confirmed.load(Ordering::Relaxed) => {
                    Delivery::Unconfirmed { reason }
                }
                Delivery::Delivered => {
                    route.confirmed.store(true, Ordering::Relaxed);
                    Delivery::Delivered
                }
                other => other,
            }
        })
    }

    fn ready(&self) -> ReadyFuture<'_> {
        let seen = self.seen.load(Ordering::Relaxed);
        let mut choice = self.choice.clone();
        Box::pin(async move {
            if choice.wait_for(|c| c.version != seen).await.is_err() {
                std::future::pending::<()>().await;
            }
        })
    }

    fn deliver_past_hold<'a>(
        &'a self,
        batch: &'a [Record],
        deadline: Instant,
    ) -> Option<DeliveryFuture<'a>> {
        let choice = *self.choice.borrow();
        let i = choice.route.filter(|_| choice.bulk_held)?;
        Some(self.shared.routes[i].sink.deliver(batch, deadline))
    }

    fn state(&self) -> Option<serde_json::Value> {
        let choice = *self.choice.borrow();
        let (holds, held, why) = {
            let state = lock(&self.shared.state);
            let now = state.held_since.map_or(Duration::ZERO, |t| t.elapsed());
            (state.holds, state.held_before + now, state.why.clone())
        };
        let link = *lock(&self.shared.link);
        let findings = lock(&self.shared.findings).clone();
        let findings: serde_json::Map<String, serde_json::Value> = (self.shared.routes.iter())
            .zip(findings)
            .filter_map(|(r, f)| Some((r.name.clone(), f?.into())))
            .collect();
        Some(serde_json::json!({
            "dns_findings": (!findings.is_empty()).then_some(findings),
            "route": choice.route.map(|i| self.shared.routes[i].name.as_str()),
            "proof": choice.proof,
            "held": choice.route.is_none().then_some(why),
            "holds": holds,
            "held_secs": held.as_secs(),
            "metered": link.metered,
            "network_source": (!link.source.is_empty()).then_some(link.source),
            "reach": link.reach,
            "bulk_held": choice.bulk_held,
        }))
    }
}

/// Proves every route in rounds, publishing each change, until the sink is dropped.
async fn prove_forever(shared: Arc<Shared>) {
    let timing = shared.timing;
    loop {
        let net = Arc::clone(&shared.net);
        let (facts, link) = tokio::task::spawn_blocking(move || (facts(net.as_ref()), net.link()))
            .await
            .unwrap_or_default();
        *lock(&shared.link) = link;
        let proofs = prove_all(&shared, facts, link).await;
        let mut moved = Vec::with_capacity(proofs.len());
        for (route, proof) in shared.routes.iter().zip(&proofs) {
            let at = proof.as_ref().ok().and_then(|&(_, at)| at);
            let proven = route.proven.as_ref();
            let old = proven.map(Proven::address);
            moved.push(old.filter(|&old| old != at));
            if let Some(proven) = proven {
                proven.set(at);
            }
        }
        let levels = proofs
            .into_iter()
            .map(|p| p.map(|(level, _)| level).map_err(|f| f.why));
        let levels = levels.collect();
        let (mut choice, why, wait) = lock(&shared.state).settle(levels, Instant::now(), &timing);
        choice.bulk_held = choice.route.is_some()
            && shared.metered == MeteredPolicy::Hold
            && link.metered == Some(true);
        if !choice.bulk_held {
            lock(&shared.past_hold).clear();
        }
        // The same route at another address is no news, and worth another try once the old one is
        // gone. A name whose answers rotate would cut every wait short.
        let has_moved = match choice.route.and_then(|i| moved[i]) {
            Some(Some(old)) => refuses(old, timing.probe, Instant::now() + timing.probe * 2).await,
            Some(None) => true,
            None => false,
        };
        let mut is_news = false;
        shared.tx.send_if_modified(|c| {
            is_news = (c.route, c.proof, c.bulk_held)
                != (choice.route, choice.proof, choice.bulk_held)
                || c.version == 0;
            if is_news || has_moved {
                *c = Choice {
                    version: c.version + 1,
                    ..choice
                };
            }
            is_news || has_moved
        });
        if is_news {
            log_choice(&shared, choice, &why, link);
        }
        tokio::select! {
            () = shared.tx.closed() => return,
            () = shared.changed.notified() => tokio::time::sleep(timing.settle).await,
            () = shared.recheck.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

fn log_choice(shared: &Shared, choice: Choice, why: &str, link: Link) {
    match (choice.route, choice.proof) {
        (Some(i), _) if choice.bulk_held => tracing::warn!(
            route = %shared.routes[i].name,
            source = link.source,
            "the network is metered: bulk records wait for one that is not, and gap records and the agent's own records still go"
        ),
        (Some(i), Some(ProofLevel::Checked)) => tracing::warn!(
            route = %shared.routes[i].name,
            proof = "checked",
            "sending through a route proven by its gateway and subnet, which nothing authenticates"
        ),
        (Some(i), proof) => tracing::info!(
            route = %shared.routes[i].name,
            proof = proof.map_or_default(ProofLevel::as_str),
            "sending through route"
        ),
        (None, _) => tracing::warn!(
            reason = %why,
            "holding: no route is proven, so every cursor stays put until one is"
        ),
    }
}

/// Every route's proofs, routes at once, each proof cut off at the probe limit. With no route
/// `verified`, each TLS proof that failed after its connect is cross-checked over DNS over
/// HTTPS, unless the OS reports a captive portal.
async fn prove_all(shared: &Arc<Shared>, facts: Option<Facts>, link: Link) -> Vec<Proof> {
    let mut proofs: Vec<Proof> = vec![Err(Failed::new("not proven")); shared.routes.len()];
    let mut running = JoinSet::new();
    for i in 0..shared.routes.len() {
        let shared = Arc::clone(shared);
        running.spawn(async move {
            let limit = shared.timing.probe;
            let proof = prove(&shared.routes[i], shared.net.as_ref(), facts, limit).await;
            (i, proof)
        });
    }
    while let Some(joined) = running.join_next().await {
        if let Ok((i, proof)) = joined {
            proofs[i] = proof;
        }
    }
    let verified = proofs
        .iter()
        .any(|p| matches!(p, Ok((ProofLevel::Verified, _))));
    let mut findings = vec![None; proofs.len()];
    let mut checks = JoinSet::new();
    for (i, proof) in proofs.iter_mut().enumerate() {
        let route = &shared.routes[i];
        let (Err(failed), Some(tls)) = (proof, &route.pin) else {
            continue;
        };
        let Some(at) = failed
            .tls_at
            .filter(|_| !verified && !route.fallback.is_empty())
            // A route to an address has no name to ask about.
            .filter(|_| route.host.parse::<IpAddr>().is_err())
        else {
            continue;
        };
        if link.reach == Reach::Captive {
            let finding = "the OS reports a captive portal, so the DNS over HTTPS cross-check \
                           waits for it to clear";
            failed.why = format!("{}, and {finding}", failed.why);
            findings[i] = Some(finding.to_owned());
            continue;
        }
        let (shared, tls) = (Arc::clone(shared), tls.clone());
        checks.spawn(async move {
            let by = Instant::now() + shared.timing.probe;
            let check = cross_check(&shared.routes[i], &shared.doh, &tls, at, by);
            let limited = tokio::time::timeout(shared.timing.probe, check).await;
            let timed_out = || {
                let why = "the DNS over HTTPS cross-check timed out";
                (Err(Failed::new(why)), Some(why.to_owned()))
            };
            (i, limited.unwrap_or_else(|_| timed_out()))
        });
    }
    while let Some(joined) = checks.join_next().await {
        let Ok((i, (proof, finding))) = joined else {
            continue;
        };
        proofs[i] = match (proof, &proofs[i]) {
            (Err(checked), Err(first)) => {
                Err(Failed::new(format!("{}, and {}", first.why, checked.why)))
            }
            (proof, _) => proof,
        };
        findings[i] = finding;
    }
    log_findings(shared, findings);
    proofs
}

/// Logs each route's cross-check finding when it differs from the round before.
fn log_findings(shared: &Shared, findings: Vec<Option<String>>) {
    let mut last = lock(&shared.findings);
    for ((route, finding), last) in shared.routes.iter().zip(findings).zip(last.iter_mut()) {
        if finding != *last {
            if let Some(text) = &finding {
                tracing::warn!(route = %route.name, "{text}");
            }
            *last = finding;
        }
    }
}

/// The DNS over HTTPS cross-check after `route`'s TLS proof failed at `at`, the address its
/// own lookup gave: the proof it leads to, and what it found. The addresses share the time to
/// `by`.
async fn cross_check(
    route: &Route,
    doh: &Doh,
    tls: &TlsConnector,
    at: SocketAddr,
    by: Instant,
) -> (Proof, Option<String>) {
    let held = |why: String| (Err(Failed::new(why.clone())), Some(why));
    let host = &route.host;
    let answer = match doh.lookup(&route.fallback, host).await {
        Ok(answer) => answer,
        Err(e) => {
            return held(format!(
                "captive portal suspected: the TLS proof failed at {at} and no DNS over HTTPS \
                 resolver answered: {e}"
            ));
        }
    };
    let resolver = &answer.resolver;
    let public: Vec<SocketAddr> = answer
        .addresses
        .iter()
        .map(|&ip| SocketAddr::new(ip, route.proof_port))
        .collect();
    for (i, &candidate) in public.iter().enumerate().filter(|&(_, &a)| a != at) {
        let proof = async { handshake(TcpStream::connect(candidate).await?, host, tls).await };
        let proven = tokio::time::timeout_at(share(by, public.len() - i), proof).await;
        if matches!(proven, Ok(Ok(()))) {
            let finding = (!public.contains(&at)).then(|| {
                format!(
                    "DNS hijack: {host} resolved locally to {} and failed the TLS proof, and \
                     {resolver} answered {}, which passed it, so records go there",
                    at.ip(),
                    candidate.ip()
                )
            });
            return (
                Ok((ProofLevel::Verified, Some(route.sink_address(candidate)))),
                finding,
            );
        }
    }
    held(if public.is_empty() {
        format!(
            "DNS hijack suspected: {host} resolved locally to {}, which failed the TLS proof, \
             and {resolver} says the name has no public address",
            at.ip()
        )
    } else if public.contains(&at) {
        format!(
            "TLS intercepted: {} is a public address of {host} and fails the TLS proof",
            at.ip()
        )
    } else {
        let list: Vec<String> = answer.addresses.iter().map(ToString::to_string).collect();
        format!(
            "TLS intercepted: every address of {host} fails the TLS proof, the local answer {} \
             and {} from {resolver}",
            at.ip(),
            list.join(", ")
        )
    })
}

/// The strongest proof `route` accepts and passes now, each given `limit`, or why none passed.
async fn prove(route: &Route, net: &dyn Net, facts: Option<Facts>, limit: Duration) -> Proof {
    let timed_out = |_| io::Error::new(io::ErrorKind::TimedOut, "the proof timed out");
    if route.floor == ProofLevel::Static {
        return Ok((ProofLevel::Static, None));
    }
    let mut failed = Vec::new();
    let mut tls_at = None;
    if let Some(tls) = &route.pin {
        let port = route.proof_port;
        let by = Instant::now() + limit;
        let proof = tokio::time::timeout_at(by, tls_proof(route, net, tls, by)).await;
        match proof.unwrap_or_else(|e| Err((timed_out(e), None))) {
            Ok(at) => return Ok((ProofLevel::Verified, Some(route.sink_address(at)))),
            Err((e, at)) => {
                tls_at = at;
                failed.push(format!("TLS proof to {}:{port}: {e}", route.host));
            }
        }
    }
    if route.floor == ProofLevel::Checked
        && let Some(checked) = &route.checked
    {
        let proven = match checked.matches(facts) {
            Ok(()) => {
                let by = Instant::now() + limit;
                tokio::time::timeout_at(by, connect(route, net, route.port, by))
                    .await
                    .unwrap_or_else(|e| Err(timed_out(e)))
                    .and_then(|stream| stream.peer_addr())
                    .map_err(|e| format!("TCP connect to {}:{}: {e}", route.host, route.port))
            }
            Err(e) => Err(e),
        };
        match proven {
            Ok(at) => return Ok((ProofLevel::Checked, Some(at))),
            Err(e) => failed.push(format!("checked proof: {e}")),
        }
    }
    Err(Failed {
        why: failed.join(", "),
        tls_at,
    })
}

/// A TLS proof at the first of the host's addresses to accept a connection, trusting only
/// `tls`'s roots. Returns the address it reached, or why it failed and, when the handshake
/// failed after the connect, where.
async fn tls_proof(
    route: &Route,
    net: &dyn Net,
    tls: &TlsConnector,
    by: Instant,
) -> Result<SocketAddr, (io::Error, Option<SocketAddr>)> {
    let tcp = connect(route, net, route.proof_port, by)
        .await
        .map_err(|e| (e, None))?;
    let at = tcp.peer_addr().map_err(|e| (e, None))?;
    handshake(tcp, &route.host, tls)
        .await
        .map_err(|e| (e, Some(at)))?;
    Ok(at)
}

/// A TLS handshake over `tcp` that `host`'s certificate must pass.
async fn handshake(tcp: TcpStream, host: &str, tls: &TlsConnector) -> io::Result<()> {
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    tls.connect(name, tcp).await?;
    Ok(())
}

/// Whether `address` refuses a TCP connect, or gives it no answer for `limit`. A `deadline` that
/// comes first says nothing of the address, so the round of proofs that follows judges it.
async fn refuses(address: SocketAddr, limit: Duration, deadline: Instant) -> bool {
    let by = Instant::now() + limit;
    tokio::time::timeout_at(by.min(deadline), TcpStream::connect(address))
        .await
        .map_or_else(|_| by <= deadline, |connected| connected.is_err())
}

/// A connection to the first of the host's addresses that accepts one, as the sink's own
/// connect picks it. The proof judges that address, so a later one is never tried. The addresses
/// share the time to `by`, so one that drops packets leaves the next its turn.
async fn connect(route: &Route, net: &dyn Net, port: u16, by: Instant) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    let addresses = lookup(route, net, port).await?;
    for (i, &address) in addresses.iter().enumerate() {
        let until = share(by, addresses.len() - i);
        last = match tokio::time::timeout_at(until, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => io::Error::new(e.kind(), format!("{address}: {e}")),
            Err(_) => io::Error::new(io::ErrorKind::TimedOut, format!("{address}: no answer")),
        };
    }
    Err(last)
}

/// When the first of `waiting` addresses has had its share of the time to `by`.
fn share(by: Instant, waiting: usize) -> Instant {
    let now = Instant::now();
    let waiting = u32::try_from(waiting).unwrap_or(u32::MAX).max(1);
    now + by.saturating_duration_since(now) / waiting
}

/// The host's addresses at `port`, from the route's DNS servers when it lists any, else the OS.
async fn lookup(route: &Route, net: &dyn Net, port: u16) -> io::Result<Vec<SocketAddr>> {
    if route.servers.is_empty() {
        return net.resolve(&route.host, port).await;
    }
    if let Ok(ip) = route.host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Plaintext is let through to `localhost`, so no server gets to say where that is.
    if route.host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            (Ipv4Addr::LOCALHOST, port).into(),
            (Ipv6Addr::LOCALHOST, port).into(),
        ]);
    }
    let found = dns::ask_servers(&route.servers, &route.host).await?;
    Ok(found
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// The gateway and the address the host sends from through it. A UDP connect sends nothing.
fn facts(net: &dyn Net) -> Option<Facts> {
    let gateway = net.gateway()?;
    // An IPv6 gateway's link-local address needs its interface to connect to, so an off-link
    // documentation address stands in: it takes the default route too.
    let (any, toward): (IpAddr, IpAddr) = match gateway.address {
        IpAddr::V4(address) => (Ipv4Addr::UNSPECIFIED.into(), address.into()),
        IpAddr::V6(_) => (
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        ),
    };
    let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
    socket.connect((toward, 9)).ok()?;
    let local = socket.local_addr().ok()?.ip();
    Some(Facts { gateway, local })
}

/// Wakes `changed` when the system time runs ahead of the monotonic clock, which stops while
/// the host sleeps, and with `fingerprints` when the network's fingerprint changes.
async fn poll(net: Arc<dyn Net>, changed: Arc<Notify>, every: Duration, fingerprints: bool) {
    let read = |net: &Arc<dyn Net>| {
        let net = Arc::clone(net);
        async move {
            if !fingerprints {
                return 0;
            }
            tokio::task::spawn_blocking(move || net.fingerprint())
                .await
                .unwrap_or_default()
        }
    };
    let mut last = read(&net).await;
    let mut ticks = tokio::time::interval(every);
    let (mut system, mut mono) = (SystemTime::now(), Instant::now());
    loop {
        ticks.tick().await;
        let print = read(&net).await;
        let ran = SystemTime::now().duration_since(system).unwrap_or_default();
        let slept = ran.saturating_sub(mono.elapsed()) > every * 2;
        (system, mono) = (SystemTime::now(), Instant::now());
        if print != last || slept {
            last = print;
            changed.notify_one();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the last proofs and deliveries said of each route, and the choice made from them.
struct State {
    health: Vec<Health>,
    chosen: Option<usize>,
    why: String,
    hold_first: Duration,
    hold_wait: Duration,
    holds: u64,
    held_since: Option<Instant>,
    held_before: Duration,
}

struct Health {
    name: String,
    proof: Option<ProofLevel>,
    why: String,
    /// When the route was last proven after failing.
    since: Instant,
    fails: u32,
    penalty: f64,
    penalty_at: Instant,
    suppressed: bool,
}

impl Health {
    fn new(name: String, now: Instant) -> Self {
        Self {
            name,
            proof: None,
            why: "not proven yet".into(),
            since: now,
            fails: 0,
            penalty: 0.0,
            penalty_at: now,
            suppressed: false,
        }
    }

    fn record(&mut self, proof: Result<ProofLevel, String>, now: Instant) {
        match proof {
            Ok(level) => {
                if self.proof.is_none() {
                    self.since = now;
                }
                self.proof = Some(level);
            }
            Err(why) => self.fail(why, now),
        }
    }

    fn fail(&mut self, why: String, now: Instant) {
        if self.proof.take().is_some() {
            self.decay(now);
            self.penalty += FLAP;
            self.suppressed |= self.penalty > SUPPRESS;
        }
        self.why = why;
    }

    fn decay(&mut self, now: Instant) {
        let halves = now.duration_since(self.penalty_at).as_secs_f64() / HALF_LIFE.as_secs_f64();
        self.penalty *= 0.5_f64.powf(halves);
        self.penalty_at = now;
        self.suppressed &= self.penalty >= REUSE;
    }
}

impl State {
    fn new(names: Vec<String>, hold_first: Duration) -> Self {
        let now = Instant::now();
        Self {
            health: names.into_iter().map(|n| Health::new(n, now)).collect(),
            chosen: None,
            why: "not proven yet".into(),
            hold_first,
            hold_wait: hold_first,
            holds: 0,
            held_since: None,
            held_before: Duration::ZERO,
        }
    }

    /// Records a round of proofs and picks a route. Returns the choice, why it holds when it
    /// does, and the wait before the next round.
    fn settle(
        &mut self,
        proofs: Vec<Result<ProofLevel, String>>,
        now: Instant,
        timing: &Timing,
    ) -> (Choice, String, Duration) {
        for (health, proof) in self.health.iter_mut().zip(proofs) {
            health.record(proof, now);
            health.decay(now);
        }
        let (chosen, dwelling) = self.pick(now, timing.dwell);
        self.chosen = chosen;
        let wait = match chosen {
            None => {
                let wait = jittered(self.hold_wait);
                self.hold_wait = (self.hold_wait * 2).min(timing.recheck);
                wait
            }
            Some(_) if dwelling => timing.dwell,
            Some(_) => timing.recheck,
        };
        match (chosen, self.held_since) {
            (None, None) => {
                self.holds += 1;
                self.held_since = Some(now);
            }
            (Some(_), Some(since)) => {
                self.held_before += now.duration_since(since);
                self.held_since = None;
            }
            _ => {}
        }
        self.why = self
            .health
            .iter()
            .map(|h| match (h.proof, h.suppressed) {
                (Some(_), true) => format!("{}: flapping, held back while it settles", h.name),
                _ => format!("{}: {}", h.name, h.why),
            })
            .collect::<Vec<String>>()
            .join("; ");
        let choice = Choice {
            version: 0,
            route: chosen,
            proof: chosen.and_then(|i| self.health[i].proof),
            bulk_held: false,
        };
        (choice, self.why.clone(), wait)
    }

    /// The current route while it stays proven, a higher one once it has been proven for
    /// `dwell`, else the first proven one. A suppressed route is passed over while another is
    /// proven. Also says whether a higher route is waiting out its dwell.
    fn pick(&self, now: Instant, dwell: Duration) -> (Option<usize>, bool) {
        let current = self.chosen.filter(|&c| self.health[c].proof.is_some());
        let mut dwelling = false;
        for allow_suppressed in [false, true] {
            for (i, health) in self.health.iter().enumerate() {
                if health.proof.is_none() || (health.suppressed && !allow_suppressed) {
                    continue;
                }
                match current {
                    Some(c) if c == i => return (Some(i), dwelling),
                    Some(c) if i < c && now.duration_since(health.since) < dwell => {
                        dwelling = true;
                    }
                    _ => return (Some(i), dwelling),
                }
            }
        }
        (None, dwelling)
    }

    /// Counts a delivery on route `i`. True when it failed, so the routes are proven again.
    /// Failing in a row moves records to the next proven route below, so this one comes back
    /// only after its dwell.
    fn delivered(&mut self, i: usize, answer: &Delivery, now: Instant) -> bool {
        match answer {
            Delivery::Delivered => {
                self.health[i].fails = 0;
                self.hold_wait = self.hold_first;
                false
            }
            Delivery::Reject { .. } | Delivery::Unconfirmed { .. } => false,
            Delivery::Retry { .. } | Delivery::Hold { .. } => {
                self.health[i].fails += 1;
                if self.health[i].fails >= FAILS_TO_DROP {
                    let why = format!("{FAILS_TO_DROP} deliveries in a row failed");
                    self.drop_route(i, why, now);
                }
                true
            }
        }
    }

    /// Counts route `i` unproven and moves records to the next proven route below.
    fn drop_route(&mut self, i: usize, why: String, now: Instant) {
        self.health[i].fails = 0;
        self.health[i].fail(why, now);
        if self.chosen == Some(i) {
            let below = self
                .health
                .iter()
                .skip(i + 1)
                .position(|h| h.proof.is_some());
            self.chosen = below.map(|j| i + 1 + j);
        }
    }
}

/// Where a route's sink connects, and its TLS settings when it speaks TLS.
struct Endpoint {
    host: String,
    port: u16,
    tls: Option<TlsSettings>,
}

fn endpoint(sink: &SinkSection) -> Result<Endpoint, String> {
    let from_url = |url: &str, tls: &TlsSection| -> Result<Endpoint, String> {
        let parsed = Url::parse(url).map_err(|e| format!("`{url}`: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("`{url}` has no host"))?;
        Ok(Endpoint {
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port: parsed
                .port_or_known_default()
                .ok_or_else(|| format!("`{url}` has no port"))?,
            tls: (parsed.scheme() == "https").then(|| tls.to_settings()),
        })
    };
    match sink {
        SinkSection::Http(h) => {
            let first = h.endpoints.first().ok_or("the sink has no endpoint")?;
            from_url(&first.url, &h.tls)
        }
        SinkSection::Grpc(g) => from_url(&g.url, &g.tls),
        SinkSection::Syslog(s) => {
            let bad = || format!("`{}` is not host:port", s.address);
            let (host, port) = s.address.rsplit_once(':').ok_or_else(bad)?;
            Ok(Endpoint {
                host: host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned(),
                port: port.parse().map_err(|_| bad())?,
                tls: (s.transport == SyslogTransport::Tls).then(|| s.tls.to_settings()),
            })
        }
        SinkSection::Otlp(o) => {
            let mut end = from_url(&o.endpoint, &o.tls)?;
            let url = Url::parse(&o.endpoint).map_err(|e| format!("`{}`: {e}", o.endpoint))?;
            // The port the transport takes where the endpoint names none.
            if end.tls.is_none() && !names_port(&url, &o.endpoint) {
                end.port = match o.protocol {
                    OtlpProtocolSection::Grpc => 4317,
                    OtlpProtocolSection::Http => 4318,
                };
            }
            Ok(end)
        }
        SinkSection::Udp(_) | SinkSection::File(_) | SinkSection::Routes(_) => {
            Err("a route sends to an http, syslog, grpc or otlp sink".into())
        }
    }
}

/// Why a proven route's sink could reach an address its proof never checked.
fn unpinnable(sink: &SinkSection, host: &str) -> Option<String> {
    let (proxy, http) = match sink {
        SinkSection::Http(http) => (&http.proxy, Some(http)),
        SinkSection::Otlp(otlp) => (&otlp.proxy, None),
        _ => return None,
    };
    if proxy.trim() != "none" {
        return Some(
            "a proven route connects only where it proved, so `proxy` must be `none`".into(),
        );
    }
    let http = http?;
    let on_host = |url: &str| {
        Url::parse(url).ok().and_then(|u| {
            let named = u.host_str()?.trim_start_matches('[').trim_end_matches(']');
            Some(named.eq_ignore_ascii_case(host))
        }) == Some(true)
    };
    (!http.endpoints.iter().all(|e| on_host(&e.url)))
        .then(|| format!("every endpoint must be on `{host}`, the host the route proves"))
}

/// The CA files a TLS proof trusts: the route's `pin`, else the sink's own when it trusts
/// nothing else.
fn pins(route: &RouteSection, end: &Endpoint) -> Vec<PathBuf> {
    match &end.tls {
        Some(tls) if route.pin.is_empty() && tls.exclusive => tls.extra_ca.clone(),
        _ => route.pin.clone(),
    }
}

/// A TLS client on the sink's profile, trusting `pins` alone, with the sink's client identity
/// if it has one.
fn pin_config(pins: &[PathBuf], sink: Option<TlsSettings>) -> Result<Arc<ClientConfig>, String> {
    let sink = sink.unwrap_or_default();
    let settings = TlsSettings {
        extra_ca: pins.to_vec(),
        exclusive: true,
        ..sink
    };
    let tls = settings
        .to_scalo()
        .map_err(|e| e.to_string())?
        .client_tls()
        .map_err(|e| e.to_string())?;
    scalo::tls::build_client_tls(&tls).map_err(|e| e.to_string())
}

impl Checked {
    /// The parsed section, or the key below `checked` at fault and why.
    fn parse(section: &CheckedSection) -> Result<Self, (&'static str, String)> {
        let macs = section
            .gateway_mac
            .iter()
            .map(|m| {
                parse_mac(m).ok_or_else(|| ("gateway_mac", format!("`{m}` is not a MAC address")))
            })
            .collect::<Result<Vec<[u8; 6]>, _>>()?;
        let subnets = section
            .subnets
            .iter()
            .map(|s| {
                s.parse()
                    .map_err(|_| ("subnets", format!("`{s}` is not a subnet")))
            })
            .collect::<Result<Vec<IpNet>, _>>()?;
        if macs.is_empty() || subnets.is_empty() {
            return Err(("", "needs a `gateway_mac` and a subnet".into()));
        }
        Ok(Self { macs, subnets })
    }

    fn matches(&self, facts: Option<Facts>) -> Result<(), String> {
        let Facts { gateway, local } = facts.ok_or("the OS reports no default gateway")?;
        if !self.macs.contains(&gateway.mac) {
            let mac = gateway.mac.map(|b| format!("{b:02x}")).join(":");
            return Err(format!(
                "gateway {} is {mac}, not a listed MAC",
                gateway.address
            ));
        }
        if !self.subnets.iter().any(|net| net.contains(&local)) {
            return Err(format!("{local} is in no listed subnet"));
        }
        Ok(())
    }
}

/// A MAC address written as six hex pairs split by `:` or `-`.
#[must_use]
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split([':', '-']);
    for byte in &mut mac {
        let is_pair = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
        *byte = u8::from_str_radix(parts.next().filter(is_pair)?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// Checks what parsing cannot: unique names, a sink that can be routed, and a proof that can
/// pass. `sink_ok` checks each route's sink as if it were the only one.
pub(crate) fn validate(
    check: &Checker<'_>,
    key: &str,
    section: &RoutesSection,
    sink_ok: &dyn Fn(&str, &SinkSection) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    if section.routes.is_empty() {
        return Err(check.invalid(format!("{key}.routes"), "at least one route is needed"));
    }
    let mut names = HashSet::new();
    for (i, route) in section.routes.iter().enumerate() {
        let key = format!("{key}.routes[{i}]");
        if route.name.is_empty() || !names.insert(route.name.as_str()) {
            let message = format!("`{}` is empty or used twice", route.name);
            return Err(check.invalid(format!("{key}.name"), message));
        }
        sink_ok(&format!("{key}.sink"), &route.sink)?;
        let end = endpoint(&route.sink).map_err(|e| check.invalid(format!("{key}.sink"), e))?;
        if route.proof != ProofLevel::Static
            && let Some(why) = unpinnable(&route.sink, &end.host)
        {
            return Err(check.invalid(format!("{key}.sink"), why));
        }
        check.ca_files(&format!("{key}.pin"), &route.pin)?;
        if let Some(checked) = &route.checked {
            Checked::parse(checked).map_err(|(field, message)| {
                check.invalid(format!("{key}.checked.{field}"), message)
            })?;
        }
        route
            .dns
            .parse()
            .map_err(|(field, message)| check.invalid(format!("{key}.dns.{field}"), message))?;
        if let Some((field, message)) = unprovable(route, &end) {
            return Err(check.invalid(format!("{key}{field}"), message));
        }
    }
    Ok(())
}

/// Why a route could never be proven, or a setting its proof never uses.
fn unprovable(route: &RouteSection, end: &Endpoint) -> Option<(&'static str, &'static str)> {
    let pinned = !pins(route, end).is_empty();
    let extras = !route.pin.is_empty()
        || route.beacon.is_some()
        || route.checked.is_some()
        || !route.dns.servers.is_empty();
    match route.proof {
        ProofLevel::Static if extras => Some((
            ".proof",
            "a static route is never proven: remove `pin`, `beacon`, `checked` and `dns.servers`",
        )),
        ProofLevel::Static => None,
        ProofLevel::Verified if !pinned => Some((".pin", "`verified` needs CA files to pin")),
        ProofLevel::Verified if route.checked.is_some() => {
            Some((".checked", "a `verified` route never uses a checked proof"))
        }
        ProofLevel::Checked if !pinned && route.checked.is_none() => Some((
            "",
            "nothing can prove this route: give `pin`, `checked`, or `proof: static`",
        )),
        _ if route.beacon.is_some() && !pinned => Some((
            ".beacon",
            "a beacon is proven against `pin`, which is empty",
        )),
        _ if pinned && end.tls.is_none() && route.beacon.is_none() => Some((
            ".beacon",
            "a plaintext sink can't prove itself over TLS: name a TLS port on its host",
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addresses_take_colons_or_dashes_and_nothing_else() {
        let cases = [
            ("00:11:22:aa:BB:ff", Some([0, 0x11, 0x22, 0xaa, 0xbb, 0xff])),
            ("00-11-22-33-44-55", Some([0, 0x11, 0x22, 0x33, 0x44, 0x55])),
            ("00:11:22:33:44", None),
            ("00:11:22:33:44:55:66", None),
            ("0:11:22:33:44:55", None),
            ("00:11:22:33:44:zz", None),
            ("", None),
        ];
        for (text, want) in cases {
            assert_eq!(parse_mac(text), want, "{text}");
        }
    }

    const V: ProofLevel = ProofLevel::Verified;

    fn down() -> Result<ProofLevel, String> {
        Err("refused".into())
    }

    fn names(n: usize) -> Vec<String> {
        Vec::from_fn(n, |i| format!("r{i}"))
    }

    #[test]
    fn a_refused_address_is_cleared_and_one_proven_since_stands() {
        let [old, new]: [SocketAddr; 2] =
            [([10, 0, 0, 1], 443).into(), ([10, 0, 0, 2], 443).into()];
        for (now, cleared, left) in [
            (Some(old), true, None),
            (Some(new), false, Some(new)),
            (None, false, None),
        ] {
            let proven = Proven::new("c.test");
            proven.set(now);
            assert_eq!(proven.clear_if(old), cleared, "{now:?}");
            assert_eq!(proven.address(), left, "{now:?}");
        }
    }

    #[test]
    fn a_checked_route_needs_a_listed_gateway_and_a_listed_subnet() {
        let checked = Checked {
            macs: vec![[2, 0, 0, 0, 0, 1]],
            subnets: vec!["10.1.0.0/16".parse().unwrap()],
        };
        let facts = |last: u8, local: [u8; 4]| {
            Some(Facts {
                gateway: Gateway {
                    address: [10, 1, 0, 1].into(),
                    mac: [2, 0, 0, 0, 0, last],
                },
                local: local.into(),
            })
        };
        for (facts, want) in [
            (facts(1, [10, 1, 2, 3]), None),
            (facts(1, [10, 2, 2, 3]), Some("is in no listed subnet")),
            (facts(2, [10, 1, 2, 3]), Some("not a listed MAC")),
            (None, Some("no default gateway")),
        ] {
            let said = checked.matches(facts).err();
            assert_eq!(said.is_some(), want.is_some(), "{said:?}");
            assert!(said.unwrap_or_default().contains(want.unwrap_or("")));
        }
    }

    #[test]
    fn moving_up_waits_out_the_dwell_and_moving_down_is_at_once() {
        let timing = Timing::default();
        let mut state = State::new(names(2), timing.hold_first);
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);

        let (choice, _, _) = state.settle(vec![down(), Ok(V)], at(0), &timing);
        assert_eq!(choice.route, Some(1), "the lower route, at once");

        let (choice, _, wait) = state.settle(vec![Ok(V), Ok(V)], at(1), &timing);
        assert_eq!(choice.route, Some(1), "the higher route has not dwelt");
        assert_eq!(wait, timing.dwell, "the next round comes after the dwell");

        let (choice, _, _) = state.settle(vec![Ok(V), Ok(V)], at(31), &timing);
        assert_eq!(choice.route, Some(0), "dwelt, so it moves up");

        let (choice, why, _) = state.settle(vec![down(), down()], at(32), &timing);
        assert_eq!(choice.route, None, "nothing proven holds");
        assert_eq!(why, "r0: refused; r1: refused");
        assert_eq!((state.holds, state.held_since), (1, Some(at(32))));
    }

    #[test]
    fn a_flapping_route_is_held_back_while_a_steady_one_is_proven() {
        let timing = Timing::default();
        let mut state = State::new(names(2), timing.hold_first);
        let mut now = Instant::now();
        for _ in 0..3 {
            state.settle(vec![Ok(V), Ok(V)], now, &timing);
            now += Duration::from_secs(60);
            state.settle(vec![down(), Ok(V)], now, &timing);
            now += Duration::from_secs(1);
        }
        assert!(state.health[0].suppressed, "three flaps in three minutes");
        let later = now + timing.dwell;
        let (choice, why, _) = state.settle(vec![Ok(V), Ok(V)], later, &timing);
        assert_eq!(
            choice.route,
            Some(1),
            "suppressed, so the steady route stays"
        );
        assert!(why.starts_with("r0: flapping"), "{why}");

        let (choice, _, _) = state.settle(vec![Ok(V), down()], later, &timing);
        assert_eq!(choice.route, Some(0), "a suppressed route beats a hold");

        state.settle(vec![Ok(V), Ok(V)], later + HALF_LIFE * 3, &timing);
        assert!(!state.health[0].suppressed, "decayed below the reuse limit");
    }

    #[test]
    fn deliveries_that_fail_in_a_row_move_down_until_the_route_dwells_again() {
        let timing = Timing::default();
        let mut state = State::new(names(2), timing.hold_first);
        let now = Instant::now();
        state.settle(vec![Ok(V), Ok(V)], now, &timing);
        let retry = Delivery::Retry {
            after: None,
            reason: String::new(),
        };
        assert!(state.delivered(0, &retry, now));
        assert!(state.delivered(0, &retry, now));
        assert!(!state.delivered(0, &Delivery::Delivered, now));
        for _ in 0..FAILS_TO_DROP {
            state.delivered(0, &retry, now);
        }
        assert_eq!(state.health[0].why, "3 deliveries in a row failed");
        let (choice, _, _) = state.settle(vec![Ok(V), Ok(V)], now, &timing);
        assert_eq!(choice.route, Some(1), "proven again, but not yet dwelt");
        let (choice, _, _) = state.settle(vec![Ok(V), Ok(V)], now + timing.dwell, &timing);
        assert_eq!(choice.route, Some(0));
    }
}
