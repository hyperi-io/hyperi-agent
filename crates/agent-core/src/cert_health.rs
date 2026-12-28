// Project:   hyperi-agent
// File:      crates/agent-core/src/cert_health.rs
// Purpose:   Warns before the client certificate expires and names a bad clock behind a TLS failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Client certificate expiry and clock checks.
//!
//! An expired certificate or a clock far off stops every agent that shares it at the same
//! moment, behind a TLS error that doesn't say why. This module reads the client certificate's
//! validity window, logs as it runs out or once its file holds another, and adds the clock and
//! the window to a TLS failure that is about validity.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::time::Instant;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_util::sync::CancellationToken;
use x509_parser::parse_x509_certificate;

use crate::pass::Pass;
use crate::record::Record;
use crate::secret::{Readers, read_trusted_file};
use crate::sink::{Delivery, DeliveryFuture, ReadyFuture, Sink};

/// Days left at or below which the agent logs a warning.
const WARN_DAYS: i64 = 30;
/// Days left at or below which the agent logs an error.
const ERROR_DAYS: i64 = 7;
/// A system clock jump past this, beyond the monotonic elapsed time, counts as a clock step.
const STEP_SECS: i64 = 300;
/// How often the agent looks whether a new day has begun.
const LOOK_EVERY: std::time::Duration = std::time::Duration::from_hours(1);

/// The dates a certificate is valid between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertWindow {
    /// First moment the certificate is valid.
    pub not_before: OffsetDateTime,
    /// Last moment the certificate is valid.
    pub not_after: OffsetDateTime,
}

impl CertWindow {
    fn from_der(der: &[u8]) -> Result<Self, String> {
        let (_, cert) = parse_x509_certificate(der).map_err(|e| e.to_string())?;
        let validity = cert.validity();
        let at = |t: i64| OffsetDateTime::from_unix_timestamp(t).map_err(|e| e.to_string());
        Ok(Self {
            not_before: at(validity.not_before.timestamp())?,
            not_after: at(validity.not_after.timestamp())?,
        })
    }

    /// Whole days from `now` to `not_after`, negative once it has passed.
    #[must_use]
    pub fn days_left(&self, now: OffsetDateTime) -> i64 {
        (self.not_after - now).whole_seconds().div_euclid(86_400)
    }
}

/// The first certificate in the PEM file at `path`, the leaf of a chain.
fn leaf(path: &Path) -> Result<CertificateDer<'static>, String> {
    let pem = read_trusted_file(path, Readers::OwnerOnly).map_err(|e| e.to_string())?;
    first_certificate(&pem).map_err(|e| format!("{}: {e}", path.display()))
}

fn first_certificate(pem: &[u8]) -> Result<CertificateDer<'static>, String> {
    CertificateDer::pem_slice_iter(pem)
        .next()
        .ok_or_else(|| "no PEM certificate".to_owned())?
        .map_err(|e| e.to_string())
}

fn stamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_else(|_| t.to_string())
}

/// The message for a certificate with `days_left` days to run, if it is time to say so.
fn expiry_message(window: CertWindow, now: OffsetDateTime) -> Option<(bool, String)> {
    let days = window.days_left(now);
    let until = stamp(window.not_after);
    if now > window.not_after {
        Some((true, format!("client certificate expired at {until}")))
    } else if days <= ERROR_DAYS {
        Some((
            true,
            format!("client certificate expires at {until}, {days} days left"),
        ))
    } else if days <= WARN_DAYS {
        Some((
            false,
            format!("client certificate expires at {until}, {days} days left"),
        ))
    } else {
        None
    }
}

/// A client certificate the agent loaded, and the file it came from.
#[derive(Debug)]
struct Loaded {
    path: PathBuf,
    /// The certificate in use, which is the file's as the agent read its config.
    cert: Option<(CertificateDer<'static>, CertWindow)>,
    /// Whether the log has said that the file holds another certificate.
    replaced: AtomicBool,
}

impl Loaded {
    fn new(path: PathBuf) -> Self {
        let cert = leaf(&path)
            .and_then(|der| CertWindow::from_der(&der).map(|window| (der, window)))
            .inspect_err(
                |e| tracing::warn!(error = %e, "cannot read the client certificate's dates"),
            )
            .ok();
        Self {
            path,
            cert,
            replaced: AtomicBool::new(false),
        }
    }

    /// Whether the file holds another certificate than the one in use. True once.
    fn newly_replaced(&self) -> bool {
        let Some((loaded, _)) = &self.cert else {
            return false;
        };
        leaf(&self.path)
            .inspect_err(|e| tracing::warn!(error = %e, "cannot read the client certificate"))
            .is_ok_and(|der| der != *loaded)
            && !self.replaced.swap(true, Ordering::Relaxed)
    }

    /// Logs, once, that the file holds another certificate than the one in use.
    fn report_replaced(&self) {
        if self.newly_replaced() {
            tracing::warn!(path = %self.path.display(), "the client certificate file has changed, and the agent still uses the one it loaded: reload the agent to use the new one");
        }
    }

    /// Logs how long the certificate in use has left.
    fn report_dates(&self, now: OffsetDateTime) {
        let path = self.path.display();
        let window = self.cert.as_ref().map(|(_, window)| *window);
        match window.and_then(|window| expiry_message(window, now)) {
            Some((true, message)) => tracing::error!(%path, "{message}"),
            Some((false, message)) => tracing::warn!(%path, "{message}"),
            None => {}
        }
    }
}

/// The client certificates the agent loaded: its sink's, or each route's.
#[derive(Debug)]
pub struct CertWatch {
    certs: Vec<Arc<Loaded>>,
}

impl CertWatch {
    /// Watches the certificate in each of `paths`, reading them now, as what uses them is built.
    #[must_use]
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            certs: paths
                .into_iter()
                .map(|path| Arc::new(Loaded::new(path)))
                .collect(),
        }
    }

    /// The window of the certificate in use that ends first.
    #[must_use]
    pub fn window(&self) -> Option<CertWindow> {
        let loaded = self.certs.iter().filter_map(|one| one.cert.as_ref());
        loaded
            .map(|(_, window)| *window)
            .min_by_key(|window| window.not_after)
    }

    /// The window of the certificate in use, when there is one certificate alone.
    fn only_window(&self) -> Option<CertWindow> {
        self.window().filter(|_| self.certs.len() == 1)
    }

    /// Logs on each certificate now and once each UTC day until `stop`: a warning within 30 days
    /// of its end, an error within 7 days or after it, and once that its file holds another.
    pub fn spawn(&self, stop: &CancellationToken) {
        for cert in &self.certs {
            let cert = Arc::clone(cert);
            tokio::spawn(stop.clone().run_until_cancelled_owned(async move {
                let mut hourly = tokio::time::interval(LOOK_EVERY);
                let mut last = None;
                // The file can be on a disk that hangs, and the dates are logged all the same.
                let mut reading: Option<Pass> = None;
                loop {
                    hourly.tick().await;
                    let now = OffsetDateTime::now_utc();
                    if last.replace(now.date()) == Some(now.date()) {
                        continue;
                    }
                    cert.report_dates(now);
                    if !reading.as_mut().is_some_and(Pass::running) {
                        let cert = Arc::clone(&cert);
                        reading = Some(Pass::spawn("certificate-check", move || {
                            cert.report_replaced();
                        }));
                    }
                }
            }));
        }
    }

    /// The heartbeat fields for the certificate that ends first: `not_after` and `days_left`.
    #[must_use]
    pub fn fields(&self, now: OffsetDateTime) -> Option<serde_json::Value> {
        let window = self.window()?;
        Some(serde_json::json!({
            "not_after": stamp(window.not_after),
            "days_left": window.days_left(now),
        }))
    }
}

/// Whether a delivery failure is TLS saying a certificate is outside its dates.
fn is_validity_failure(reason: &str) -> bool {
    let text = reason.to_ascii_lowercase();
    text.contains("certificate")
        && ["expired", "notvalidyet", "not valid yet", "not yet valid"]
            .iter()
            .any(|word| text.contains(word))
}

/// `reason` with the host's clock and the client certificate's window added when it is a
/// validity failure, else `None`.
#[must_use]
pub fn explain_tls_failure(
    reason: &str,
    window: Option<&CertWindow>,
    now: OffsetDateTime,
) -> Option<String> {
    if !is_validity_failure(reason) {
        return None;
    }
    let own = window.map_or_else(String::new, |w| {
        format!(
            "; the client certificate is valid {} to {}",
            stamp(w.not_before),
            stamp(w.not_after)
        )
    });
    let text = format!(
        "{reason} (this host's clock reads {}, so check the clock and the certificates' dates{own})",
        stamp(now)
    );
    Some(text)
}

/// A sink that adds [`explain_tls_failure`]'s text to the reason of a failed delivery.
pub struct ExplainTls {
    inner: Arc<dyn Sink>,
    watch: Option<Arc<CertWatch>>,
}

impl ExplainTls {
    /// Wraps `inner`, naming `watch`'s certificate window in what it explains.
    #[must_use]
    pub fn new(inner: Arc<dyn Sink>, watch: Option<Arc<CertWatch>>) -> Self {
        Self { inner, watch }
    }

    fn explain(&self, reason: String) -> String {
        // With several, nothing here says which one the failure is about.
        let window = self.watch.as_ref().and_then(|w| w.only_window());
        explain_tls_failure(&reason, window.as_ref(), OffsetDateTime::now_utc()).unwrap_or(reason)
    }
}

impl Sink for ExplainTls {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            match self.inner.deliver(batch, deadline).await {
                Delivery::Retry { after, reason } => Delivery::Retry {
                    after,
                    reason: self.explain(reason),
                },
                Delivery::Hold { reason } => Delivery::Hold {
                    reason: self.explain(reason),
                },
                other => other,
            }
        })
    }

    fn ready(&self) -> ReadyFuture<'_> {
        self.inner.ready()
    }

    fn deliver_past_hold<'a>(
        &'a self,
        batch: &'a [Record],
        deadline: Instant,
    ) -> Option<DeliveryFuture<'a>> {
        self.inner.deliver_past_hold(batch, deadline)
    }

    fn close(&self) -> ReadyFuture<'_> {
        self.inner.close()
    }

    fn state(&self) -> Option<serde_json::Value> {
        self.inner.state()
    }

    fn otlp_connection(&self) -> Option<crate::otlp_sink::OtlpConnection> {
        self.inner.otlp_connection()
    }
}

/// How far the system clock moved past the monotonic clock between two looks, when it is more
/// than five minutes either way.
#[must_use]
pub fn clock_step(monotonic: std::time::Duration, wall: Duration) -> Option<Duration> {
    let monotonic = Duration::try_from(monotonic).unwrap_or(Duration::MAX);
    let step = wall.saturating_sub(monotonic);
    (step.whole_seconds().abs() > STEP_SECS).then_some(step)
}

/// A monotonic reading that keeps counting while the host sleeps.
///
/// A sleep never reads as a clock step. std's `Instant` stops during sleep on Linux and macOS.
/// On Windows it reads `QueryPerformanceCounter`, which counts sleep and hibernate.
#[must_use]
pub fn monotonic_with_sleep() -> std::time::Duration {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        let clock = rustix::time::ClockId::Boottime;
        // CLOCK_MONOTONIC counts sleep on macOS, where `Instant` reads CLOCK_UPTIME_RAW.
        #[cfg(target_os = "macos")]
        let clock = rustix::time::ClockId::Monotonic;
        let now = rustix::time::clock_gettime(clock);
        std::time::Duration::new(
            u64::try_from(now.tv_sec).unwrap_or(0),
            u32::try_from(now.tv_nsec).unwrap_or(0),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed()
    }
}

/// Compares the system clock with [`monotonic_with_sleep`] from one heartbeat to the next.
#[derive(Debug)]
pub struct ClockWatch {
    last: Option<(std::time::Duration, OffsetDateTime)>,
}

impl ClockWatch {
    /// A watch with no earlier look.
    #[must_use]
    pub const fn new() -> Self {
        Self { last: None }
    }

    /// Notes this look, `mono` read from [`monotonic_with_sleep`], and returns the step since
    /// the last one, if there was a step.
    pub fn look(&mut self, mono: std::time::Duration, wall: OffsetDateTime) -> Option<Duration> {
        let step = self
            .last
            .and_then(|(m, w)| clock_step(mono.saturating_sub(m), wall - w));
        self.last = Some((mono, wall));
        step
    }
}

impl Default for ClockWatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration as Std;

    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    fn pem_valid(not_before: OffsetDateTime, not_after: OffsetDateTime) -> String {
        let mut params = CertificateParams::new(vec!["agent.example".to_owned()]).unwrap();
        params.not_before = not_before;
        params.not_after = not_after;
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn the_window_is_read_from_the_first_certificate() {
        let (from, to) = (at(1_700_000_000), at(1_800_000_000));
        let read = |pem: &[u8]| first_certificate(pem).and_then(|der| CertWindow::from_der(&der));
        let window = read(pem_valid(from, to).as_bytes()).unwrap();
        assert_eq!(
            window,
            CertWindow {
                not_before: from,
                not_after: to
            }
        );
        assert!(read(b"nothing here").is_err());
    }

    #[test]
    fn expiry_is_reported_at_30_and_7_days_and_after() {
        let now = at(1_800_000_000);
        let day = 86_400;
        let cases = [
            (60 * day, None),
            (31 * day, None),
            (30 * day, Some((false, "30 days left"))),
            (8 * day + 5, Some((false, "8 days left"))),
            (7 * day, Some((true, "7 days left"))),
            (day, Some((true, "1 days left"))),
            (-1, Some((true, "expired at"))),
            (-40 * day, Some((true, "expired at"))),
        ];
        for (offset, want) in cases {
            let window = CertWindow {
                not_before: at(0),
                not_after: at(1_800_000_000 + offset),
            };
            let got = expiry_message(window, now);
            match (got, want) {
                (None, None) => {}
                (Some((error, text)), Some((want_error, part))) => {
                    assert_eq!(error, want_error, "offset {offset}");
                    assert!(text.contains(part), "offset {offset}: {text}");
                }
                (got, want) => panic!("offset {offset}: {got:?} against {want:?}"),
            }
        }
    }

    #[test]
    fn days_left_rounds_down_and_goes_negative() {
        let w = CertWindow {
            not_before: at(0),
            not_after: at(2 * 86_400 + 10),
        };
        assert_eq!(w.days_left(at(0)), 2);
        assert_eq!(w.days_left(at(11)), 1);
        assert_eq!(w.days_left(at(3 * 86_400)), -1);
    }

    #[test]
    fn a_validity_failure_gets_the_clock_and_the_window() {
        let now = at(1_800_000_000);
        let window = CertWindow {
            not_before: at(1_700_000_000),
            not_after: at(1_790_000_000),
        };
        let cases = [
            ("error: invalid peer certificate: Expired", true),
            ("invalid peer certificate: NotValidYet", true),
            ("certificate not yet valid", true),
            (
                "invalid peer certificate: certificate expired: verification time 1",
                true,
            ),
            ("invalid peer certificate: UnknownIssuer", false),
            ("401 Unauthorized: token expired", false),
            ("connection refused", false),
        ];
        for (reason, want) in cases {
            let got = explain_tls_failure(reason, Some(&window), now);
            assert_eq!(got.is_some(), want, "{reason}");
            if let Some(text) = got {
                assert!(text.starts_with(reason));
                assert!(text.contains(&stamp(now)), "{text}");
                assert!(text.contains(&stamp(window.not_before)), "{text}");
                assert!(text.contains(&stamp(window.not_after)), "{text}");
            }
        }
        let bare = explain_tls_failure("certificate expired", None, now).unwrap();
        assert!(bare.contains(&stamp(now)) && !bare.contains("client certificate"));
    }

    #[test]
    fn a_system_clock_step_past_five_minutes_is_found_either_way() {
        let cases = [
            (60, 60, false),
            (60, 60 + 300, false),
            (60, 60 + 301, true),
            (60, 60 - 400, true),
            (60, 3 * 3600, true),
        ];
        for (mono, wall, want) in cases {
            let got = clock_step(Std::from_secs(mono), Duration::seconds(wall));
            assert_eq!(got.is_some(), want, "mono {mono} wall {wall}");
        }
        let forward = clock_step(Std::from_secs(60), Duration::seconds(3_660)).unwrap();
        assert_eq!(forward.whole_seconds(), 3_600);
    }

    #[test]
    fn the_clock_watch_needs_two_looks_and_counts_the_step_once() {
        let base = monotonic_with_sleep();
        let mut watch = ClockWatch::new();
        assert!(watch.look(base, at(1_000)).is_none());
        assert!(watch.look(base + Std::from_secs(60), at(1_060)).is_none());
        let step = watch
            .look(base + Std::from_secs(120), at(1_120 + 900))
            .unwrap();
        assert_eq!(step.whole_seconds(), 900);
        assert!(
            watch
                .look(base + Std::from_secs(180), at(1_120 + 960))
                .is_none()
        );
        // A 30 min sleep moves both clocks alike.
        assert!(
            watch
                .look(base + Std::from_mins(33), at(1_120 + 2_760))
                .is_none()
        );
        let later = monotonic_with_sleep();
        assert!(later >= base, "{later:?} before {base:?}");
    }

    struct Fails(&'static str);

    impl Sink for Fails {
        fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
            Box::pin(async move {
                Delivery::Retry {
                    after: None,
                    reason: self.0.to_owned(),
                }
            })
        }
    }

    /// A sink with a routed sink's extras: state, a hold bypass, and a wake that has fired.
    struct Routed(CancellationToken);

    impl Sink for Routed {
        fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
            Box::pin(async { Delivery::Delivered })
        }

        fn ready(&self) -> ReadyFuture<'_> {
            Box::pin(async {})
        }

        fn deliver_past_hold<'a>(
            &'a self,
            _: &'a [Record],
            _: Instant,
        ) -> Option<DeliveryFuture<'a>> {
            Some(Box::pin(async { Delivery::Delivered }))
        }

        fn state(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({"route": "internal"}))
        }

        fn close(&self) -> ReadyFuture<'_> {
            self.0.cancel();
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn the_wrapper_passes_on_all_a_routed_sink_does() {
        let closed = CancellationToken::new();
        let wrapped = ExplainTls::new(Arc::new(Routed(closed.clone())), None);
        assert_eq!(
            wrapped.state(),
            Some(serde_json::json!({"route": "internal"}))
        );
        let deadline = Instant::now() + Std::from_secs(1);
        assert!(wrapped.deliver_past_hold(&[], deadline).is_some());
        tokio::time::timeout(Std::from_secs(1), wrapped.ready())
            .await
            .expect("the wake reaches the pipeline");
        assert!(!closed.is_cancelled());
        wrapped.close().await;
        assert!(closed.is_cancelled(), "a last word never goes out");
    }

    #[tokio::test]
    async fn the_wrapper_explains_only_a_validity_failure() {
        let deadline = Instant::now() + Std::from_secs(1);
        let reason_of = |d: Delivery| match d {
            Delivery::Retry { reason, .. } => reason,
            _ => String::new(),
        };
        let expired = ExplainTls::new(Arc::new(Fails("invalid peer certificate: Expired")), None);
        let text = reason_of(expired.deliver(&[], deadline).await);
        assert!(text.contains("this host's clock reads"), "{text}");
        let other = ExplainTls::new(Arc::new(Fails("connection refused")), None);
        assert_eq!(
            reason_of(other.deliver(&[], deadline).await),
            "connection refused"
        );
    }

    /// A certificate file only its owner can read, as the agent wants one.
    pub fn write_pem(path: &Path, not_after: i64) {
        std::fs::write(path, pem_valid(at(0), at(not_after))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, mode).unwrap();
        }
    }

    #[test]
    fn a_replaced_file_leaves_the_loaded_certificates_dates_and_is_said_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.pem");
        write_pem(&path, 1_800_000_000);
        let cert = Loaded::new(path.clone());
        assert!(!cert.newly_replaced(), "the file as it was loaded");

        write_pem(&path, 1_900_000_000);
        assert!(cert.newly_replaced());
        assert!(!cert.newly_replaced(), "said again");

        std::fs::remove_file(&path).unwrap();
        assert!(!cert.newly_replaced());
        assert_eq!(cert.cert.unwrap().1.not_after, at(1_800_000_000));
    }

    #[tokio::test]
    async fn each_certificate_is_reported_until_the_watch_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let [ending, ended] = ["ending.pem", "ended.pem"].map(|name| dir.path().join(name));
        write_pem(&ending, now + 20 * 86_400 + 3_600);
        write_pem(&ended, now - 86_400);
        let watch = CertWatch::new(vec![ending, ended]);

        let (log, _logging) = Captured::start();
        let stop = CancellationToken::new();
        watch.spawn(&stop);
        let both = async {
            while !(log.has("20 days left") && log.has("certificate expired at")) {
                tokio::time::sleep(Std::from_millis(10)).await;
            }
        };
        let came = tokio::time::timeout(Std::from_mins(1), both).await;
        assert!(came.is_ok(), "{log:?}");
        assert!(
            watch.only_window().is_none(),
            "which of the two failed isn't known"
        );
        stop.cancel();
        let alone = dir.path().join("ending.pem");
        assert!(CertWatch::new(vec![alone]).only_window().is_some());
    }

    /// What was logged.
    #[derive(Debug, Clone, Default)]
    pub struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Captured {
        /// Takes this thread's log until the guard goes.
        pub fn start() -> (Self, tracing::subscriber::DefaultGuard) {
            let log = Self::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .finish();
            (log, tracing::subscriber::set_default(subscriber))
        }

        fn has(&self, text: &str) -> bool {
            self.times(text) > 0
        }

        /// How often `text` was logged.
        pub fn times(&self, text: &str) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap())
                .matches(text)
                .count()
        }
    }

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_heartbeat_fields_are_of_the_certificate_that_ends_first() {
        let dir = tempfile::tempdir().unwrap();
        let now = at(1_800_000_000);
        let ends = |days: i64| 1_800_000_000 + days * 86_400 + 3_600;
        let [first, second] = ["a.pem", "b.pem"].map(|name| dir.path().join(name));
        write_pem(&first, ends(90));
        write_pem(&second, ends(20));
        let none = PathBuf::from("/nonexistent/id.pem");
        let watch = CertWatch::new(vec![none.clone(), first, second]);
        let fields = watch.fields(now).unwrap();
        assert_eq!(fields["days_left"], 20);
        assert_eq!(fields["not_after"], stamp(at(ends(20))));
        assert!(CertWatch::new(vec![none]).fields(now).is_none());
    }
}
