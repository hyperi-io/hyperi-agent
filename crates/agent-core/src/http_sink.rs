// Project:   hyperi-agent
// File:      crates/agent-core/src/http_sink.rs
// Purpose:   Posts batches to an HTTP intake and classifies the answer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Posts batches to an HTTP intake and classifies the answer.
//!
//! Endpoints are tried in order within one attempt. They are one destination: a receiver
//! that drops repeats by record id sees the same ids from every endpoint.

use std::error::Error as _;
use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::header::{
    CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER,
};
use reqwest::{Certificate, Client, Identity, Proxy, StatusCode};
use tokio::time::Instant;

use crate::record::Record;
use crate::route::Proven;
use crate::secret::{Readers, SecretFileError, read_trusted_file};
use crate::sink::{Delivery, DeliveryFuture, Sink};

/// How a batch is laid out in the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// `{"events":[...]}`
    EventsObject,
    /// `[...]`
    Array,
    /// One JSON record per line.
    Ndjson,
}

/// Credentials for one endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    /// None.
    None,
    /// HTTP basic.
    Basic {
        /// User name.
        user: String,
        /// Password.
        password: String,
    },
    /// `Authorization: Bearer`.
    Bearer(String),
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Basic { user, .. } => {
                write!(f, "Basic {{ user: {user:?}, password: <redacted> }}")
            }
            Self::Bearer(_) => f.write_str("Bearer(<redacted>)"),
        }
    }
}

/// One intake address.
#[derive(Clone)]
pub struct Endpoint {
    /// Full URL the batch is posted to.
    pub url: String,
    /// Its credentials.
    pub auth: Auth,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("url", &without_userinfo(&self.url))
            .field("auth", &self.auth)
            .finish()
    }
}

/// Which proxy requests go through.
#[derive(Clone, PartialEq, Eq)]
pub enum ProxySetting {
    /// Direct.
    None,
    /// The proxy the system names.
    System,
    /// This proxy URL.
    Url(String),
}

impl fmt::Debug for ProxySetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::System => f.write_str("System"),
            Self::Url(url) => f.debug_tuple("Url").field(&without_userinfo(url)).finish(),
        }
    }
}

/// `url` with any `user:password@` left out of its authority.
pub(crate) fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}://{host}{tail}")
}

/// TLS trust and identity.
#[derive(Debug, Clone, Default)]
pub struct TlsSettings {
    /// PEM root certificates added to the ones the OS trusts.
    pub extra_ca: Vec<PathBuf>,
    /// Trust only `extra_ca`, not the OS.
    pub exclusive: bool,
    /// PEM file holding a client certificate chain and its private key.
    pub client_identity: Option<PathBuf>,
}

/// HTTP sink settings.
#[derive(Clone)]
pub struct HttpSinkConfig {
    /// Tried in order on every attempt.
    pub endpoints: Vec<Endpoint>,
    /// Body layout.
    pub body: Body,
    /// Compress request bodies.
    pub gzip: bool,
    /// Statuses that mean stored. 202 is left out by default: accepted is not stored.
    pub delivered_status: Vec<u16>,
    /// Sent on every request.
    pub headers: Vec<(String, String)>,
    /// Trust and identity.
    pub tls: TlsSettings,
    /// Proxy.
    pub proxy: ProxySetting,
}

impl fmt::Debug for HttpSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<String> = self
            .headers
            .iter()
            .map(|(name, _)| format!("{name}: <redacted>"))
            .collect();
        f.debug_struct("HttpSinkConfig")
            .field("endpoints", &self.endpoints)
            .field("body", &self.body)
            .field("gzip", &self.gzip)
            .field("delivered_status", &self.delivered_status)
            .field("headers", &headers)
            .field("tls", &self.tls)
            .field("proxy", &self.proxy)
            .finish()
    }
}

impl HttpSinkConfig {
    /// Defaults for `endpoints`: events object, gzip, 200, 201 and 204, OS trust, no proxy.
    #[must_use]
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self {
            endpoints,
            body: Body::EventsObject,
            gzip: true,
            delivered_status: vec![200, 201, 204],
            headers: Vec::new(),
            tls: TlsSettings::default(),
            proxy: ProxySetting::None,
        }
    }
}

/// Errors building the sink.
#[derive(Debug, thiserror::Error)]
pub enum HttpSinkError {
    /// A file the TLS settings name failed the trust check, or could not be read.
    #[error(transparent)]
    Read(SecretFileError),
    /// A certificate, key, proxy, header or the client itself is invalid.
    #[error("{0}")]
    Invalid(String),
}

/// Posts batches to an HTTP intake.
pub struct HttpSink {
    client: Client,
    config: HttpSinkConfig,
    delivered: Vec<StatusCode>,
}

impl fmt::Debug for HttpSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl HttpSink {
    /// Builds the client: OS trust plus `extra_ca`, the identity and the proxy.
    ///
    /// # Errors
    ///
    /// Returns [`HttpSinkError`] when a named file cannot be read or does not parse.
    pub fn new(config: HttpSinkConfig) -> Result<Self, HttpSinkError> {
        Self::build(config, None)
    }

    /// A sink that connects only to `proven`'s address, keeping the URL's host for TLS. Each
    /// batch opens its own connection, so a new proof takes effect at once.
    ///
    /// # Errors
    ///
    /// As [`HttpSink::new`].
    pub fn pinned(config: HttpSinkConfig, proven: Proven) -> Result<Self, HttpSinkError> {
        Self::build(config, Some(proven))
    }

    fn build(config: HttpSinkConfig, proven: Option<Proven>) -> Result<Self, HttpSinkError> {
        let invalid = |e: reqwest::Error| HttpSinkError::Invalid(e.to_string());
        let read = |path: &PathBuf, readers: Readers| {
            read_trusted_file(path, readers).map_err(HttpSinkError::Read)
        };

        let mut headers = HeaderMap::new();
        for (name, value) in &config.headers {
            let name = HeaderName::try_from(name.as_str())
                .map_err(|e| HttpSinkError::Invalid(format!("header {name}: {e}")))?;
            let value = HeaderValue::try_from(value.as_str())
                .map_err(|e| HttpSinkError::Invalid(format!("header value: {e}")))?;
            headers.insert(name, value);
        }

        // HTTP/2 is built in for DNS over HTTPS, and intakes stay on the HTTP/1.1 they expect.
        let mut builder = Client::builder()
            .user_agent(concat!("hyperi-agent/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .connect_timeout(Duration::from_secs(10));

        let mut roots = Vec::new();
        for path in &config.tls.extra_ca {
            roots.extend(
                Certificate::from_pem_bundle(&read(path, Readers::Anyone)?).map_err(invalid)?,
            );
        }
        if config.tls.exclusive {
            builder = builder.tls_certs_only(roots);
        } else if !roots.is_empty() {
            builder = builder.tls_certs_merge(roots);
        }
        if let Some(path) = &config.tls.client_identity {
            builder = builder
                .identity(Identity::from_pem(&read(path, Readers::OwnerOnly)?).map_err(invalid)?);
        }
        builder = match &config.proxy {
            ProxySetting::None => builder.no_proxy(),
            ProxySetting::System => builder,
            ProxySetting::Url(url) => builder.proxy(Proxy::all(url.as_str()).map_err(invalid)?),
        };
        if let Some(proven) = proven {
            builder = builder
                .dns_resolver(ProvenResolver(proven))
                .pool_max_idle_per_host(0);
        }

        let client = builder.build().map_err(invalid)?;
        let delivered = config
            .delivered_status
            .iter()
            .filter_map(|s| StatusCode::from_u16(*s).ok())
            .collect();
        Ok(Self {
            client,
            config,
            delivered,
        })
    }

    fn encode(&self, batch: &[Record]) -> io::Result<Vec<u8>> {
        let json = match self.config.body {
            Body::EventsObject => serde_json::to_vec(&serde_json::json!({ "events": batch })),
            Body::Array => serde_json::to_vec(batch),
            Body::Ndjson => {
                let mut out = Vec::new();
                for record in batch {
                    serde_json::to_writer(&mut out, record).map_err(io::Error::other)?;
                    out.push(b'\n');
                }
                Ok(out)
            }
        }
        .map_err(io::Error::other)?;
        if !self.config.gzip {
            return Ok(json);
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&json)?;
        encoder.finish()
    }

    async fn post(&self, endpoint: &Endpoint, body: Vec<u8>, deadline: Instant) -> Delivery {
        let content_type = if self.config.body == Body::Ndjson {
            "application/x-ndjson"
        } else {
            "application/json"
        };
        let mut request = self
            .client
            .post(&endpoint.url)
            .timeout(deadline.saturating_duration_since(Instant::now()))
            .header(CONTENT_TYPE, content_type)
            .body(body);
        if self.config.gzip {
            request = request.header(CONTENT_ENCODING, "gzip");
        }
        request = match &endpoint.auth {
            Auth::None => request,
            Auth::Basic { user, password } => request.basic_auth(user, Some(password)),
            Auth::Bearer(token) => request.bearer_auth(token),
        };
        match request.send().await {
            Ok(response) => classify(
                response.status(),
                &self.delivered,
                retry_after(response.headers()),
            ),
            Err(e) => Delivery::Retry {
                after: None,
                reason: describe(e),
            },
        }
    }
}

/// Answers the proven host with the proven address, and every other name with an error.
struct ProvenResolver(Proven);

impl reqwest::dns::Resolve for ProvenResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let found = self
            .0
            .address()
            .filter(|_| host.eq_ignore_ascii_case(self.0.host()));
        Box::pin(async move {
            let address = found.ok_or_else(|| format!("{host} has no proven address"))?;
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(address));
            Ok(addrs)
        })
    }
}

/// An error and its causes, with the URL left out: the caller names the endpoint.
pub(crate) fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text.push_str(": ");
        text.push_str(&next.to_string());
        cause = next.source();
    }
    text
}

impl Sink for HttpSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let body = match self.encode(batch) {
                Ok(body) => body,
                Err(e) => {
                    return Delivery::Reject {
                        reason: format!("encoding the batch: {e}"),
                    };
                }
            };
            let mut longest_wait = None;
            let mut retried = false;
            let mut reasons = Vec::new();
            let total = self.config.endpoints.len();
            for (index, endpoint) in self.config.endpoints.iter().enumerate() {
                let left = u32::try_from(total - index).unwrap_or(u32::MAX);
                let now = Instant::now();
                let share = now + deadline.saturating_duration_since(now) / left;
                let reason = match self.post(endpoint, body.clone(), share).await {
                    Delivery::Retry { after, reason } => {
                        retried = true;
                        longest_wait = longest_wait.max(after);
                        reason
                    }
                    Delivery::Hold { reason } => reason,
                    answer => return answer,
                };
                reasons.push(format!("{}: {reason}", without_userinfo(&endpoint.url)));
            }
            let reason = reasons.join("; ");
            if retried || reasons.is_empty() {
                Delivery::Retry {
                    after: longest_wait,
                    reason,
                }
            } else {
                Delivery::Hold { reason }
            }
        })
    }
}

/// What a status means for the batch that drew it.
fn classify(status: StatusCode, delivered: &[StatusCode], after: Option<Duration>) -> Delivery {
    if delivered.contains(&status) {
        return Delivery::Delivered;
    }
    let reason = format!("HTTP {status}");
    match status.as_u16() {
        400 | 413 | 422 => Delivery::Reject { reason },
        408 | 429 | 500..=599 => Delivery::Retry { after, reason },
        300..=499 => Delivery::Hold { reason },
        _ => Delivery::Retry { after, reason },
    }
}

pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_map_to_deliveries() {
        let delivered = [StatusCode::OK, StatusCode::CREATED, StatusCode::NO_CONTENT];
        let wait = Some(Duration::from_secs(7));
        let cases: &[(u16, &str)] = &[
            (200, "delivered"),
            (201, "delivered"),
            (204, "delivered"),
            (202, "retry"),
            (408, "retry"),
            (429, "retry"),
            (500, "retry"),
            (503, "retry"),
            (301, "hold"),
            (303, "hold"),
            (307, "hold"),
            (308, "hold"),
            (401, "hold"),
            (403, "hold"),
            (404, "hold"),
            (405, "hold"),
            (407, "hold"),
            (409, "hold"),
            (418, "hold"),
            (400, "reject"),
            (413, "reject"),
            (422, "reject"),
        ];
        for (code, want) in cases {
            let got = classify(StatusCode::from_u16(*code).unwrap(), &delivered, wait);
            let kind = match &got {
                Delivery::Delivered => "delivered",
                Delivery::Retry { after, .. } => {
                    assert_eq!(*after, wait, "HTTP {code} dropped Retry-After");
                    "retry"
                }
                Delivery::Hold { .. } => "hold",
                Delivery::Reject { .. } => "reject",
            };
            assert_eq!(kind, *want, "HTTP {code}");
        }
    }

    #[test]
    fn retry_after_reads_seconds_and_ignores_dates() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static(" 5 "));
        assert_eq!(retry_after(&headers), Some(Duration::from_secs(5)));
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Wed, 21 Oct 2026 07:28:00 GMT"),
        );
        assert_eq!(retry_after(&headers), None);
    }

    #[test]
    fn secrets_never_reach_debug_output() {
        let mut config = HttpSinkConfig::new(vec![
            Endpoint {
                url: "https://svc:hunter2@hub.example/ingest?x=1".into(),
                auth: Auth::Basic {
                    user: "u".into(),
                    password: "pw-basic".into(),
                },
            },
            Endpoint {
                url: "https://hub.example/ingest".into(),
                auth: Auth::Bearer("tok123".into()),
            },
        ]);
        config.headers = vec![("X-Api-Key".into(), "key-456".into())];
        config.proxy = ProxySetting::Url("http://pu:pp-proxy@proxy.example:3128".into());
        let shown = format!("{config:?}");
        for secret in ["hunter2", "pw-basic", "tok123", "key-456", "pp-proxy"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        for kept in ["hub.example/ingest?x=1", "X-Api-Key", "proxy.example:3128"] {
            assert!(shown.contains(kept), "{kept} missing from {shown}");
        }
        let sink = format!("{:?}", HttpSink::new(config).unwrap());
        assert!(
            !sink.contains("hunter2") && !sink.contains("key-456"),
            "{sink}"
        );
    }

    #[test]
    fn userinfo_is_cut_from_the_authority_only() {
        let cases = [
            ("https://u:p@h.example/a@b", "https://h.example/a@b"),
            ("https://u@h.example:8443", "https://h.example:8443"),
            ("https://h.example/p?q=a@b", "https://h.example/p?q=a@b"),
            ("not a url", "not a url"),
        ];
        for (url, want) in cases {
            assert_eq!(without_userinfo(url), want, "{url}");
        }
    }
}
