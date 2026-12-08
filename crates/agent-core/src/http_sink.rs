// Project:   hyperi-agent
// File:      crates/agent-core/src/http_sink.rs
// Purpose:   Posts batches to an HTTP intake through scalo's HTTP transport
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Posts batches to an HTTP intake through scalo's HTTP transport.
//!
//! Endpoints are tried in order within one attempt. They are one destination: a receiver
//! that drops repeats by record id sees the same ids from every endpoint.

use std::collections::BTreeMap;
use std::error::Error as _;
use std::fmt;
use std::future::Future as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use reqwest::header::{HeaderMap, RETRY_AFTER};
use scalo::compression::{Codec, Compression};
use scalo::framing::FramingConfig;
use scalo::sensitive::SensitiveString;
use scalo::tls::{ClientIdentityPem, ClientTlsConfig, TlsException, TrustChoice};
use scalo::transport::{
    HttpAuth, HttpEndpoint, HttpTransport, HttpTransportConfig, PayloadFormat, ProxyConfig,
    Record as WireRecord, RecordMeta, SendResult, TransportSender as _,
};
use tokio::time::Instant;

use crate::config::TlsProfile;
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

impl Auth {
    fn to_scalo(&self) -> HttpAuth {
        match self {
            Self::None => HttpAuth::None,
            Self::Basic { user, password } => HttpAuth::Basic {
                username: user.clone(),
                password: SensitiveString::new(password.as_str()),
            },
            Self::Bearer(token) => HttpAuth::Bearer {
                token: SensitiveString::new(token.as_str()),
            },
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

impl ProxySetting {
    pub(crate) fn to_scalo(&self) -> ProxyConfig {
        match self {
            Self::None => ProxyConfig::None,
            Self::System => ProxyConfig::System,
            Self::Url(url) => ProxyConfig::Url(SensitiveString::new(url.as_str())),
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
    /// The TLS profile.
    pub profile: TlsProfile,
    /// What the connection adds to the profile for a receiver that can't meet it.
    pub exception: Option<TlsException>,
}

impl TlsSettings {
    /// scalo's client TLS for these settings, once every named file passes the trust check.
    /// The client identity goes to scalo as the bytes checked, so the file is read once.
    /// Without `exclusive`, the OS verifier applies its own policy, and on Windows and macOS
    /// fetches a root the store lacks, with `extra_ca` added.
    pub(crate) fn to_scalo(&self) -> Result<ClientTlsConfig, SecretFileError> {
        for path in &self.extra_ca {
            read_trusted_file(path, Readers::Anyone)?;
        }
        let identity = match &self.client_identity {
            Some(path) => {
                let pem = read_trusted_file(path, Readers::OwnerOnly)?;
                Some(ClientIdentityPem::new(certificates(&pem), pem))
            }
            None => None,
        };
        Ok(ClientTlsConfig {
            profile: self.profile.to_scalo(),
            exception: self.exception.clone(),
            trust: if self.exclusive {
                TrustChoice::Bundle
            } else {
                TrustChoice::Platform
            },
            ca_paths: self.extra_ca.clone(),
            client_identity_pem: identity,
            ..ClientTlsConfig::default()
        })
    }
}

/// The `CERTIFICATE` blocks of `pem`, so the private key stays only in the buffer scalo wipes.
fn certificates(pem: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in pem.split_inclusive(|&b| b == b'\n') {
        let text = line.trim_ascii();
        if text == b"-----BEGIN CERTIFICATE-----" {
            inside = true;
        }
        if inside {
            out.extend_from_slice(line);
        }
        if text == b"-----END CERTIFICATE-----" {
            inside = false;
        }
    }
    out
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

    fn to_scalo(&self) -> Result<HttpTransportConfig, HttpSinkError> {
        let mut endpoints = self.endpoints.iter();
        let first = endpoints
            .next()
            .ok_or_else(|| HttpSinkError::Invalid("no endpoint".into()))?;
        let (framing_type, key) = match self.body {
            Body::EventsObject => ("json_wrapped", "events"),
            Body::Array => ("json_array", "records"),
            Body::Ndjson => ("ndjson", "records"),
        };
        Ok(HttpTransportConfig {
            endpoint: Some(first.url.clone()),
            auth: first.auth.to_scalo(),
            failover: endpoints
                .map(|e| HttpEndpoint {
                    url: e.url.clone(),
                    auth: Some(e.auth.to_scalo()),
                })
                .collect(),
            headers: self
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), SensitiveString::new(value.as_str())))
                .collect::<BTreeMap<_, _>>(),
            user_agent: Some(concat!("hyperi-agent/", env!("CARGO_PKG_VERSION")).into()),
            framing: FramingConfig {
                framing_type: framing_type.into(),
                key: key.into(),
            },
            compression: if self.gzip {
                Compression::new(Codec::Gzip).with_level(1)
            } else {
                Compression::NONE
            },
            success_status: self.delivered_status.clone(),
            proxy: self.proxy.to_scalo(),
            follow_redirects: false,
            // The pipeline caps every wait at its longest backoff, an hour at most.
            max_retry_after_ms: 3_600_000,
            connect_timeout_ms: 10_000,
            tls: self.tls.to_scalo().map_err(HttpSinkError::Read)?,
            ..HttpTransportConfig::default()
        })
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
    transport: HttpTransport,
    config: HttpSinkConfig,
    /// Every endpoint's URL without credentials, for a retry's reason.
    shown: String,
}

impl fmt::Debug for HttpSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl HttpSink {
    /// Builds the transport: OS trust plus `extra_ca`, the identity and the proxy.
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
        let settings = config.to_scalo()?;
        let mut builder = HttpTransport::builder(&settings);
        if let Some(proven) = proven {
            builder = builder.resolver(Arc::new(proven));
        }
        // A send-only transport starts without waiting on anything, so one poll finishes it.
        let start = std::pin::pin!(builder.start());
        let Poll::Ready(started) = start.poll(&mut Context::from_waker(Waker::noop())) else {
            return Err(HttpSinkError::Invalid(
                "the HTTP transport did not start".into(),
            ));
        };
        let transport = started.map_err(|e| HttpSinkError::Invalid(e.to_string()))?;
        let shown = config
            .endpoints
            .iter()
            .map(|e| without_userinfo(&e.url))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            transport,
            config,
            shown,
        })
    }

    fn encode(batch: &[Record]) -> Result<Vec<WireRecord>, serde_json::Error> {
        batch
            .iter()
            .map(|record| {
                Ok(WireRecord {
                    payload: serde_json::to_vec(record)?.into(),
                    key: None,
                    headers: Vec::new(),
                    metadata: RecordMeta {
                        timestamp_ms: None,
                        format: PayloadFormat::Json,
                    },
                })
            })
            .collect()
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
            let records = match Self::encode(batch) {
                Ok(records) => records,
                Err(e) => {
                    return Delivery::Reject {
                        reason: format!("encoding the batch: {e}"),
                    };
                }
            };
            let retry = |after| Delivery::Retry {
                after,
                reason: format!("not stored by {}", self.shown),
            };
            match self.transport.send_batch_by(&records, deadline).await {
                SendResult::Ok => Delivery::Delivered,
                SendResult::Backpressured => retry(None),
                SendResult::RetryAfter(after) => retry(Some(after)),
                SendResult::Reject(e) => Delivery::Reject {
                    reason: e.to_string(),
                },
                SendResult::FilteredDlq => Delivery::Reject {
                    reason: "the batch is over the HTTP body limit".into(),
                },
                SendResult::Fatal(e) => Delivery::Hold {
                    reason: e.to_string(),
                },
            }
        })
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
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn an_identity_file_gives_its_certificates_and_keeps_its_key_out() {
        let cert =
            |n: u8| format!("-----BEGIN CERTIFICATE-----\nC{n}\n-----END CERTIFICATE-----\n");
        let key = "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n";
        let crlf = cert(3).replace('\n', "\r\n");
        let cases = [
            (
                format!("{}{}{key}", cert(1), cert(2)),
                format!("{}{}", cert(1), cert(2)),
            ),
            (format!("{key}{}", cert(1)), cert(1)),
            (format!("{crlf}{key}"), crlf),
            (key.to_owned(), String::new()),
        ];
        for (file, want) in cases {
            let got = certificates(file.as_bytes());
            assert_eq!(String::from_utf8(got).unwrap(), want, "{file:?}");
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

    #[tokio::test]
    async fn secrets_never_reach_debug_output() {
        let mut config = HttpSinkConfig::new(vec![
            Endpoint {
                url: "https://svc:hunter2@hub.example/ingest?x=1".into(),
                auth: Auth::None,
            },
            Endpoint {
                url: "https://hub.example/ingest".into(),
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
