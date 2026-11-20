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

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// Full URL the batch is posted to.
    pub url: String,
    /// Its credentials.
    pub auth: Auth,
}

/// Which proxy requests go through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxySetting {
    /// Direct.
    None,
    /// The proxy the system names.
    System,
    /// This proxy URL.
    Url(String),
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
#[derive(Debug, Clone)]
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
    /// A file the TLS settings name could not be read.
    #[error("reading {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// A certificate, key, proxy, header or the client itself is invalid.
    #[error("{0}")]
    Invalid(String),
}

/// Posts batches to an HTTP intake.
#[derive(Debug)]
pub struct HttpSink {
    client: Client,
    config: HttpSinkConfig,
    delivered: Vec<StatusCode>,
}

impl HttpSink {
    /// Builds the client: OS trust plus `extra_ca`, the identity and the proxy.
    ///
    /// # Errors
    ///
    /// Returns [`HttpSinkError`] when a named file cannot be read or does not parse.
    pub fn new(config: HttpSinkConfig) -> Result<Self, HttpSinkError> {
        let invalid = |e: reqwest::Error| HttpSinkError::Invalid(e.to_string());
        let read = |path: &PathBuf| {
            std::fs::read(path).map_err(|source| HttpSinkError::Read {
                path: path.clone(),
                source,
            })
        };

        let mut headers = HeaderMap::new();
        for (name, value) in &config.headers {
            let name = HeaderName::try_from(name.as_str())
                .map_err(|e| HttpSinkError::Invalid(format!("header {name}: {e}")))?;
            let value = HeaderValue::try_from(value.as_str())
                .map_err(|e| HttpSinkError::Invalid(format!("header value: {e}")))?;
            headers.insert(name, value);
        }

        let mut builder = Client::builder()
            .user_agent(concat!("hyperi-agent/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10));

        let mut roots = Vec::new();
        for path in &config.tls.extra_ca {
            roots.extend(Certificate::from_pem_bundle(&read(path)?).map_err(invalid)?);
        }
        if config.tls.exclusive {
            builder = builder.tls_certs_only(roots);
        } else if !roots.is_empty() {
            builder = builder.tls_certs_merge(roots);
        }
        if let Some(path) = &config.tls.client_identity {
            builder = builder.identity(Identity::from_pem(&read(path)?).map_err(invalid)?);
        }
        builder = match &config.proxy {
            ProxySetting::None => builder.no_proxy(),
            ProxySetting::System => builder,
            ProxySetting::Url(url) => builder.proxy(Proxy::all(url.as_str()).map_err(invalid)?),
        };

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
                reason: format!("{}: {e}", endpoint.url),
            },
        }
    }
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
            let mut reasons = Vec::new();
            for endpoint in &self.config.endpoints {
                match self.post(endpoint, body.clone(), deadline).await {
                    Delivery::Retry { after, reason } => {
                        longest_wait = longest_wait.max(after);
                        reasons.push(format!("{}: {reason}", endpoint.url));
                    }
                    answer => return answer,
                }
            }
            Delivery::Retry {
                after: longest_wait,
                reason: reasons.join("; "),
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
        _ => Delivery::Retry { after, reason },
    }
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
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
            (401, "retry"),
            (403, "retry"),
            (404, "retry"),
            (405, "retry"),
            (407, "retry"),
            (409, "retry"),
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
    fn credentials_never_reach_debug_output() {
        let basic = format!(
            "{:?}",
            Auth::Basic {
                user: "u".into(),
                password: "hunter2".into()
            }
        );
        let bearer = format!("{:?}", Auth::Bearer("tok123".into()));
        assert!(
            !basic.contains("hunter2") && !bearer.contains("tok123"),
            "{basic} {bearer}"
        );
    }
}
