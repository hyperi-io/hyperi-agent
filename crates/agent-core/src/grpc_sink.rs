// Project:   hyperi-agent
// File:      crates/agent-core/src/grpc_sink.rs
// Purpose:   Delivers batches over gRPC with Vector's PushEvents protocol
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Delivers batches over gRPC with Vector's `PushEvents` protocol, which dfe-receiver takes.
//!
//! An `https://` receiver is reached over TLS. Plain `http://` is for a loopback address only.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::Url;
use scalo::tls::{ClientTlsConfig, TrustChoice};
use scalo::transport::vector_compat::VectorCompatClient;
use tokio::time::Instant;

use crate::http_sink::{TlsSettings, without_userinfo};
use crate::record::Record;
use crate::route::Proven;
use crate::secret::{Readers, read_trusted_file};
use crate::sink::{Delivery, DeliveryFuture, Sink};

/// Where and how to reach the receiver.
#[derive(Debug, Clone)]
pub struct GrpcSinkConfig {
    /// `https://`, or `http://` and a loopback host.
    pub url: String,
    /// How long a dial may take before the attempt is retried.
    pub connect_timeout: Duration,
    /// Trust and identity for an `https://` URL.
    pub tls: TlsSettings,
}

/// A gRPC sink that cannot be built.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct GrpcSinkError(String);

/// Sends each batch as one `PushEvents` call.
pub struct GrpcSink {
    config: GrpcSinkConfig,
    proven: Option<Proven>,
    /// The client, and the proven address its URL names.
    client: Mutex<(Option<SocketAddr>, Arc<VectorCompatClient>)>,
}

impl GrpcSink {
    /// A sink for `config`. The connection is made on the first batch.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcSinkError`] for a URL the client cannot use, a client identity others can
    /// read or change, or a trust or identity file that does not load.
    pub fn new(config: &GrpcSinkConfig) -> Result<Self, GrpcSinkError> {
        Ok(Self {
            config: config.clone(),
            proven: None,
            client: Mutex::new((None, Arc::new(client(config, None)?))),
        })
    }

    /// A sink that connects only to `proven`'s address, keeping the URL's host for TLS.
    ///
    /// # Errors
    ///
    /// As [`GrpcSink::new`].
    pub fn pinned(config: &GrpcSinkConfig, proven: Proven) -> Result<Self, GrpcSinkError> {
        Ok(Self {
            proven: Some(proven),
            ..Self::new(config)?
        })
    }

    /// The client for the proven address, built again when a proof moves it.
    fn client(&self) -> Result<Arc<VectorCompatClient>, String> {
        let mut current = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(proven) = &self.proven {
            let at = proven.address().ok_or("the route has no proven address")?;
            if current.0 != Some(at) {
                let built = client(&self.config, Some((at, proven.host())));
                *current = (Some(at), Arc::new(built.map_err(|e| e.to_string())?));
            }
        }
        Ok(Arc::clone(&current.1))
    }
}

/// The client for `config`, dialling `at` in place of the URL's host when given it.
fn client(
    config: &GrpcSinkConfig,
    at: Option<(SocketAddr, &str)>,
) -> Result<VectorCompatClient, GrpcSinkError> {
    let dial_ms = u64::try_from(config.connect_timeout.as_millis()).unwrap_or(u64::MAX);
    let failed = |e: &dyn std::fmt::Display| GrpcSinkError(e.to_string());
    let mut url = config.url.clone();
    if let Some((address, _)) = at {
        let mut pinned = Url::parse(&url).map_err(|e| failed(&e))?;
        pinned
            .set_ip_host(address.ip())
            .and_then(|()| pinned.set_port(Some(address.port())))
            .map_err(|()| failed(&format!("`{url}` has no host to replace")))?;
        url = pinned.to_string();
    }
    // Url lowercases the scheme, as validation read it.
    let over_tls = Url::parse(&url).map_err(|e| failed(&e))?.scheme() == "https";
    let client = if over_tls {
        let tls = &config.tls;
        if let Some(identity) = &tls.client_identity {
            read_trusted_file(identity, Readers::OwnerOnly).map_err(|e| failed(&e))?;
        }
        // One PEM file holds the identity: the certificate and the key are each read from it.
        let settings = ClientTlsConfig {
            trust: if tls.exclusive {
                TrustChoice::Bundle
            } else {
                TrustChoice::Native
            },
            ca_paths: tls.extra_ca.clone(),
            server_name: at.map(|(_, host)| host.to_owned()),
            client_cert_path: tls.client_identity.clone(),
            client_key_path: tls.client_identity.clone(),
            ..ClientTlsConfig::default()
        };
        VectorCompatClient::connect_lazy_tls(&url, dial_ms, &settings)
    } else {
        VectorCompatClient::connect_lazy_within(&url, dial_ms)
    };
    client.map_err(|e| failed(&e))
}

impl Sink for GrpcSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let values: Result<Vec<serde_json::Value>, _> =
                batch.iter().map(serde_json::to_value).collect();
            let values = match values {
                Ok(values) => values,
                Err(e) => {
                    return Delivery::Reject {
                        reason: format!("a record is not JSON: {e}"),
                    };
                }
            };
            let url = &without_userinfo(&self.config.url);
            let client = match self.client() {
                Ok(client) => client,
                Err(reason) => {
                    return Delivery::Retry {
                        after: None,
                        reason: format!("{url}: {reason}"),
                    };
                }
            };
            let sent = tokio::time::timeout_at(deadline, client.send_events_status(&values));
            match sent.await {
                Err(_) => Delivery::Retry {
                    after: None,
                    reason: format!("{url}: no answer by the attempt deadline"),
                },
                Ok(Ok(())) => Delivery::Delivered,
                Ok(Err(status)) => classify(url, &status),
            }
        })
    }
}

/// What a refused `PushEvents` means for the batch.
fn classify(url: &str, status: &tonic::Status) -> Delivery {
    let reason = format!("{url}: {:?}: {}", status.code(), status.message());
    if VectorCompatClient::is_permanent_rejection(status) {
        return Delivery::Reject { reason };
    }
    match status.code() {
        tonic::Code::Unauthenticated
        | tonic::Code::PermissionDenied
        | tonic::Code::Unimplemented
        | tonic::Code::NotFound => Delivery::Hold { reason },
        _ => Delivery::Retry {
            after: None,
            reason,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Delivery, GrpcSink, GrpcSinkConfig, classify};
    use crate::http_sink::TlsSettings;

    #[tokio::test]
    async fn an_https_url_in_any_case_gets_tls_and_its_identity_checked() {
        for url in ["https://collector:443", "HTTPS://collector:443"] {
            let config = GrpcSinkConfig {
                url: url.into(),
                connect_timeout: Duration::from_secs(1),
                tls: TlsSettings {
                    client_identity: Some("/no/such/identity.pem".into()),
                    ..TlsSettings::default()
                },
            };
            assert!(GrpcSink::new(&config).is_err(), "{url}");
        }
    }

    #[test]
    fn a_refusal_is_a_reject_a_wrong_receiver_a_hold_and_the_rest_a_retry() {
        let cases = [
            (tonic::Code::InvalidArgument, "reject"),
            (tonic::Code::DataLoss, "reject"),
            (tonic::Code::OutOfRange, "reject"),
            (tonic::Code::Unauthenticated, "hold"),
            (tonic::Code::PermissionDenied, "hold"),
            (tonic::Code::Unimplemented, "hold"),
            (tonic::Code::NotFound, "hold"),
            (tonic::Code::Unavailable, "retry"),
            (tonic::Code::ResourceExhausted, "retry"),
            (tonic::Code::DeadlineExceeded, "retry"),
            (tonic::Code::Internal, "retry"),
        ];
        for (code, wanted) in cases {
            let got = match classify("http://127.0.0.1:1", &tonic::Status::new(code, "x")) {
                Delivery::Reject { .. } => "reject",
                Delivery::Hold { .. } => "hold",
                Delivery::Retry { .. } => "retry",
                Delivery::Delivered => "delivered",
            };
            assert_eq!(got, wanted, "{code:?}");
        }
    }
}
