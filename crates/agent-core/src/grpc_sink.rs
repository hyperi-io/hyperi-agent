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

use std::time::Duration;

use scalo::transport::vector_compat::{VectorCompatClient, VectorCompatTls};
use tokio::time::Instant;

use crate::http_sink::TlsSettings;
use crate::record::Record;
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
    client: VectorCompatClient,
    url: String,
}

impl GrpcSink {
    /// A sink for `config`. The connection is made on the first batch.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcSinkError`] for a URL the client cannot use, a client identity others can
    /// read or change, or a trust or identity file that does not load.
    pub fn new(config: &GrpcSinkConfig) -> Result<Self, GrpcSinkError> {
        let dial_ms = u64::try_from(config.connect_timeout.as_millis()).unwrap_or(u64::MAX);
        let failed = |e: &dyn std::fmt::Display| GrpcSinkError(e.to_string());
        let client = if config.url.starts_with("https://") {
            let tls = &config.tls;
            if let Some(identity) = &tls.client_identity {
                read_trusted_file(identity, Readers::OwnerOnly).map_err(|e| failed(&e))?;
            }
            // One PEM file holds the identity: the certificate and the key are each read from it.
            let settings = VectorCompatTls {
                native_roots: !tls.exclusive,
                extra_roots: tls.extra_ca.clone(),
                exclusive: tls.exclusive,
                domain: None,
                client_cert: tls.client_identity.clone(),
                client_key: tls.client_identity.clone(),
            };
            VectorCompatClient::connect_lazy_tls(&config.url, dial_ms, &settings)
        } else {
            VectorCompatClient::connect_lazy_within(&config.url, dial_ms)
        }
        .map_err(|e| failed(&e))?;
        Ok(Self {
            client,
            url: config.url.clone(),
        })
    }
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
            let sent = tokio::time::timeout_at(deadline, self.client.send_events_status(&values));
            match sent.await {
                Err(_) => Delivery::Retry {
                    after: None,
                    reason: format!("{}: no answer by the attempt deadline", self.url),
                },
                Ok(Ok(())) => Delivery::Delivered,
                Ok(Err(status)) => classify(&self.url, &status),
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
    use super::{Delivery, classify};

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
