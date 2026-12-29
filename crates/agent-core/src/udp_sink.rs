// Project:   hyperi-agent
// File:      crates/agent-core/src/udp_sink.rs
// Purpose:   Sends records one way over UDP through scalo's transport
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Sends records one way over UDP, for a network with no path back such as a data diode.
//!
//! A batch counts as delivered once the kernel has its packets. Repair packets stand in for some
//! of those lost on the way, and the receiver counts what never came.

use scalo::transport::{TransportBase as _, UdpConfig, UdpTransport};
use tokio::time::Instant;

use crate::record::Record;
use crate::sink::{DeliveryFuture, ReadyFuture, Sink, send_unconfirmed};

/// A setting the sink cannot use.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct UdpSinkError(String);

/// Sends each batch to one receiver, which never answers.
pub struct UdpSink {
    transport: UdpTransport,
    max_message_bytes: usize,
    /// What the log calls the receiver.
    to: String,
}

impl UdpSink {
    /// A sink for `config`. The address is looked up at the first batch.
    ///
    /// # Errors
    ///
    /// Returns [`UdpSinkError`] for a setting out of range.
    pub fn new(config: &UdpConfig) -> Result<Self, UdpSinkError> {
        Ok(Self {
            transport: UdpTransport::new(config).map_err(|e| UdpSinkError(e.to_string()))?,
            max_message_bytes: config.max_message_bytes,
            to: format!("udp {}", config.address),
        })
    }
}

impl Sink for UdpSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(send_unconfirmed(
            &self.transport,
            batch,
            deadline,
            self.max_message_bytes,
            &self.to,
        ))
    }

    /// Sends the repair packets still due and how many records there were, without which the
    /// receiver can't count what it lost at the end.
    fn close(&self) -> ReadyFuture<'_> {
        Box::pin(async move {
            if let Err(e) = self.transport.close().await {
                tracing::warn!(error = %e, "one-way UDP did not close");
            }
        })
    }
}
