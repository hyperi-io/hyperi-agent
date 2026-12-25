// Project:   hyperi-agent
// File:      crates/agent-core/src/sink.rs
// Purpose:   The contract every sink implements
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The contract every sink implements.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use crate::otlp_sink::OtlpConnection;
use crate::record::Record;

/// A sink's answer for one batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Stored. The batch's cursors may be acknowledged.
    Delivered,
    /// Not stored this time: the sink, the network or the receiver is not ready. Cursors
    /// hold and the batch is sent again.
    Retry {
        /// How long the receiver asked to wait, if it said.
        after: Option<Duration>,
        /// For the agent's log.
        reason: String,
    },
    /// Not stored, and waiting will not fix it: the sink's address or credentials are wrong.
    /// Cursors hold, the pipeline logs an error and sends the batch again at its longest wait.
    Hold {
        /// For the agent's log.
        reason: String,
    },
    /// The receiver refused the data itself. The pipeline narrows it to one record.
    Reject {
        /// For the agent's log and the reject file.
        reason: String,
    },
}

/// The most a batch's buffer takes ahead of need. One long line at the head of a batch says
/// nothing of the rest, and past this the buffer grows as it fills.
const MAX_RESERVE: usize = 4 << 20;

/// Each record of `batch` as JSON, all slices of one buffer, so a batch costs one allocation.
pub(crate) fn json_payloads(batch: &[Record]) -> Result<Vec<Bytes>, serde_json::Error> {
    let Some((first, rest)) = batch.split_first() else {
        return Ok(Vec::new());
    };
    let mut buf = serde_json::to_vec(first)?;
    // Sized from the first record with a quarter spare, so the loop rarely grows it.
    let expected = buf.len().saturating_mul(rest.len()).saturating_mul(5) / 4;
    buf.reserve(expected.min(MAX_RESERVE));
    let mut ends = Vec::with_capacity(batch.len());
    ends.push(buf.len());
    for record in rest {
        serde_json::to_writer(&mut buf, record)?;
        ends.push(buf.len());
    }
    let buf = Bytes::from(buf);
    let mut start = 0;
    Ok(ends
        .into_iter()
        .map(|end| {
            let payload = buf.slice(start..end);
            start = end;
            payload
        })
        .collect())
}

/// A boxed future, so `dyn Sink` needs no async-trait.
pub type DeliveryFuture<'a> = Pin<Box<dyn Future<Output = Delivery> + Send + 'a>>;

/// What [`Sink::ready`] returns.
pub type ReadyFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Where records go.
pub trait Sink: Send + Sync + 'static {
    /// Delivers a batch. The attempt must answer by `deadline`: the pipeline drops the
    /// future then and treats it as a retry.
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a>;

    /// Resolves once the sink can deliver what it last refused, such as when a routed sink's
    /// route changes, and the pipeline's wait between attempts ends early. Never, by default.
    fn ready(&self) -> ReadyFuture<'_> {
        Box::pin(std::future::pending())
    }

    /// Delivers `batch` past a hold the sink keeps on bulk records, such as a routed sink's on a
    /// metered network, so a held agent still reports. `None`, by default and while no such
    /// hold is on, and the batch takes the pipeline.
    fn deliver_past_hold<'a>(
        &'a self,
        _batch: &'a [Record],
        _deadline: Instant,
    ) -> Option<DeliveryFuture<'a>> {
        None
    }

    /// What the heartbeat reports of the sink, if anything.
    fn state(&self) -> Option<serde_json::Value> {
        None
    }

    /// The OTLP connection the sink sends on, which the metrics push shares. `None` for every
    /// other sink, and for routes, which have no one connection.
    fn otlp_connection(&self) -> Option<OtlpConnection> {
        None
    }
}
