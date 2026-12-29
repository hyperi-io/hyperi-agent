// Project:   hyperi-agent
// File:      crates/agent-core/src/sink.rs
// Purpose:   The contract every sink implements
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The contract every sink implements.

use std::fmt::NumBuffer;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use scalo::transport::{
    Header, PayloadFormat, Record as WireRecord, RecordMeta, SendResult, TIME_UNIX_NANO_HEADER,
    TransportSender,
};
use tokio::time::Instant;

use crate::otlp_sink::OtlpConnection;
use crate::record::Record;
use crate::tags::Dataset;

/// The record header with the host's name.
pub(crate) const HOSTNAME_HEADER: &str = "host.name";

/// The record header with the dataset, or the source's type for a record sent without one.
pub(crate) const DATASET_HEADER: &str = "dataset";

/// More than a transport adds to a record: the headers above, or an RFC 5424 header, whose
/// longest fields add up to about 520 bytes.
const MAX_HEADER_BYTES: usize = 1024;

/// A sink's answer for one batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Stored, or written where the receiver confirms nothing. The batch's cursors may be
    /// acknowledged.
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
    /// Refused by a receiver that has taken nothing yet, such as the next route's, so the data
    /// may not be at fault. The pipeline sends its start record there before the batch again.
    Unconfirmed {
        /// For the agent's log.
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

/// `record` as scalo sends it: the whole record as the payload, and what routes it beside it.
fn wire(record: &Record, payload: Bytes) -> WireRecord {
    static NAMES: LazyLock<[Arc<str>; 3]> =
        LazyLock::new(|| [HOSTNAME_HEADER, DATASET_HEADER, TIME_UNIX_NANO_HEADER].map(Arc::from));
    let [hostname, dataset, time] = &*NAMES;
    let stamp = &record.stamp;
    let kind = (record.tags.dataset.as_deref()).map_or(stamp.source.kind.as_str(), Dataset::as_str);
    let header = |name: &Arc<str>, value: &str| -> Header {
        (Arc::clone(name), Bytes::copy_from_slice(value.as_bytes()))
    };
    let mut headers = vec![header(hostname, &stamp.host.name), header(dataset, kind)];
    let when = record.time.unwrap_or(record.collected);
    if let Ok(nanos) = u64::try_from(when.unix_timestamp_nanos()) {
        headers.push(header(time, nanos.format_into(&mut NumBuffer::new())));
    }
    WireRecord {
        payload,
        key: None,
        headers,
        metadata: RecordMeta {
            timestamp_ms: None,
            format: PayloadFormat::Json,
        },
    }
}

/// Sends `batch` over a transport whose receiver confirms nothing, so it counts as delivered once
/// it is written. `to` names the receiver in the agent's log.
pub(crate) async fn send_unconfirmed(
    transport: &impl TransportSender,
    batch: &[Record],
    deadline: Instant,
    max_message_bytes: usize,
    to: &str,
) -> Delivery {
    let records: Vec<WireRecord> = match json_payloads(batch) {
        Ok(payloads) => (batch.iter().zip(payloads))
            .map(|(r, p)| wire(r, p))
            .collect(),
        Err(e) => {
            return Delivery::Reject {
                reason: format!("encoding the batch: {e}"),
            };
        }
    };
    let too_big = || Delivery::Reject {
        reason: format!("a record is over max_message_bytes {max_message_bytes}"),
    };
    // scalo sends the records beside an oversize one, and narrowing would send them again. It
    // encodes a record to size it, so only one near the limit is asked about.
    let near = max_message_bytes.saturating_sub(MAX_HEADER_BYTES);
    let refused =
        |r: &WireRecord| r.payload.len() > near && transport.dead_letter_reason(r).is_some();
    if records.iter().any(refused) {
        return too_big();
    }
    match transport.send_batch_by(&records, deadline).await {
        SendResult::Ok => Delivery::Delivered,
        SendResult::Backpressured | SendResult::RetryAfter(_) => Delivery::Retry {
            after: None,
            reason: format!("{to}: not written"),
        },
        SendResult::FilteredDlq => too_big(),
        SendResult::Reject(e) => Delivery::Reject {
            reason: e.to_string(),
        },
        SendResult::Fatal(e) => Delivery::Hold {
            reason: e.to_string(),
        },
    }
}

/// A boxed future, so `dyn Sink` needs no async-trait.
pub type DeliveryFuture<'a> = Pin<Box<dyn Future<Output = Delivery> + Send + 'a>>;

/// What [`Sink::ready`] and [`Sink::close`] return.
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

    /// Sends what the sink still owes the receiver, once the pipeline has sent its last batch.
    /// Nothing, by default.
    fn close(&self) -> ReadyFuture<'_> {
        Box::pin(std::future::ready(()))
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
