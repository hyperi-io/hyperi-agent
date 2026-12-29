// Project:   hyperi-agent
// File:      crates/agent-core/src/syslog_sink.rs
// Purpose:   Sends records as RFC 5424 syslog messages through scalo's syslog transport
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Sends records as RFC 5424 syslog messages over TCP or TLS, framed by octet count
//! (RFC 6587), through scalo's syslog transport.
//!
//! Syslog has no acknowledgement. A batch counts as delivered once it is written and
//! flushed, so a receiver that fails after that loses it. A connection the peer has already
//! closed is replaced before the write, so the loss is limited to a receiver that closes
//! between that check and the write.

use std::sync::Arc;

use scalo::transport::syslog::{Facility, SyslogProtocol};
use scalo::transport::{SyslogConfig, SyslogTransport};
use tokio::time::Instant;

use crate::http_sink::TlsSettings;
use crate::record::Record;
use crate::route::Proven;
use crate::sink::{DATASET_HEADER, DeliveryFuture, HOSTNAME_HEADER, Sink, send_unconfirmed};

/// Facilities by their RFC 5424 code.
const FACILITIES: [Facility; 24] = [
    Facility::Kern,
    Facility::User,
    Facility::Mail,
    Facility::Daemon,
    Facility::Auth,
    Facility::Syslog,
    Facility::Lpr,
    Facility::News,
    Facility::Uucp,
    Facility::Cron,
    Facility::Authpriv,
    Facility::Ftp,
    Facility::Ntp,
    Facility::Audit,
    Facility::Alert,
    Facility::Clock,
    Facility::Local0,
    Facility::Local1,
    Facility::Local2,
    Facility::Local3,
    Facility::Local4,
    Facility::Local5,
    Facility::Local6,
    Facility::Local7,
];

/// Syslog sink settings.
#[derive(Debug, Clone)]
pub struct SyslogSinkConfig {
    /// `host:port`.
    pub address: String,
    /// TLS trust and identity. `None` sends plain TCP.
    pub tls: Option<TlsSettings>,
    /// Syslog facility, 0 to 23.
    pub facility: u8,
    /// The APP-NAME field.
    pub app_name: String,
    /// A longer message is rejected rather than cut.
    pub max_message_bytes: usize,
}

impl SyslogSinkConfig {
    fn to_scalo(&self) -> Result<SyslogConfig, SyslogSinkError> {
        let facility = *FACILITIES
            .get(usize::from(self.facility))
            .ok_or_else(|| SyslogSinkError(format!("facility {} is not 0 to 23", self.facility)))?;
        let tls = self
            .tls
            .as_ref()
            .map(TlsSettings::to_scalo)
            .transpose()
            .map_err(|e| SyslogSinkError(e.to_string()))?;
        Ok(SyslogConfig {
            address: self.address.clone(),
            protocol: if tls.is_some() {
                SyslogProtocol::Tls
            } else {
                SyslogProtocol::Tcp
            },
            facility,
            hostname_header: Some(HOSTNAME_HEADER.into()),
            app_name: Some(self.app_name.clone()),
            proc_id: Some("-".into()),
            msg_id_header: Some(DATASET_HEADER.into()),
            max_message_bytes: Some(self.max_message_bytes),
            tls,
            ..SyslogConfig::default()
        })
    }
}

/// A setting the sink cannot use.
#[derive(Debug, thiserror::Error)]
#[error("syslog sink: {0}")]
pub struct SyslogSinkError(String);

/// Writes records to one syslog receiver, reconnecting after a failed write.
pub struct SyslogSink {
    transport: SyslogTransport,
    max_message_bytes: usize,
    /// What the log calls the receiver.
    to: String,
}

impl SyslogSink {
    /// A sink for `config`. Reads every certificate file now.
    ///
    /// # Errors
    ///
    /// Returns [`SyslogSinkError`] for an address with no port or a certificate file that
    /// cannot be read.
    pub fn new(config: &SyslogSinkConfig) -> Result<Self, SyslogSinkError> {
        Self::build(config, None)
    }

    /// A sink that connects only to `proven`'s address, keeping the configured host for TLS.
    ///
    /// # Errors
    ///
    /// As [`SyslogSink::new`].
    pub fn pinned(config: &SyslogSinkConfig, proven: Proven) -> Result<Self, SyslogSinkError> {
        Self::build(config, Some(proven))
    }

    fn build(config: &SyslogSinkConfig, proven: Option<Proven>) -> Result<Self, SyslogSinkError> {
        let settings = config.to_scalo()?;
        let mut builder = SyslogTransport::builder(&settings);
        if let Some(proven) = proven {
            builder = builder.resolver(Arc::new(proven));
        }
        Ok(Self {
            transport: builder
                .build()
                .map_err(|e| SyslogSinkError(e.to_string()))?,
            max_message_bytes: config.max_message_bytes,
            to: format!("syslog {}", config.address),
        })
    }
}

impl Sink for SyslogSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(send_unconfirmed(
            &self.transport,
            batch,
            deadline,
            self.max_message_bytes,
            &self.to,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_facility_code_maps_to_its_name_and_24_is_refused() {
        for (code, facility) in FACILITIES.iter().enumerate() {
            assert_eq!(*facility as usize, code);
        }
        let config = |facility| SyslogSinkConfig {
            address: "hub.example:6514".into(),
            tls: None,
            facility,
            app_name: "hyperi-agent".into(),
            max_message_bytes: 8192,
        };
        assert!(config(23).to_scalo().is_ok());
        assert!(config(24).to_scalo().is_err());
    }
}
