// Project:   hyperi-agent
// File:      crates/agent-core/src/syslog_sink.rs
// Purpose:   Sends records as RFC 5424 syslog messages over TCP or TLS
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Sends records as RFC 5424 syslog messages over TCP or TLS, framed by octet count
//! (RFC 6587).
//!
//! Syslog has no acknowledgement. A batch counts as delivered once it is written and
//! flushed, so a receiver that fails after that loses it. A connection the peer has already
//! closed is replaced before the write, so the loss is limited to a receiver that closes
//! between that check and the write.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::http_sink::TlsSettings;
use crate::record::Record;
use crate::route::Proven;
use crate::secret::{Readers, read_trusted_file};
use crate::sink::{Delivery, DeliveryFuture, Sink};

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

/// A setting the sink cannot use.
#[derive(Debug, thiserror::Error)]
#[error("syslog sink: {0}")]
pub struct SyslogSinkError(String);

/// A connection that can be written to and checked for a close by the peer.
trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

type Stream = Box<dyn Connection>;

/// Writes records to one syslog receiver, reconnecting after a failed write.
pub struct SyslogSink {
    config: SyslogSinkConfig,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    proven: Option<Proven>,
    /// The connection, and the proven address it was made to.
    conn: Mutex<Option<(Option<SocketAddr>, Stream)>>,
}

impl SyslogSink {
    /// A sink for `config`. Reads every certificate file now.
    ///
    /// # Errors
    ///
    /// Returns [`SyslogSinkError`] for an address with no port or a certificate file that
    /// cannot be read.
    pub fn new(config: SyslogSinkConfig) -> Result<Self, SyslogSinkError> {
        let host = host_of(&config.address)
            .ok_or_else(|| SyslogSinkError(format!("`{}` is not host:port", config.address)))?;
        let tls = match &config.tls {
            None => None,
            Some(settings) => {
                let name = ServerName::try_from(host.to_owned())
                    .map_err(|e| SyslogSinkError(format!("`{host}`: {e}")))?;
                Some((TlsConnector::from(Arc::new(client_config(settings)?)), name))
            }
        };
        Ok(Self {
            config,
            tls,
            proven: None,
            conn: Mutex::new(None),
        })
    }

    /// A sink that connects only to `proven`'s address, keeping the configured host for TLS.
    ///
    /// # Errors
    ///
    /// As [`SyslogSink::new`].
    pub fn pinned(config: SyslogSinkConfig, proven: Proven) -> Result<Self, SyslogSinkError> {
        Ok(Self {
            proven: Some(proven),
            ..Self::new(config)?
        })
    }

    fn encode(&self, batch: &[Record]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for record in batch {
            let line = self.format(record)?;
            if line.len() > self.config.max_message_bytes {
                return Err(format!(
                    "record {} is {} bytes, over max_message_bytes {}",
                    record.id,
                    line.len(),
                    self.config.max_message_bytes
                ));
            }
            out.extend_from_slice(format!("{} ", line.len()).as_bytes());
            out.extend_from_slice(line.as_bytes());
        }
        Ok(out)
    }

    fn format(&self, record: &Record) -> Result<String, String> {
        let pri = u16::from(self.config.facility) * 8 + 6;
        let when = record.time.unwrap_or(record.collected);
        // RFC 5424 allows six fraction digits at most.
        let when = when
            .replace_nanosecond(when.nanosecond() / 1000 * 1000)
            .unwrap_or(when);
        let when = when.format(&Rfc3339).unwrap_or_else(|_| "-".into());
        let body = serde_json::to_string(record).map_err(|e| e.to_string())?;
        Ok(format!(
            "<{pri}>1 {when} {} {} - {} - {body}",
            header(&record.host.name, 255),
            header(&self.config.app_name, 48),
            header(&record.source.kind, 32),
        ))
    }

    async fn send(
        &self,
        conn: &mut Option<(Option<SocketAddr>, Stream)>,
        frames: &[u8],
    ) -> io::Result<()> {
        let target = match &self.proven {
            None => None,
            Some(proven) => Some(proven.address().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the route has no proven address",
                )
            })?),
        };
        if let Some((to, stream)) = conn.as_mut()
            && (*to != target || peer_closed(stream).await)
        {
            *conn = None;
        }
        if conn.is_none() {
            *conn = Some((target, self.connect(target).await?));
        }
        let Some((_, stream)) = conn.as_mut() else {
            return Err(io::Error::other("no connection"));
        };
        stream.write_all(frames).await?;
        stream.flush().await
    }

    /// A connection to `target`, else to the configured address.
    async fn connect(&self, target: Option<SocketAddr>) -> io::Result<Stream> {
        let tcp = match target {
            Some(address) => TcpStream::connect(address).await?,
            None => TcpStream::connect(&self.config.address).await?,
        };
        tcp.set_nodelay(true)?;
        Ok(match &self.tls {
            None => Box::new(tcp),
            Some((connector, name)) => Box::new(connector.connect(name.clone(), tcp).await?),
        })
    }
}

/// Whether the peer has closed `stream`. A receiver never sends, so a read that returns at
/// once means a close or a reset, and one that would wait means the connection is open.
async fn peer_closed(stream: &mut Stream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::ZERO, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

impl Sink for SyslogSink {
    fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            let frames = match self.encode(batch) {
                Ok(frames) => frames,
                Err(reason) => return Delivery::Reject { reason },
            };
            let reason = {
                let mut conn = self.conn.lock().await;
                let sent = tokio::time::timeout_at(deadline, self.send(&mut conn, &frames)).await;
                let reason = match sent {
                    Ok(Ok(())) => return Delivery::Delivered,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "timed out".to_owned(),
                };
                *conn = None;
                reason
            };
            Delivery::Retry {
                after: None,
                reason: format!("syslog {}: {reason}", self.config.address),
            }
        })
    }
}

/// The host part of `host:port` or `[v6]:port`.
fn host_of(address: &str) -> Option<&str> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return port.parse::<u16>().ok().map(|_| host);
    }
    let (host, port) = address.rsplit_once(':')?;
    (!host.is_empty() && port.parse::<u16>().is_ok()).then_some(host)
}

/// A header field: printable ASCII with no spaces, at most `max` long, `-` when empty.
fn header(value: &str, max: usize) -> String {
    let field: String = value
        .chars()
        .filter(char::is_ascii_graphic)
        .take(max)
        .collect();
    if field.is_empty() { "-".into() } else { field }
}

/// The OS's trust plus `extra_ca`, or `extra_ca` alone, and the client identity if set.
pub(crate) fn client_config(settings: &TlsSettings) -> Result<ClientConfig, SyslogSinkError> {
    let fail = |what: &str, e: &dyn std::fmt::Display| SyslogSinkError(format!("{what}: {e}"));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut extra = Vec::new();
    for path in &settings.extra_ca {
        extra.extend(read_certs(path)?);
    }
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| fail("TLS versions", &e))?;
    let builder = if settings.exclusive {
        let mut roots = RootCertStore::empty();
        for cert in extra {
            roots.add(cert).map_err(|e| fail("extra_ca", &e))?;
        }
        builder.with_root_certificates(roots)
    } else {
        let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider)
            .map_err(|e| fail("OS trust", &e))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    };
    match &settings.client_identity {
        None => Ok(builder.with_no_client_auth()),
        Some(path) => {
            let pem = read_trusted_file(path, Readers::OwnerOnly)
                .map_err(|e| SyslogSinkError(e.to_string()))?;
            let key = PrivateKeyDer::from_pem_slice(&pem)
                .map_err(|e| fail(&path.display().to_string(), &e))?;
            builder
                .with_client_auth_cert(certs_in(&pem, path)?, key)
                .map_err(|e| fail("client_identity", &e))
        }
    }
}

fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, SyslogSinkError> {
    let pem =
        read_trusted_file(path, Readers::Anyone).map_err(|e| SyslogSinkError(e.to_string()))?;
    certs_in(&pem, path)
}

fn certs_in(pem: &[u8], path: &Path) -> Result<Vec<CertificateDer<'static>>, SyslogSinkError> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SyslogSinkError(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_of_reads_names_v4_and_v6_and_refuses_no_port() {
        let cases = [
            ("hub.example:6514", Some("hub.example")),
            ("10.0.0.5:514", Some("10.0.0.5")),
            ("[2001:db8::1]:6514", Some("2001:db8::1")),
            ("hub.example", None),
            ("hub.example:http", None),
            (":514", None),
            ("[2001:db8::1]", None),
        ];
        for (address, host) in cases {
            assert_eq!(host_of(address), host, "{address}");
        }
    }

    #[test]
    fn header_fields_keep_printable_ascii_only() {
        assert_eq!(header("web 01\u{e9}", 255), "web01");
        assert_eq!(header("", 10), "-");
        assert_eq!(header("abcdef", 3), "abc");
    }
}
