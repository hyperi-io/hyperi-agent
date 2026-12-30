// Project:   hyperi-agent
// File:      tests/soak/receiver.rs
// Purpose:   A loopback HTTP intake the soak can take down and bring back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A loopback HTTP intake that records which soak lines it stored. It is hand-rolled on
//! tokio sockets because a flap has to close the listener and every open connection, which
//! `axum::serve` does not let a caller do.

use std::io::{ErrorKind, Read as _};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::stats::Ledger;

/// How the intake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Stores the batch and answers 200.
    Up,
    /// Closes the listener and every open connection, so a connect is refused.
    Refuse,
    /// Answers 503 and stores nothing.
    Unavailable,
    /// Reads the request and never answers, until the mode changes or the client gives up.
    Hang,
}

/// Counters the report prints.
#[derive(Debug, Default)]
pub struct Counters {
    /// Requests that reached the handler.
    pub requests: AtomicU64,
    /// Requests stored with a 200.
    pub stored_requests: AtomicU64,
    /// Soak lines in the requests that were stored.
    pub stored_lines: AtomicU64,
    /// Requests the parser could not read.
    pub bad_requests: AtomicU64,
}

/// A running intake.
pub struct Receiver {
    /// Where it listens, also while it is refusing.
    pub addr: SocketAddr,
    mode: watch::Sender<Mode>,
    /// What it has stored.
    pub ledger: Arc<Mutex<Ledger>>,
    /// What it has seen.
    pub counters: Arc<Counters>,
}

impl Receiver {
    /// Starts on a free loopback port, in [`Mode::Up`].
    pub async fn start(files: usize) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (mode, rx) = watch::channel(Mode::Up);
        let ledger = Arc::new(Mutex::new(Ledger::new(files)));
        let counters = Arc::new(Counters::default());
        tokio::spawn(accept_loop(
            listener,
            addr,
            rx,
            Arc::clone(&ledger),
            Arc::clone(&counters),
        ));
        Ok(Self {
            addr,
            mode,
            ledger,
            counters,
        })
    }

    /// Switches how the intake answers.
    pub fn set(&self, mode: Mode) {
        self.mode.send_replace(mode);
    }

    /// The URL to put in the agent's config.
    pub fn url(&self) -> String {
        format!("http://{}/ingest", self.addr)
    }
}

async fn accept_loop(
    first: TcpListener,
    addr: SocketAddr,
    mut mode: watch::Receiver<Mode>,
    ledger: Arc<Mutex<Ledger>>,
    counters: Arc<Counters>,
) {
    let mut listener = Some(first);
    loop {
        if *mode.borrow() == Mode::Refuse {
            listener = None;
            if mode.changed().await.is_err() {
                return;
            }
            continue;
        }
        let bound = match listener.take() {
            Some(l) => l,
            None => match rebind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("soak: cannot listen on {addr} again: {e:#}");
                    return;
                }
            },
        };
        loop {
            tokio::select! {
                accepted = bound.accept() => {
                    if let Ok((stream, _)) = accepted {
                        tokio::spawn(serve(
                            stream,
                            mode.clone(),
                            Arc::clone(&ledger),
                            Arc::clone(&counters),
                        ));
                    }
                }
                changed = mode.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if *mode.borrow() == Mode::Refuse {
                        break;
                    }
                }
            }
        }
    }
}

/// Binds `addr` again. The old listener has just closed, so the port may take a moment.
async fn rebind(addr: SocketAddr) -> Result<TcpListener> {
    let mut last = None;
    for _ in 0..100 {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(last.context("no bind attempt ran")?.into())
}

/// Waits until the mode is [`Mode::Refuse`].
async fn refused(mode: &mut watch::Receiver<Mode>) {
    while *mode.borrow_and_update() != Mode::Refuse {
        if mode.changed().await.is_err() {
            return;
        }
    }
}

async fn serve(
    mut stream: TcpStream,
    mut mode: watch::Receiver<Mode>,
    ledger: Arc<Mutex<Ledger>>,
    counters: Arc<Counters>,
) {
    let mut buffered = Vec::new();
    loop {
        let request = tokio::select! {
            () = refused(&mut mode) => return,
            read = read_request(&mut stream, &mut buffered) => read,
        };
        let body = match request {
            Ok(Some(body)) => body,
            Ok(None) => return,
            Err(e) => {
                eprintln!("soak: unreadable request: {e:#}");
                counters.bad_requests.fetch_add(1, Ordering::Relaxed);
                let _ = stream.write_all(&response(400, "Bad Request")).await;
                return;
            }
        };
        counters.requests.fetch_add(1, Ordering::Relaxed);
        let current = *mode.borrow();
        let reply = match current {
            Mode::Up => {
                let lines = store(&body, &ledger);
                counters.stored_requests.fetch_add(1, Ordering::Relaxed);
                counters.stored_lines.fetch_add(lines, Ordering::Relaxed);
                response(200, "OK")
            }
            Mode::Unavailable => response(503, "Service Unavailable"),
            Mode::Refuse => return,
            Mode::Hang => {
                // The client's attempt timeout ends this, or the next mode change does.
                let _ = mode.changed().await;
                return;
            }
        };
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

fn response(status: u16, reason: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} {reason}\r\ncontent-length: 0\r\n\r\n").into_bytes()
}

/// Reads one request and returns its body. `None` is a clean close between requests.
/// Anything beyond one `Content-Length` body is an error: the agent's sink sends exactly that.
async fn read_request(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let head_end = loop {
        if let Some(at) = find(buffered, b"\r\n\r\n") {
            break at;
        }
        let n = match stream.read_buf(buffered).await {
            Ok(n) => n,
            // Windows reports a client that left between requests as a reset, not an end.
            Err(e)
                if buffered.is_empty()
                    && matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    ) =>
            {
                0
            }
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return if buffered.is_empty() {
                Ok(None)
            } else {
                anyhow::bail!("closed inside a request head")
            };
        }
    };
    let head = String::from_utf8_lossy(&buffered[..head_end]).to_ascii_lowercase();
    anyhow::ensure!(
        !head.contains("transfer-encoding"),
        "a chunked body: the soak intake reads Content-Length only"
    );
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .context("no content-length")?
        .trim()
        .parse()?;
    let body_start = head_end + 4;
    while buffered.len() < body_start + length {
        let n = stream.read_buf(buffered).await?;
        anyhow::ensure!(n > 0, "closed inside a request body");
    }
    let body = buffered[body_start..body_start + length].to_vec();
    buffered.drain(..body_start + length);
    if !head.contains("content-encoding: gzip") {
        return Ok(Some(body));
    }
    let mut text = Vec::new();
    flate2::read::MultiGzDecoder::new(&body[..]).read_to_end(&mut text)?;
    Ok(Some(text))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The text a writer puts on each line, from which the intake reads the line back.
pub fn line_text(file: usize, seq: u64, width: usize) -> String {
    let mut text = format!("soak {file} {seq} ");
    while text.len() < width {
        text.push('x');
    }
    text
}

/// `(file, seq)` from a message made by [`line_text`], or `None` for any other record, such as
/// the agent's heartbeat.
pub fn parse_line(message: &str) -> Option<(usize, u64)> {
    let mut parts = message.split_ascii_whitespace();
    if parts.next()? != "soak" {
        return None;
    }
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Records every soak line in an NDJSON body and returns how many there were.
fn store(body: &[u8], ledger: &Mutex<Ledger>) -> u64 {
    let ids: Vec<(usize, u64)> = body
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
        .filter_map(|v| parse_line(v.get("event")?.get("message")?.as_str()?))
        .collect();
    {
        let mut ledger = ledger.lock().unwrap_or_else(PoisonError::into_inner);
        for &(file, seq) in &ids {
            ledger.record(file, seq);
        }
    }
    ids.len() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_reads_back_as_the_file_and_sequence_it_was_written_with() {
        let text = line_text(3, 41_000_000_000, 100);
        assert_eq!(text.len(), 100);
        assert_eq!(parse_line(&text), Some((3, 41_000_000_000)));
        assert_eq!(parse_line("heartbeat 1 2"), None);
        assert_eq!(parse_line("soak x 2"), None);
        assert_eq!(parse_line(""), None);
    }

    #[test]
    fn a_body_stores_its_soak_lines_and_skips_other_records() {
        let ledger = Mutex::new(Ledger::new(2));
        let body = [
            r#"{"event":{"message":"soak 0 0 xxx"}}"#,
            r#"{"event":{"message":"agent heartbeat"}}"#,
            r#"{"event":{"message":"soak 1 0 xxx"}}"#,
            r#"{"event":{"message":"soak 0 1 xxx"}}"#,
            "not json",
        ]
        .join("\n");
        assert_eq!(store(body.as_bytes(), &ledger), 3);
        let ledger = ledger.lock().unwrap();
        assert_eq!(ledger.stored_through(0), 2);
        assert_eq!(ledger.stored_through(1), 1);
    }
}
