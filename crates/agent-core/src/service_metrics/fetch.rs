// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/fetch.rs
// Purpose:   Asks a service on this host for one page
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Asks a service on this host for one page.
//!
//! The connection is to a loopback address this makes itself, with one plain GET on it. There is
//! no redirect, proxy, cookie, credential or compression to turn off, as none is written here.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, CONNECTION, CONTENT_ENCODING, HOST, USER_AGENT};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::http_sink::shown_url;

/// How long a service has to answer, from the connect to the last byte.
pub(super) const LIMIT: Duration = Duration::from_secs(5);

/// The most a page may hold. A bigger one is refused whole, as part of a count reads as a reset.
const MOST_BYTES: usize = 1 << 20;

/// The classic text format, which every Prometheus client library can write.
const WANTED: &str = "text/plain;version=0.0.4";

/// One page of a service on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// Where it listens.
    pub at: SocketAddr,
    /// The site it is asked for, which picks the server block where several share a port.
    pub host: String,
    /// The path, and any query.
    pub path: String,
}

impl Page {
    pub(super) fn url(&self) -> String {
        format!("http://{}{}", self.at, self.path)
    }

    /// Its url and the site it is asked for, which tell it from every other page of this host.
    pub fn name(&self) -> String {
        let site = self
            .host
            .rsplit_once(':')
            .map_or(&*self.host, |(site, _)| site);
        let is_address = site.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
        if is_address || site == "localhost" {
            self.url()
        } else {
            format!("{} ({site})", self.url())
        }
    }
}

/// A page's [`name`](Page::name) as a log has it, as its path can be what keeps others off the
/// page. Any other endpoint is as it is.
pub fn shown_page(name: &str) -> String {
    if !name.starts_with("http://") {
        return name.to_owned();
    }
    let (url, site) = name.split_once(' ').unwrap_or((name, ""));
    format!("{} {site}", shown_url(url)).trim_end().to_owned()
}

/// The text of `page`, which has `limit` to answer.
pub(super) async fn get(page: &Page, limit: Duration) -> Result<String, String> {
    let answer = tokio::time::timeout(limit, ask(page)).await;
    answer
        .unwrap_or_else(|_| Err(format!("no whole answer in {:.1} s", limit.as_secs_f64())))
        .map_err(|why| format!("{}: {why}", shown_page(&page.name())))
}

async fn ask(page: &Page) -> Result<String, String> {
    if !page.at.ip().is_loopback() {
        return Err("not a loopback address".into());
    }
    let request = Request::get(&page.path)
        .header(HOST, &page.host)
        .header(USER_AGENT, "hyperi-agent")
        .header(ACCEPT, WANTED)
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(whole)?;
    let stream = TcpStream::connect(page.at).await.map_err(whole)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(whole)?;
    // The connection ends with this set, a call given up at its time limit included.
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let response = (sender.send_request(request).await).map_err(whole)?;
    if response.status() != StatusCode::OK {
        return Err(format!("it answered {}", response.status()));
    }
    if response.headers().contains_key(CONTENT_ENCODING) {
        return Err("it answered compressed, which wasn't asked for".into());
    }
    let body = Limited::new(response.into_body(), MOST_BYTES)
        .collect()
        .await
        .map_err(|e| whole(&*e))?;
    String::from_utf8(body.to_bytes().into()).map_err(|_| "it isn't text".to_owned())
}

/// An error with each cause under it, as hyper's own words leave them out.
fn whole(error: impl std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(under) = cause {
        text = format!("{text}: {under}");
        cause = under.source();
    }
    text
}

#[cfg(test)]
pub(super) mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Serves `answer` to one connection, and gives the page and the request it had.
    pub async fn serve(answer: Vec<u8>) -> (Page, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let page = Page {
            at: listener.local_addr().unwrap(),
            host: "www.example.com".into(),
            path: "/status?auto".into(),
        };
        let served = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") && stream.read_buf(&mut asked).await.unwrap() > 0 {}
            let _ = stream.write_all(&answer).await;
            String::from_utf8_lossy(&asked).into_owned()
        });
        (page, served)
    }

    #[tokio::test]
    async fn a_page_is_asked_for_by_its_site_with_nothing_of_the_agents() {
        let (page, served) =
            serve(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nup\n".into()).await;
        assert_eq!(get(&page, LIMIT).await.unwrap(), "up\n");
        let asked = served.await.unwrap();
        assert!(
            asked.starts_with("GET /status?auto HTTP/1.1\r\n"),
            "{asked}"
        );
        let asked = asked.to_lowercase();
        assert!(asked.contains("\r\nhost: www.example.com\r\n"), "{asked}");
        assert!(!asked.contains("cookie") && !asked.contains("authorization"));
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_whole_plain_page_is_refused() {
        let big = {
            let mut answer = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            answer.resize(answer.len() + MOST_BYTES + 1, b'a');
            answer
        };
        for (answer, want) in [
            (
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n".to_vec(),
                "302",
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx".to_vec(), "compressed"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort".to_vec(), "end of file"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff".to_vec(), "text"),
            (b"nonsense".to_vec(), "invalid"),
            (big, "length limit"),
        ] {
            let (page, _served) = serve(answer).await;
            let why = get(&page, LIMIT).await.unwrap_err();
            assert!(why.contains(want), "{want}: {why}");
        }
    }

    #[tokio::test]
    async fn only_a_loopback_address_is_asked() {
        let page = Page {
            at: "192.0.2.1:80".parse().unwrap(),
            host: "x".into(),
            path: "/".into(),
        };
        assert!(get(&page, LIMIT).await.unwrap_err().contains("loopback"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_service_that_never_finishes_costs_the_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let page = Page {
            at: listener.local_addr().unwrap(),
            host: "x".into(),
            path: "/".into(),
        };
        assert!(get(&page, LIMIT).await.unwrap_err().contains("5.0 s"));
    }
}
