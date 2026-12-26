// Project:   hyperi-agent
// File:      crates/agent-core/src/dns.rs
// Purpose:   Lookups a route makes itself: listed DNS servers and the DNS over HTTPS cross-check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Lookups a route makes itself, through its own DNS servers or DNS over HTTPS.
//!
//! An answer is only a candidate address: the route's TLS proof decides whether it is used.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use reqwest::Url;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use scalo::tls::{CryptoProfile, KeyShare, ProfileSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::http_sink::describe;

/// The DNS over HTTPS resolvers asked by default, in order: Cloudflare, Quad9 and Google. Each
/// is named by an IP its certificate carries, so reaching one needs no lookup.
pub const FALLBACK: [&str; 3] = [
    "https://1.1.1.1/dns-query",
    "https://9.9.9.9/dns-query",
    "https://8.8.8.8/dns-query",
];

/// How long a resolver has before the next one is asked as well.
const STAGGER: Duration = Duration::from_millis(250);
/// How long one listed DNS server has to answer.
const SERVER_WAIT: Duration = Duration::from_secs(3);
const DNS_MESSAGE: &str = "application/dns-message";

/// A DNS over HTTPS client that trusts its own roots, never the OS store, and no proxy.
#[derive(Clone)]
pub struct Doh {
    client: reqwest::Client,
}

/// A resolver's answer: the name's addresses, empty when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohAnswer {
    /// The resolver that answered first.
    pub resolver: Url,
    /// The name's IPv4 then IPv6 addresses.
    pub addresses: Vec<IpAddr>,
}

impl Doh {
    /// A client trusting the root certificates built into the agent.
    ///
    /// # Errors
    ///
    /// The TLS or HTTP client could not be built.
    pub fn builtin() -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        Self::trusting(roots)
    }

    /// A client on the `public-web` profile, which public resolvers' CA chains need, trusting
    /// `roots` and nothing else.
    ///
    /// # Errors
    ///
    /// The TLS or HTTP client could not be built.
    pub fn trusting(roots: RootCertStore) -> Result<Self, String> {
        let profile = ProfileSettings::new(CryptoProfile::PublicWeb, KeyShare::default());
        let mut tls = ClientConfig::builder_with_provider(profile.provider())
            .with_protocol_versions(&profile.versions())
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Quad9 answers HTTP/1.1 with 505, so HTTP/2 goes first.
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(describe)?;
        Ok(Self { client })
    }

    /// `name`'s addresses from the first of `resolvers` to answer. Each is asked 250 ms after
    /// the one before it unless an answer has come.
    ///
    /// # Errors
    ///
    /// No resolver answered, each with its reason.
    pub async fn lookup(&self, resolvers: &[Url], name: &str) -> Result<DohAnswer, String> {
        let mut asking = JoinSet::new();
        let mut start = Duration::ZERO;
        for resolver in resolvers {
            let (client, resolver, name) = (self.client.clone(), resolver.clone(), name.to_owned());
            asking.spawn(async move {
                tokio::time::sleep(start).await;
                let (v4, v6) = tokio::join!(
                    ask_doh(&client, &resolver, &name, RecordType::A),
                    ask_doh(&client, &resolver, &name, RecordType::AAAA),
                );
                (resolver, either(v4, v6))
            });
            start += STAGGER;
        }
        let mut failed = Vec::new();
        while let Some(joined) = asking.join_next().await {
            match joined {
                Ok((resolver, Ok(addresses))) => {
                    return Ok(DohAnswer {
                        resolver,
                        addresses,
                    });
                }
                Ok((resolver, Err(e))) => failed.push(format!("{resolver}: {e}")),
                Err(e) => failed.push(e.to_string()),
            }
        }
        if failed.is_empty() {
            return Err("no resolver is listed".into());
        }
        Err(failed.join("; "))
    }
}

/// `name`'s addresses from the first of `servers` to answer, over UDP, or TCP when the answer
/// is cut short.
///
/// # Errors
///
/// No server answered, with the last server's reason.
pub async fn ask_servers(servers: &[SocketAddr], name: &str) -> io::Result<Vec<IpAddr>> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no DNS server is listed");
    for &server in servers {
        let (v4, v6) = tokio::join!(
            ask_server(server, name, RecordType::A),
            ask_server(server, name, RecordType::AAAA),
        );
        match either(v4, v6) {
            Ok(addresses) => return Ok(addresses),
            Err(e) => last = io::Error::other(format!("DNS server {server}: {e}")),
        }
    }
    Err(last)
}

async fn ask_server(server: SocketAddr, name: &str, kind: RecordType) -> io::Result<Vec<IpAddr>> {
    let asked = async {
        let query = query(Message::query(), name, kind)?;
        let any = if server.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(any).await?;
        socket.connect(server).await?;
        socket.send(&query.wire).await?;
        let mut buf = vec![0; 4096];
        loop {
            let n = socket.recv(&mut buf).await?;
            // Anything that is not the answer to this query is ignored, as a spoof would be.
            let Some(reply) = Message::from_vec(&buf[..n])
                .ok()
                .filter(|m| m.metadata.id == query.id)
            else {
                continue;
            };
            if reply.metadata.truncation {
                return over_tcp(server, &query).await;
            }
            return addresses(&reply).map_err(io::Error::other);
        }
    };
    tokio::time::timeout(SERVER_WAIT, asked)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer"))?
}

async fn over_tcp(server: SocketAddr, query: &Wire) -> io::Result<Vec<IpAddr>> {
    let mut stream = TcpStream::connect(server).await?;
    let length = u16::try_from(query.wire.len()).map_err(io::Error::other)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(&query.wire).await?;
    let mut length = [0; 2];
    stream.read_exact(&mut length).await?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).await?;
    let reply = Message::from_vec(&reply).map_err(io::Error::other)?;
    if reply.metadata.id != query.id {
        return Err(io::Error::other("the answer is to another query"));
    }
    addresses(&reply).map_err(io::Error::other)
}

async fn ask_doh(
    client: &reqwest::Client,
    resolver: &Url,
    name: &str,
    kind: RecordType,
) -> Result<Vec<IpAddr>, String> {
    // RFC 8484 asks for id 0, so a cache in between sees one query.
    let query = query(
        Message::new(0, MessageType::Query, OpCode::Query),
        name,
        kind,
    )
    .map_err(|e| e.to_string())?;
    let mut response = client
        .post(resolver.clone())
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(ACCEPT, DNS_MESSAGE)
        .body(query.wire)
        .send()
        .await
        .map_err(describe)?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    // A DNS message is at most 65,535 bytes, so reading stops past that.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > usize::from(u16::MAX) {
            return Err("the answer is longer than a DNS message".into());
        }
        body.extend_from_slice(&chunk);
    }
    let reply = Message::from_vec(&body).map_err(|e| e.to_string())?;
    addresses(&reply)
}

/// A query on the wire, and the id its answer carries.
struct Wire {
    id: u16,
    wire: Vec<u8>,
}

fn query(mut message: Message, name: &str, kind: RecordType) -> io::Result<Wire> {
    let name = Name::from_ascii(format!("{}.", name.trim_end_matches('.')))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, kind));
    Ok(Wire {
        id: message.metadata.id,
        wire: message.to_vec().map_err(io::Error::other)?,
    })
}

/// The addresses an answer carries. A name that does not exist has none.
fn addresses(reply: &Message) -> Result<Vec<IpAddr>, String> {
    if reply.metadata.message_type != MessageType::Response {
        return Err("the reply is not an answer".into());
    }
    match reply.metadata.response_code {
        ResponseCode::NoError => Ok(reply
            .answers
            .iter()
            .filter_map(|r| r.data.ip_addr())
            .collect()),
        ResponseCode::NXDomain => Ok(Vec::new()),
        code => Err(format!("the answer is {code}")),
    }
}

/// Both answers' addresses. One that failed is an error unless the other found an address, as
/// the name may well have the kind that was not answered.
fn either<E: ToString>(
    v4: Result<Vec<IpAddr>, E>,
    v6: Result<Vec<IpAddr>, E>,
) -> Result<Vec<IpAddr>, String> {
    match (v4, v6) {
        (Err(e), Err(_)) => Err(e.to_string()),
        (Ok(found), Err(e)) | (Err(e), Ok(found)) if found.is_empty() => Err(e.to_string()),
        (v4, v6) => Ok(v4
            .unwrap_or_default()
            .into_iter()
            .chain(v6.unwrap_or_default())
            .collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_round_trips_and_answers_read_by_their_code() {
        let wire = query(Message::query(), "collector.test", RecordType::A).unwrap();
        let mut reply = Message::from_vec(&wire.wire).unwrap();
        assert_eq!(reply.queries[0].name().to_ascii(), "collector.test.");
        assert!(reply.metadata.recursion_desired);
        assert!(addresses(&reply).is_err(), "a query is not an answer");

        reply.metadata.message_type = MessageType::Response;
        assert_eq!(addresses(&reply), Ok(Vec::new()));
        reply.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(addresses(&reply), Ok(Vec::new()), "no such name");
        reply.metadata.response_code = ResponseCode::ServFail;
        assert!(addresses(&reply).unwrap_err().contains("Server Failure"));
    }

    #[test]
    fn a_failed_query_is_an_error_unless_the_other_found_an_address() {
        type Answer = Result<Vec<IpAddr>, String>;
        let (v4, v6) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([0; 16]));
        let failed = || -> Answer { Err("SERVFAIL".into()) };
        let cases: [(Answer, Answer, Answer); 7] = [
            (Ok(vec![v4]), Ok(vec![v6]), Ok(vec![v4, v6])),
            (Ok(vec![v4]), Ok(vec![]), Ok(vec![v4])),
            (Ok(vec![v4]), failed(), Ok(vec![v4])),
            (Ok(vec![]), Ok(vec![]), Ok(vec![])),
            (Ok(vec![]), failed(), failed()),
            (failed(), Ok(vec![]), failed()),
            (failed(), failed(), failed()),
        ];
        for (a, aaaa, want) in cases {
            assert_eq!(either(a.clone(), aaaa.clone()), want, "{a:?} {aaaa:?}");
        }
    }

    #[test]
    fn the_default_resolvers_are_named_by_ip() {
        for resolver in FALLBACK {
            let host = Url::parse(resolver).unwrap().host_str().unwrap().to_owned();
            assert!(host.parse::<IpAddr>().is_ok(), "{resolver}");
        }
    }

    /// Asks the default resolvers over the internet: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn the_default_resolvers_answer_with_the_built_in_roots() {
        let doh = Doh::builtin().unwrap();
        for resolver in FALLBACK {
            let url = Url::parse(resolver).unwrap();
            let answer = doh.lookup(&[url], "one.one.one.one").await.unwrap();
            assert!(
                answer.addresses.contains(&IpAddr::from([1, 1, 1, 1])),
                "{resolver}: {answer:?}"
            );
        }
    }
}
