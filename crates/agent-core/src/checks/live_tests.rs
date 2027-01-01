// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/live_tests.rs
// Purpose:   Tests of the live test, against a real TLS server on loopback
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use tokio_rustls::rustls::crypto::aws_lc_rs::{cipher_suite as suite, default_provider, kx_group};
use tokio_rustls::rustls::crypto::{CryptoProvider, SupportedKxGroup};
use tokio_rustls::rustls::version::{TLS12 as V12, TLS13 as V13};
use tokio_rustls::rustls::{
    ServerConfig, ServerConnection, SupportedCipherSuite, SupportedProtocolVersion,
};

use super::*;
use crate::checks::Version;
use crate::checks::facts::{Kind, Target, TargetId};
use crate::checks::service::{OnHost, Packages, READING};
use crate::checks::test_host::{Nginx, OneText};
use crate::discover;

type Versions<'a> = &'a [&'static SupportedProtocolVersion];
type KxGroups<'a> = &'a [&'static dyn SupportedKxGroup];

const ECDSA_256: SupportedCipherSuite = suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
const ECDSA_128: SupportedCipherSuite = suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
const AES_256: SupportedCipherSuite = suite::TLS13_AES_256_GCM_SHA384;
const AES_128: SupportedCipherSuite = suite::TLS13_AES_128_GCM_SHA256;

/// Runs `each` on every connection to a new loopback port, until the test's process ends.
fn listen(each: impl Fn(usize, &mut TcpStream) + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = listener.local_addr().unwrap();
    thread::spawn(move || {
        for (i, stream) in listener.incoming().enumerate() {
            each(i, &mut stream.unwrap());
        }
    });
    at
}

/// A TLS server that accepts these alone. With `first` it wants that much before the hello, and
/// answers it with `S`.
fn serve(
    versions: Versions<'_>,
    suites: &[SupportedCipherSuite],
    groups: KxGroups<'_>,
    first: Option<&'static [u8]>,
) -> SocketAddr {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let certificate = certificate.self_signed(&key).unwrap().der().clone();
    let provider = CryptoProvider {
        cipher_suites: suites.to_vec(),
        kx_groups: groups.to_vec(),
        ..default_provider()
    };
    let key = key.serialize_der().try_into().unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let config = Arc::new(config);
    listen(move |_, stream| {
        if let Some(first) = first {
            let mut given = vec![0; first.len()];
            stream.read_exact(&mut given).unwrap();
            assert_eq!(given, first);
            stream.write_all(b"S").unwrap();
        }
        let mut server = ServerConnection::new(Arc::clone(&config)).unwrap();
        // It ends in an error, as the caller never finishes a handshake.
        server.complete_io(stream).unwrap_err();
    })
}

/// A server that answers hello `i` with `answers[i]`, the last one from then on, and closes.
fn say(answers: &'static [&'static [u8]]) -> SocketAddr {
    listen(move |i, stream| {
        let mut head = [0; 5];
        stream.read_exact(&mut head).unwrap();
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        stream.read_exact(&mut vec![0; length]).unwrap();
        let answer = answers.get(i).or_else(|| answers.last()).unwrap();
        stream.write_all(answer).unwrap();
    })
}

fn door(at: SocketAddr) -> Door {
    Door {
        at,
        name: Some("localhost".to_owned()),
        is_postgresql: false,
    }
}

fn fact(check: &str, values: &[&str]) -> Fact {
    let id = TargetId::new("nginx").unwrap();
    let target = Target::new(id, "nginx".to_owned(), Kind::Service);
    let values = values.iter().map(|&value| value.to_owned()).collect();
    Fact::new(target, check, Method::Config, Found::Values(values))
}

/// The three facts of a config, one a check.
fn config(versions: &[&str], ciphers: &[&str], groups: &[&str]) -> Vec<Fact> {
    vec![
        fact("tls.versions", versions),
        fact("tls.ciphers", ciphers),
        fact("tls.groups", groups),
    ]
}

/// What the live facts beside `read` say, a check a line.
fn told(read: &[Fact], doors: &[Door], limit: Duration) -> Vec<String> {
    let shared = Shared::built_in().unwrap();
    let live = facts(&shared, read, doors, Instant::now() + limit);
    let say = |fact: &Fact| {
        assert_eq!(fact.method, Method::Live);
        let found = match &fact.found {
            Found::Values(values) => values.join(" "),
            Found::Unreadable(why) => format!("!{}", why.code()),
            Found::Off => unreachable!("a live test never says off"),
        };
        format!("{} {found}", fact.check)
    };
    live.iter().map(say).collect()
}

#[test]
fn a_server_says_what_it_accepts_and_what_its_config_left_out() {
    let both: Versions<'_> = &[&V12, &V13];
    let suites = &[AES_256, AES_128, ECDSA_256, ECDSA_128];
    let groups: KxGroups<'_> = &[kx_group::X25519, kx_group::SECP256R1];
    let all = serve(both, suites, groups, None);
    let only_13 = serve(&[&V13], &[AES_256], &[kx_group::SECP384R1], None);
    let only_12 = serve(&[&V12], suites, groups, None);
    let tls13_suites = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"];
    let listed = [
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    ];
    let every: Vec<&str> = [tls13_suites, listed].concat();
    for (at, read, wanted) in [
        // The config's spelling comes back where the server took one it lists.
        (
            all,
            config(&["TLSv1.2", "TLSv1.3"], &every, &["X25519", "prime256v1"]),
            vec![
                "tls.versions TLSv1.2 TLSv1.3",
                "tls.ciphers TLS_AES_128_GCM_SHA256 ECDHE-ECDSA-AES128-GCM-SHA256",
                "tls.groups prime256v1",
            ],
        ),
        (
            all,
            config(&["TLSv1.3"], &tls13_suites[..1], &["secp521r1"]),
            vec![
                "tls.versions TLSv1.2 TLSv1.3",
                "tls.ciphers TLS_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 \
                 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "tls.groups secp256r1 x25519",
            ],
        ),
        (
            only_13,
            config(
                &["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"],
                &every,
                &["P-384", "x25519"],
            ),
            vec![
                "tls.versions TLSv1.3",
                "tls.ciphers TLS_AES_256_GCM_SHA384",
                "tls.groups P-384",
            ],
        ),
        // Groups are asked for in TLS 1.3 alone.
        (
            only_12,
            config(&["TLSv1.2"], &listed, &["x25519"]),
            vec![
                "tls.versions TLSv1.2",
                "tls.ciphers ECDHE-ECDSA-AES128-GCM-SHA256",
            ],
        ),
    ] {
        let told = told(&read, &[door(at)], SERVICE);
        assert_eq!(told, wanted, "{read:?}");
    }
}

#[test]
fn a_check_has_a_live_fact_for_one_list_of_known_names_or_a_version_no_list_has() {
    let groups: KxGroups<'_> = &[kx_group::X25519];
    let at = serve(&[&V13], &[AES_256], groups, None);
    let versions = || fact("tls.versions", &["TLSv1.3"]);
    let with = |check: &str, found| Fact {
        found,
        ..fact(check, &[])
    };
    let unread = || with("tls.versions", Found::Unreadable(Unreadable::NotSet));
    for (read, wanted) in [
        (
            vec![versions(), fact("tls.ciphers", &["HIGH"])],
            vec!["tls.versions TLSv1.3"],
        ),
        (vec![versions(), fact("tls.versions", &["TLSv1.2"])], vec![]),
        (vec![versions(), unread()], vec![]),
        // One that no list has is told whatever the config says.
        (
            vec![unread()],
            vec!["tls.versions TLSv1.3", "tls.versions !error"],
        ),
        (
            vec![fact("tls.versions", &["?"])],
            vec!["tls.versions TLSv1.3", "tls.versions !error"],
        ),
        (
            vec![
                fact("tls.versions", &["TLSv1.1"]),
                fact("tls.versions", &["TLSv1.2"]),
            ],
            vec!["tls.versions TLSv1.3", "tls.versions !error"],
        ),
        // The config was turned off and the service still runs with the one before.
        (
            vec![with("tls.versions", Found::Off)],
            vec!["tls.versions TLSv1.3"],
        ),
        (vec![fact("tls.signatures", &["ed25519"])], vec![]),
    ] {
        assert_eq!(told(&read, &[door(at)], SERVICE), wanted, "{read:?}");
    }
}

#[test]
fn a_service_that_does_what_its_config_says_has_seven_connections() {
    let count = Arc::new(AtomicUsize::new(0));
    let groups: KxGroups<'_> = &[kx_group::X25519];
    let server = serve(&[&V12, &V13], &[AES_256, ECDSA_256], groups, None);
    let seen = Arc::clone(&count);
    let at = listen(move |_, stream| {
        seen.fetch_add(1, Ordering::SeqCst);
        let mut there = TcpStream::connect(server).unwrap();
        let mut back = there.try_clone().unwrap();
        let mut out = stream.try_clone().unwrap();
        let answer = thread::spawn(move || std::io::copy(&mut back, &mut out));
        std::io::copy(stream, &mut there).ok();
        there.shutdown(std::net::Shutdown::Both).ok();
        answer.join().unwrap().ok();
    });
    let suites = ["TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"];
    let mut read = config(&["TLSv1.2", "TLSv1.3"], &suites, &["X25519"]);
    assert_eq!(told(&read, &[door(at)], SERVICE).len(), 3);
    assert_eq!(count.swap(0, Ordering::SeqCst), 7);
    // What has no list to compare with is not asked for.
    read.truncate(1);
    assert_eq!(told(&read, &[door(at)], SERVICE).len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 4);
}

/// A fatal and a warning alert, and the start of a hello that never ends.
const REFUSES: &[u8] = &[21, 3, 3, 0, 2, 2, 70];
const UNKNOWN_NAME: &[u8] = &[21, 3, 3, 0, 2, 2, 112];
const BREAKS: &[u8] = &[21, 3, 3, 0, 2, 2, 80];
const WARNS: &[u8] = &[21, 3, 3, 0, 2, 1, 112];
const CUT: &[u8] = &[22, 3, 3, 0, 90, 2, 0, 0, 86, 3, 3];

#[test]
fn a_test_that_did_not_run_to_its_end_says_so_and_never_that_a_version_was_refused() {
    // Held and never listened on, so that no other test gets the port.
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let nothing_there = held.local_addr().unwrap();
    // It takes the connection and never answers.
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let limit = |why: &str| Duration::from_millis(if why == "!timeout" { 300 } else { 10_000 });
    let works = serve(&[&V13], &[AES_256], &[kx_group::X25519], None);
    let old: &[u8] = Box::leak(hello(0x0301, &[]).into_boxed_slice());
    let answers: &[&[u8]] = Box::leak(Box::new([old, REFUSES, b""]));
    let old_then_nothing = || say(answers);
    let tls12: &[u8] = Box::leak(hello(0x0303, &[]).into_boxed_slice());
    let breaks_below_12: &[&[u8]] = Box::leak(Box::new([BREAKS, BREAKS, tls12, REFUSES]));
    let breaks_at_13: &[&[u8]] = Box::leak(Box::new([REFUSES, REFUSES, tls12, BREAKS]));
    let read = [fact("tls.versions", &["TLSv1.1", "TLSv1.3"])];
    for (doors, why) in [
        (vec![], "!error"),
        (vec![nothing_there], "!error"),
        (vec![silent.local_addr().unwrap()], "!timeout"),
        (vec![say(&[REFUSES])], "!error"),
        (vec![say(&[REFUSES, REFUSES, b""])], "!error"),
        (vec![say(&[UNKNOWN_NAME])], "!error"),
        (vec![say(&[UNKNOWN_NAME, REFUSES])], "!error"),
        (vec![say(&[BREAKS])], "!error"),
        (vec![say(breaks_below_12)], "TLSv1.2"),
        (vec![say(breaks_at_13)], "TLSv1.2|!error"),
        (vec![say(&[WARNS])], "!error"),
        (vec![say(&[CUT])], "!error"),
        (vec![say(&[b"HTTP/1.1 400 Bad Request\r\n\r\n"])], "!error"),
        // One address that works says nothing of the other.
        (vec![works, nothing_there], "!error"),
        (vec![nothing_there, works], "!error"),
        // What one took that the config leaves out stands, and nothing is said to be refused.
        (vec![old_then_nothing()], "TLSv1.0|!error"),
        (vec![old_then_nothing(), nothing_there], "TLSv1.0|!error"),
        (vec![nothing_there, old_then_nothing()], "TLSv1.0|!error"),
    ] {
        // Windows can take as long to say nothing listens on a port as a connection may, and macOS
        // never says so of a port that is held.
        let is_slow = cfg!(any(windows, target_os = "macos")) && doors.contains(&nothing_there);
        let doors: Vec<Door> = doors.into_iter().map(door).collect();
        let told = told(&read, &doors, limit(why)).join("|");
        let slow = why.replace("!error", "!timeout");
        assert!(
            told.replace("tls.versions ", "") == why
                || is_slow && told.replace("tls.versions ", "") == slow,
            "{told}, not {why}: {doors:?}"
        );
    }
}

#[test]
fn postgresql_is_asked_for_tls_first() {
    let read = [fact("tls.versions", &["TLSv1.3"])];
    let first: &[u8] = &SSL_REQUEST;
    let on = serve(&[&V13], &[AES_256], &[kx_group::X25519], Some(first));
    let off = listen(|_, stream| {
        stream.read_exact(&mut [0; 8]).unwrap();
        stream.write_all(b"N").unwrap();
    });
    let broken = listen(|_, stream| stream.read_exact(&mut [0; 8]).unwrap());
    for (at, wanted, with_off) in [
        (on, "tls.versions TLSv1.3", "tls.versions TLSv1.3"),
        // One that has no TLS does what a config with it off says.
        (off, "tls.versions !error", "tls.versions "),
        (broken, "tls.versions !error", "tls.versions !error"),
    ] {
        let door = Door {
            is_postgresql: true,
            ..door(at)
        };
        assert_eq!(told(&read, std::slice::from_ref(&door), SERVICE), [wanted]);
        let is_off = [Fact {
            found: Found::Off,
            ..fact("tls.versions", &[])
        }];
        assert_eq!(told(&is_off, &[door], SERVICE), [with_off]);
        assert_eq!(told(&is_off, &[], SERVICE), Vec::<String>::new());
    }
}

/// A record with a `ServerHello` for `version`, whose extensions are `extensions`.
fn hello(version: u16, extensions: &[u8]) -> Vec<u8> {
    let extensions = sized(extensions);
    let parts = [
        &version.to_be_bytes()[..],
        &[7; 32],
        &[2, 1, 1],
        &[0xc0, 0x2f, 0],
        &extensions,
    ];
    let message = [&[2, 0], &sized(&parts.concat())[..]].concat();
    [&[HANDSHAKE, 3, 3], &sized(&message)[..]].concat()
}

#[test]
fn a_hello_before_tls_1_3_offers_extended_master_secret() {
    for version in ASKED {
        let hello = client_hello(version, &[0x1301], &[29], &[0x0403], None);
        let has = hello.windows(4).any(|part| part == [0, 23, 0, 0]);
        assert_eq!(has, version < TLS13, "{version:x}");
    }
}

#[test]
fn an_answer_is_read_whole_in_parts_and_never_past_its_end() {
    let retry = [0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0x11, 0xec];
    let chose = |version, group| {
        Ok(Answer::Chose(Chosen {
            version,
            suite: 0xc02f,
            group,
        }))
    };
    let whole = hello(TLS12, &retry);
    // The same message over two records.
    let parts =
        [&whole[5..25], &whole[25..]].map(|part| [&[HANDSHAKE, 3, 3], &sized(part)[..]].concat());
    let warned = [WARNS, &whole].concat();
    for (bytes, wanted) in [
        (hello(TLS12, &[]), chose(TLS12, None)),
        (whole.clone(), chose(TLS13, Some(0x11ec))),
        (parts.concat(), chose(TLS13, Some(0x11ec))),
        (warned, chose(TLS13, Some(0x11ec))),
        (REFUSES.to_vec(), Ok(Answer::Refused)),
        (vec![21, 3, 3, 0, 2, 2, 40], Ok(Answer::Refused)),
        (vec![21, 3, 3, 0, 2, 2, 71], Ok(Answer::Refused)),
    ] {
        assert_eq!(read_answer(&bytes), wanted, "{bytes:x?}");
        for end in 0..bytes.len() {
            assert_eq!(read_answer(&bytes[..end]), Ok(Answer::Unfinished), "{end}");
        }
    }
    let mut longer = whole;
    longer[8] = 0xff;
    for bytes in [
        b"HTTP/1.1 400".to_vec(),
        vec![21, 3, 3, 0, 1, 2],
        vec![21, 3, 3, 0, 2, 9, 9],
        UNKNOWN_NAME.to_vec(),
        // A message that is not a ServerHello, and one that ends in its random.
        vec![22, 3, 3, 0, 4, 1, 0, 0, 0],
        vec![22, 3, 3, 0, 6, 2, 0, 0, 2, 3, 3],
        // An extension that is longer than what holds it.
        hello(TLS12, &[0, 43, 0, 9, 3, 4]),
        hello(TLS12, &[0, 51, 0, 1, 3]),
    ] {
        assert_eq!(read_answer(&bytes), Err(Unreadable::Error), "{bytes:x?}");
    }
    assert_eq!(read_answer(&longer), Ok(Answer::Unfinished));
}

#[test]
fn a_config_says_where_its_tls_listeners_are() {
    let shared = Shared::built_in().unwrap();
    let own = [IpAddr::from([192, 0, 2, 7])];
    let at = |service: &str, text: &'static str| {
        let version = Version::new("2.4.60");
        let path = Path::new("/etc/x.conf");
        let doors =
            shared.services[service].doors(&shared, &OneText(text), path, version.as_ref(), &own);
        let line = |door: Door| {
            assert_eq!(door.is_postgresql, service == "postgresql");
            format!("{} {}", door.at, door.name.unwrap_or_default())
        };
        doors.into_iter().map(line).collect::<Vec<_>>()
    };
    let nginx = "http { \
        server { listen 80; listen 443 ssl http2; listen [::]:443 ssl; server_name a.test b.test; } \
        server { listen 443 ssl; server_name c.test; } \
        server { listen 192.0.2.7:8443 ssl; listen 192.0.2.8:8443 ssl; server_name *.d.test; } \
        server { listen b.test:9443 ssl; listen unix:/run/x ssl; listen 127.0.0.1 ssl; } \
        server { listen 444 quic; server_name _; } }";
    let apache = "Listen 80\nListen 8443 https\nListen 192.0.2.7:9443\nSSLEngine on\n\
        <VirtualHost *:443 192.0.2.8:443 [::1]:444>\nServerName a.test\n</VirtualHost>\n\
        <VirtualHost *:9443>\nServerName https://b.test\n</VirtualHost>\n\
        <VirtualHost *:80>\nSSLEngine off\n</VirtualHost>";
    let both = "ssl = on\nlisten_addresses = '*'\nlisten_addresses = 'localhost, 192.0.2.7, db'";
    for (service, text, wanted) in [
        (
            "nginx",
            nginx,
            &[
                "127.0.0.1:443 a.test",
                "[::1]:443 a.test",
                "192.0.2.7:8443 ",
                "127.0.0.1:80 ",
            ][..],
        ),
        (
            "apache",
            apache,
            &[
                "127.0.0.1:443 a.test",
                "[::1]:444 a.test",
                "192.0.2.7:9443 ",
                "127.0.0.1:80 ",
                "127.0.0.1:8443 ",
            ],
        ),
        ("postgresql", "ssl = on", &["127.0.0.1:5432 "]),
        ("postgresql", both, &["127.0.0.1:5432 ", "192.0.2.7:5432 "]),
        (
            "postgresql",
            "ssl = on\nport = 5433\nlisten_addresses = '::'",
            &["[::1]:5433 "],
        ),
        ("postgresql", "ssl = on\nlisten_addresses = ''", &[]),
        ("postgresql", "ssl = off\nport = 5433", &["127.0.0.1:5433 "]),
        ("nginx", "http { server { listen 80; } }", &[]),
        // The default server that takes no handshake gives way to the named one.
        (
            "nginx",
            "http { server { listen 443 ssl default_server; ssl_reject_handshake on; } \
                server { listen 443 ssl; server_name a.test; } }",
            &["127.0.0.1:443 a.test"],
        ),
    ] {
        assert_eq!(at(service, text), wanted, "{service}");
    }
}

#[test]
fn a_detected_service_is_asked_only_where_the_site_turns_it_on() {
    let at = serve(&[&V13], &[AES_256], &[kx_group::X25519], None);
    let text = format!(
        "http {{ server {{ listen 192.0.2.8:{0} ssl; listen {0} ssl; ssl_protocols TLSv1.3; }} }}",
        at.port()
    );
    let shared = Shared::built_in().unwrap();
    let all = |live, is_running, is_overridden| {
        let nginx: [Arc<dyn discover::Service>; 1] = [Arc::new(Nginx(is_overridden))];
        let host = OnHost {
            live,
            found: &nginx,
            overrides: &BTreeMap::new(),
            files: &OneText(text.clone().leak()),
            packages: &|_| Ok(Packages::new()),
            is_running: &|_| is_running,
            ends: Instant::now() + READING,
        };
        host.facts(&shared, &[])
    };
    let live = |live, is_running| {
        let facts = all(live, is_running, false).into_iter();
        facts
            .filter(|fact| fact.method == Method::Live)
            .collect::<Vec<_>>()
    };
    assert_eq!(live(false, true), []);
    // Another program can have the port of a service that is stopped.
    assert_eq!(live(true, false), []);
    let told = live(true, true);
    let versions = told.iter().find(|fact| fact.check == "tls.versions");
    let versions = versions.unwrap();
    assert_eq!(versions.found, Found::Values(vec!["TLSv1.3".to_owned()]));
    assert_eq!(versions.target.id.as_str(), "nginx");

    // The config of one whose start overrides it says nothing, and the live test still asks it.
    let (config, asked): (Vec<_>, Vec<_>) =
        (all(true, true, true).into_iter()).partition(|fact| fact.method != Method::Live);
    let unread = Found::Unreadable(Unreadable::Error);
    assert!(config.len() > 2 && config.iter().all(|fact| fact.found == unread));
    assert_eq!(asked, told);
}
