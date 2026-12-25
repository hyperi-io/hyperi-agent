// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/live.rs
// Purpose:   Asks a running service which TLS settings it accepts
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Asks a running service which TLS settings it accepts, to set beside what its config says.
//!
//! Each question is one connection with one `ClientHello`. The server's hello or its alert is the
//! answer, and nothing is sent after it, so no handshake is finished and no key is made.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::Shared;
use super::facts::{Fact, Found, Method, Unreadable};
use super::names::{Axis, Index, Names};
use super::service::is_tls13;

/// The limits on one connection, on one copy of a service and on a whole scan.
const CONNECTION: Duration = Duration::from_secs(2);
const SERVICE: Duration = Duration::from_secs(10);
pub(super) const SCAN: Duration = Duration::from_secs(30);
/// Most bytes read of one answer.
const MAX_ANSWER: usize = 16 * 1024;
/// Most addresses of one copy of a service that are asked.
const MAX_DOORS: usize = 4;
/// Most times a server is asked again without what it chose.
const MAX_EXTRAS: usize = 4;

const VERSIONS: (Axis, &str) = (Axis::Versions, "tls.versions");
const CIPHERS: (Axis, &str) = (Axis::Ciphers, "tls.ciphers");
const GROUPS: (Axis, &str) = (Axis::Groups, "tls.groups");

const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;
/// TLS 1.0 to 1.3, each asked for alone.
const ASKED: [u16; 4] = [0x0301, 0x0302, TLS12, TLS13];

/// PostgreSQL's `SSLRequest`, which it answers with `S` where it has TLS.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

/// Where a service takes TLS connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Door {
    pub at: SocketAddr,
    /// The server name to ask for.
    pub name: Option<String>,
    pub is_postgresql: bool,
}

/// The addresses of this host's interfaces, or none where they can't be listed.
pub(super) fn own_addresses() -> Vec<IpAddr> {
    let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    let addresses = networks
        .values()
        .flat_map(sysinfo::NetworkData::ip_networks);
    addresses.map(|one| one.addr).collect()
}

/// The live facts beside `read`, the facts of the config of one copy of a service that listens at
/// `doors`. A check has one where the config gives it a single list, all of known names.
pub(super) fn facts(
    shared: &Shared,
    read: &[Fact],
    doors: &[Door],
    scan_ends: Instant,
) -> Vec<Fact> {
    let own = Index::default();
    let names = Names {
        shared: &shared.names,
        own: &own,
    };
    let listed = |(axis, check): (Axis, &str)| {
        let mut facts = read.iter().filter(|fact| fact.check == check);
        let (Some(fact), None) = (facts.next(), facts.next()) else {
            return None;
        };
        match &fact.found {
            Found::Values(values) if !values.is_empty() => {
                let is_known = |value: &String| names.find(axis, value).is_some();
                values.iter().all(is_known).then_some((fact, values))
            }
            _ => None,
        }
    };
    let config = [VERSIONS, CIPHERS, GROUPS].map(|asked| Some((asked, listed(asked)?)));
    if config.iter().all(Option::is_none) {
        return Vec::new();
    }
    let offer = Offer::new(&shared.names);
    let codes = |asked: (Axis, &str)| {
        let (_, values) = listed(asked)?;
        Some(offer.codes_of(names, asked.0, values))
    };
    let (suites, groups) = (codes(CIPHERS), codes(GROUPS));
    let ends = scan_ends.min(Instant::now() + SERVICE);
    let start = if doors.is_empty() {
        Err(Unreadable::Error)
    } else {
        Ok(Vec::new())
    };
    let mut heard: [Result<Vec<u16>, _>; 3] = [start.clone(), start.clone(), start];
    for door in doors.iter().take(MAX_DOORS) {
        let caller = Caller {
            offer: &offer,
            door,
            ends,
        };
        for (held, answer) in heard
            .iter_mut()
            .zip(caller.ask_all(suites.as_deref(), groups.as_deref()))
        {
            let before = std::mem::replace(held, Err(Unreadable::Error));
            *held = before.and_then(|before| Ok([before, answer?].concat()));
        }
    }
    let mut out = Vec::new();
    for (config, heard) in config.into_iter().zip(heard) {
        let Some(((axis, check), (fact, values))) = config else {
            continue;
        };
        let found = match heard {
            // It has no version the test is for.
            Ok(codes) if codes.is_empty() => continue,
            Ok(codes) => Found::Values(offer.spell(names, axis, &codes, values)),
            Err(why) => Found::Unreadable(why),
        };
        out.push(Fact::new(fact.target.clone(), check, Method::Live, found));
    }
    out
}

/// Every code point this release has a name for.
struct Offer<'a> {
    versions: Vec<(u16, &'a str)>,
    ciphers: Vec<(u16, &'a str)>,
    groups: Vec<(u16, &'a str)>,
    signatures: Vec<u16>,
}

impl<'a> Offer<'a> {
    fn new(names: &'a Index) -> Self {
        Self {
            versions: names.codes(Axis::Versions),
            ciphers: names.codes(Axis::Ciphers),
            groups: names.codes(Axis::Groups),
            signatures: codes(&names.codes(Axis::Signatures)),
        }
    }

    fn table(&self, axis: Axis) -> &[(u16, &'a str)] {
        match axis {
            Axis::Versions => &self.versions,
            Axis::Ciphers => &self.ciphers,
            Axis::Groups => &self.groups,
            Axis::Signatures | Axis::Certificates => &[],
        }
    }

    /// The suites of TLS 1.3, or of the versions before it.
    fn suites(&self, version: u16) -> Vec<u16> {
        let is_wanted = |(_, name): &&(u16, &str)| is_tls13(name) == (version == TLS13);
        let suites = self.ciphers.iter().filter(is_wanted);
        suites.map(|(code, _)| *code).collect()
    }

    fn codes_of(&self, names: Names<'_>, axis: Axis, values: &[String]) -> Vec<u16> {
        let wanted: Vec<String> = (values.iter())
            .filter_map(|value| names.find(axis, value))
            .collect();
        let table = self.table(axis).iter();
        let is_named = |(_, name): &&(u16, &str)| wanted.iter().any(|one| one == name);
        table.filter(is_named).map(|(code, _)| *code).collect()
    }

    /// `codes` by name, each once and spelled as in `config` where that has it.
    fn spell(&self, names: Names<'_>, axis: Axis, codes: &[u16], config: &[String]) -> Vec<String> {
        let heard = self
            .table(axis)
            .iter()
            .filter(|(code, _)| codes.contains(code));
        heard
            .map(|(_, name)| {
                let is_it = |value: &&String| names.find(axis, value).as_deref() == Some(*name);
                (config.iter().find(is_it)).map_or_else(|| (*name).to_owned(), Clone::clone)
            })
            .collect()
    }
}

fn codes(table: &[(u16, &str)]) -> Vec<u16> {
    table.iter().map(|(code, _)| *code).collect()
}

/// What a server chose from a `ClientHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chosen {
    pub version: u16,
    pub suite: u16,
    pub group: Option<u16>,
}

/// One address of a service, and when to stop asking it.
struct Caller<'a> {
    offer: &'a Offer<'a>,
    door: &'a Door,
    ends: Instant,
}

impl Caller<'_> {
    /// The versions, suites and groups the server accepts. The last two have what it chose and
    /// what it takes that `suites` and `groups`, the config's, don't have. One with no list from
    /// the config isn't asked for.
    fn ask_all(
        &self,
        suites: Option<&[u16]>,
        groups: Option<&[u16]>,
    ) -> [Result<Vec<u16>, Unreadable>; 3] {
        let accepted = match self.versions() {
            Ok(accepted) => accepted,
            Err(why) => return [Err(why), Err(why), Err(why)],
        };
        let all_groups = codes(&self.offer.groups);
        let mut ciphers = Ok(Vec::new());
        let mut exchanges = Ok(Vec::new());
        for chosen in &accepted {
            let version = chosen.version;
            if let Some(suites) = suites
                && version >= TLS12
            {
                let more = more(chosen.suite, suites, self.offer.suites(version), |left| {
                    let chosen = self.ask(version, left, &all_groups)?;
                    Ok(chosen.map(|chosen| chosen.suite))
                });
                ciphers = ciphers.and_then(|held| Ok([held, more?].concat()));
            }
            if let Some(groups) = groups
                && version == TLS13
            {
                let suites = self.offer.suites(version);
                exchanges = chosen.group.ok_or(Unreadable::Error).and_then(|first| {
                    more(first, groups, all_groups.clone(), |left| {
                        let chosen = self.ask(version, &suites, left)?;
                        let group = |chosen: Chosen| chosen.group.ok_or(Unreadable::Error);
                        chosen.map(group).transpose()
                    })
                });
            }
        }
        let versions = accepted.iter().map(|chosen| chosen.version).collect();
        [Ok(versions), ciphers, exchanges]
    }

    /// What the server chose for each version it accepts. One that refuses all four has said
    /// nothing of its versions.
    fn versions(&self) -> Result<Vec<Chosen>, Unreadable> {
        let groups = codes(&self.offer.groups);
        let mut accepted = Vec::new();
        for version in ASKED {
            accepted.extend(self.ask(version, &self.offer.suites(version), &groups)?);
        }
        if accepted.is_empty() {
            return Err(Unreadable::Error);
        }
        Ok(accepted)
    }

    /// What the server chooses from these, or None when it refuses them.
    fn ask(
        &self,
        version: u16,
        suites: &[u16],
        groups: &[u16],
    ) -> Result<Option<Chosen>, Unreadable> {
        let name = self.door.name.as_deref();
        let hello = client_hello(version, suites, groups, &self.offer.signatures, name);
        let chosen = match self.send(&hello)? {
            Some(chosen) if chosen.version == version => chosen,
            _ => return Ok(None),
        };
        let was_offered =
            suites.contains(&chosen.suite) && chosen.group.is_none_or(|one| groups.contains(&one));
        was_offered.then_some(Some(chosen)).ok_or(Unreadable::Error)
    }

    fn send(&self, hello: &[u8]) -> Result<Option<Chosen>, Unreadable> {
        let ends = self.ends.min(Instant::now() + CONNECTION);
        let left = || {
            let left = ends.checked_duration_since(Instant::now());
            left.filter(|left| !left.is_zero())
                .ok_or(Unreadable::Timeout)
        };
        let failed = |e: std::io::Error| match e.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Unreadable::Timeout,
            _ => Unreadable::Error,
        };
        let mut stream = TcpStream::connect_timeout(&self.door.at, left()?).map_err(failed)?;
        stream.set_write_timeout(Some(left()?)).map_err(failed)?;
        if self.door.is_postgresql {
            stream.write_all(&SSL_REQUEST).map_err(failed)?;
            stream.set_read_timeout(Some(left()?)).map_err(failed)?;
            let mut said = [0];
            stream.read_exact(&mut said).map_err(failed)?;
            if said != *b"S" {
                return Err(Unreadable::Error);
            }
        }
        stream.write_all(hello).map_err(failed)?;
        let mut answer = Vec::new();
        let mut part = [0; 2048];
        while answer.len() < MAX_ANSWER {
            stream.set_read_timeout(Some(left()?)).map_err(failed)?;
            let count = stream.read(&mut part).map_err(failed)?;
            answer.extend_from_slice(part.get(..count).unwrap_or_default());
            match read_answer(&answer) {
                Ok(Answer::Chose(chosen)) => return Ok(Some(chosen)),
                Ok(Answer::Refused) => return Ok(None),
                Ok(Answer::Unfinished) if count > 0 => {}
                _ => return Err(Unreadable::Error),
            }
        }
        Err(Unreadable::TooLarge)
    }
}

/// `first`, which the server chose from `all`, then each code it takes that `listed` lacks.
fn more(
    first: u16,
    listed: &[u16],
    mut all: Vec<u16>,
    ask: impl Fn(&[u16]) -> Result<Option<u16>, Unreadable>,
) -> Result<Vec<u16>, Unreadable> {
    let mut found = vec![first];
    all.retain(|code| *code != first && !listed.contains(code));
    for _ in 0..MAX_EXTRAS {
        if all.is_empty() {
            break;
        }
        let Some(extra) = ask(&all)? else {
            break;
        };
        found.push(extra);
        all.retain(|code| *code != extra);
    }
    Ok(found)
}

/// A TLS record with a `ClientHello` for `version` alone. TLS 1.3's offers no key share, so a
/// server names the group it wants.
fn client_hello(
    version: u16,
    suites: &[u16],
    groups: &[u16],
    signatures: &[u16],
    name: Option<&str>,
) -> Vec<u8> {
    let list = |codes: &[u16]| {
        sized(
            &codes
                .iter()
                .flat_map(|c| c.to_be_bytes())
                .collect::<Vec<_>>(),
        )
    };
    let mut extensions = Vec::new();
    let mut extend = |kind: u16, body: &[u8]| {
        extensions.extend(kind.to_be_bytes());
        extensions.extend(sized(body));
    };
    if let Some(name) = name {
        extend(0, &sized(&[&[0], &sized(name.as_bytes())[..]].concat()));
    }
    extend(10, &list(groups));
    // Uncompressed points, the one form there is.
    extend(11, &[1, 0]);
    if version >= TLS12 {
        extend(13, &list(signatures));
    }
    extend(0xff01, &[0]);
    if version == TLS13 {
        extend(43, &[&[2], &version.to_be_bytes()[..]].concat());
        extend(51, &sized(&[]));
    }
    // The random has nothing to protect, as no key comes of it.
    let body = [
        &version.min(TLS12).to_be_bytes(),
        &[0x5a; 32][..],
        &[0],
        &list(suites),
        &[1, 0],
        &sized(&extensions),
    ]
    .concat();
    let message = [&[1, 0], &sized(&body)[..]].concat();
    [&[HANDSHAKE, 3, 1], &sized(&message)[..]].concat()
}

/// `body` after its length in two bytes.
fn sized(body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap_or(u16::MAX);
    [&length.to_be_bytes(), body].concat()
}

/// The kinds of TLS record that can answer a `ClientHello`.
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;

/// What the bytes a server sent so far come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A `ServerHello` or a `HelloRetryRequest`.
    Chose(Chosen),
    /// A fatal alert.
    Refused,
    /// The start of either.
    Unfinished,
}

/// Reads the first answer in `bytes`, whatever sent them.
///
/// # Errors
///
/// They are not TLS, or not an answer to a `ClientHello`.
pub fn read_answer(bytes: &[u8]) -> Result<Answer, Unreadable> {
    let mut rest = bytes;
    let mut message = Vec::new();
    while let Some(kind) = rest.first() {
        if ![ALERT, HANDSHAKE].contains(kind) {
            return Err(Unreadable::Error);
        }
        let Some(body) = record(&mut rest) else {
            break;
        };
        if *kind == ALERT {
            match body {
                [2, _] => return Ok(Answer::Refused),
                // A warning, such as one that the name isn't known, comes before the hello.
                [1, _] => continue,
                _ => return Err(Unreadable::Error),
            }
        }
        message.extend_from_slice(body);
        match message.as_slice() {
            [2, high, middle, low, hello @ ..] => {
                let length = u32::from_be_bytes([0, *high, *middle, *low]);
                let hello = usize::try_from(length)
                    .ok()
                    .map(|length| hello.get(..length));
                if let Some(hello) = hello.ok_or(Unreadable::Error)? {
                    let chosen = server_hello(hello).ok_or(Unreadable::Error)?;
                    return Ok(Answer::Chose(chosen));
                }
            }
            [] | [2, ..] => {}
            _ => return Err(Unreadable::Error),
        }
    }
    Ok(Answer::Unfinished)
}

/// The body of the record at the start of `rest`, or None where more of it is to come.
fn record<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut at = rest.get(3..)?;
    let body = sized_part(&mut at)?;
    *rest = at;
    Some(body)
}

fn server_hello(mut hello: &[u8]) -> Option<Chosen> {
    let mut version = number(&mut hello)?;
    take(&mut hello, 32)?;
    let session = take(&mut hello, 1)?;
    take(&mut hello, usize::from(*session.first()?))?;
    let suite = number(&mut hello)?;
    take(&mut hello, 1)?;
    let mut group = None;
    if !hello.is_empty() {
        let mut extensions = sized_part(&mut hello)?;
        while !extensions.is_empty() {
            let kind = number(&mut extensions)?;
            let mut body = sized_part(&mut extensions)?;
            match kind {
                43 => version = number(&mut body)?,
                51 => group = Some(number(&mut body)?),
                _ => {}
            }
        }
    }
    Some(Chosen {
        version,
        suite,
        group,
    })
}

fn take<'a>(from: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (head, rest) = from.split_at_checked(count)?;
    *from = rest;
    Some(head)
}

fn number(from: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(from, 2)?.try_into().ok()?))
}

/// What follows its length in two bytes.
fn sized_part<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = number(from)?;
    take(from, usize::from(length))
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod tests;
