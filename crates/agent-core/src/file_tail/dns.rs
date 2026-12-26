// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/dns.rs
// Purpose:   Windows DNS Server debug log PACKET lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Windows DNS Server debug log lines. A `PACKET` line is one DNS message the server sent or
//! received, in padded columns. Every other line (the header, wrap notices, Details dumps,
//! events and notes) is not a record.
//!
//! The date is written in the server's short date format and the time in its short time
//! format, both host-local, so the date order is configured and the offset is the host's at
//! that instant.

use std::net::IpAddr;

use serde_json::{Value, json};
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// The longest a question name may be, in bytes of text.
pub(super) const MAX_NAME_BYTES: usize = 255;

/// The longest label, in bytes.
pub(super) const MAX_LABEL_BYTES: usize = 63;

/// Order of day, month and year in the server's short date (`sShortDate` on the host).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DateOrder {
    /// Month, day, year: `4/11/2026`.
    #[default]
    Mdy,
    /// Day, month, year: `11/04/2026` or `11.04.2026`.
    Dmy,
    /// Year, month, day: `2026-04-11`.
    Ymd,
}

#[derive(Debug, Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    const fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy)]
enum Opcode {
    Query,
    Notify,
    Update,
    Unknown,
}

impl Opcode {
    const fn name(self) -> &'static str {
        match self {
            Self::Query => "QUERY",
            Self::Notify => "NOTIFY",
            Self::Update => "UPDATE",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// The header flags the log prints as the letters `A`, `T`, `D` and `R`, one bit each.
#[derive(Debug, Default, Clone, Copy)]
struct Flags(u8);

impl Flags {
    /// Each flag letter, its bit and its ECS name.
    const ALL: [(char, u8, &'static str); 4] = [
        ('A', 1, "AA"),
        ('T', 2, "TC"),
        ('D', 4, "RD"),
        ('R', 8, "RA"),
    ];

    fn add(&mut self, letters: &str) -> Result<(), String> {
        for letter in letters.chars() {
            let (_, bit, _) = Self::ALL
                .iter()
                .find(|(l, ..)| *l == letter)
                .ok_or_else(|| format!("the flag {letter:?} is not A, T, D or R"))?;
            self.0 |= bit;
        }
        Ok(())
    }

    fn names(self) -> Vec<&'static str> {
        Self::ALL
            .iter()
            .filter(|(_, bit, _)| self.0 & bit != 0)
            .map(|(_, _, name)| *name)
            .collect()
    }
}

/// One `PACKET` line taken apart.
#[derive(Debug)]
pub(super) struct Packet<'a> {
    /// When the line says it happened, or why that is not known.
    pub at: Result<OffsetDateTime, &'static str>,
    thread: &'a str,
    internal_id: &'a str,
    transport: Transport,
    direction: Direction,
    remote: IpAddr,
    xid: &'a str,
    answer: bool,
    opcode: Opcode,
    flags: Flags,
    response_code: &'a str,
    /// The question type and the decoded name, when the line has a question.
    question: Option<(&'a str, String)>,
}

impl Packet<'_> {
    /// Adds the ECS fields to `event`. The remote peer is `source.ip` on a received packet and
    /// `destination.ip` on a sent one.
    pub(super) fn add_to(&self, event: &mut Value) {
        let mut dns = json!({
            "type": if self.answer { "answer" } else { "query" },
            "id": self.xid,
            "op_code": self.opcode.name(),
            "header_flags": self.flags.names(),
            "response_code": self.response_code,
            "thread_id": self.thread,
            "packet_id": self.internal_id,
        });
        if let Some((kind, name)) = &self.question {
            dns["question"] = json!({ "name": name, "type": kind });
        }
        event["dns"] = dns;
        let (peer, direction) = match self.direction {
            Direction::Receive => ("source", "inbound"),
            Direction::Send => ("destination", "outbound"),
        };
        event["network"] = json!({ "transport": self.transport.name(), "direction": direction });
        event[peer] = json!({ "ip": self.remote.to_string() });
    }
}

/// The host's UTC offset at `at`, or `None` where the platform cannot say.
pub(super) fn host_offset(at: OffsetDateTime) -> Option<UtcOffset> {
    UtcOffset::local_offset_at(at).ok()
}

/// A line read as a `PACKET` record: `None` when it is not a `PACKET` line, and `Err` with
/// the reason when it is one that does not parse.
///
/// `local` gives the host's offset at an instant.
pub(super) fn parse(
    line: &str,
    order: DateOrder,
    local: impl Fn(OffsetDateTime) -> Option<UtcOffset>,
) -> Option<Result<Packet<'_>, String>> {
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let mut rest = line;
    let mut date = word(&mut rest)?;
    // A short date format with the day's name in it puts that first.
    if is_day_name(date) {
        date = word(&mut rest)?;
    }
    if !is_date(date) {
        return None;
    }
    // The time, a designator before or after it of up to two words (`a. m.`), the thread id.
    let mut words = Vec::with_capacity(5);
    loop {
        let next = word(&mut rest)?;
        if next == "PACKET" {
            break;
        }
        if words.len() == 4 {
            return None;
        }
        words.push(next);
    }
    let (&thread, before) = words.split_last()?;
    if !is_hex(thread, 8) {
        return None;
    }
    let Some(at) = before.iter().position(|w| is_clock(w)) else {
        return Some(Err(format!("no time among {before:?} before PACKET")));
    };
    let designator: Vec<&str> = before[..at]
        .iter()
        .chain(&before[at + 1..])
        .copied()
        .collect();
    let designator = (!designator.is_empty()).then(|| designator.join(" "));
    let written = civil(date, before[at], designator.as_deref(), order);
    Some(written.and_then(|civil| packet(instant(civil, &local), thread, rest)))
}

/// The columns after `PACKET`, read from known anchors: the response column is blank on a
/// query, so the text before the `[flags]` block is read as a whole.
fn packet<'a>(
    at: Result<OffsetDateTime, &'static str>,
    thread: &'a str,
    mut rest: &'a str,
) -> Result<Packet<'a>, String> {
    let internal_id = word(&mut rest)
        .filter(|w| is_hex(w, 16))
        .ok_or("PACKET is not followed by a packet id")?;
    let transport = match word(&mut rest) {
        Some("UDP") => Transport::Udp,
        Some("TCP") => Transport::Tcp,
        _ => return Err("the protocol is neither UDP nor TCP".to_owned()),
    };
    let direction = match word(&mut rest) {
        Some("Snd") => Direction::Send,
        Some("Rcv") => Direction::Receive,
        _ => return Err("the direction is neither Snd nor Rcv".to_owned()),
    };
    let remote = word(&mut rest)
        .and_then(remote_ip)
        .ok_or("the remote address is not an IP address")?;
    let xid = word(&mut rest)
        .filter(|w| is_hex(w, 4))
        .ok_or("the transaction id is not hex")?;

    let open = rest.find('[').ok_or("there is no [flags] block")?;
    let (lead, block) = rest.split_at(open);
    let mut lead = lead.split_ascii_whitespace();
    let (answer, opcode) = match (lead.next(), lead.next(), lead.next()) {
        (Some("R"), Some(opcode), None) => (true, opcode),
        (Some(opcode), None, None) => (false, opcode),
        _ => return Err("expected an opcode, after an R on a response".to_owned()),
    };
    let opcode = match opcode {
        "Q" => Opcode::Query,
        "N" => Opcode::Notify,
        "U" => Opcode::Update,
        "?" => Opcode::Unknown,
        other => return Err(format!("the opcode {other:?} is not Q, N, U or ?")),
    };

    let (inner, after) = block
        .strip_prefix('[')
        .and_then(|b| b.split_once(']'))
        .ok_or("the [flags] block is not closed")?;
    let (flags, response_code) = header(inner)?;

    let after = after.trim();
    let question = if after.is_empty() {
        None
    } else {
        let (kind, name) = after
            .split_once(char::is_whitespace)
            .ok_or("the question has a type and no name")?;
        if !is_token(kind) {
            return Err(format!("the question type {kind:?} is not a type"));
        }
        // The client chose the name, so one that doesn't decode is kept as written: it must not
        // cost the record its other fields.
        let name = name.trim();
        Some((kind, decode_name(name).unwrap_or_else(|_| name.to_owned())))
    };

    Ok(Packet {
        at,
        thread,
        internal_id,
        transport,
        direction,
        remote,
        xid,
        answer,
        opcode,
        flags,
        response_code,
        question,
    })
}

/// The inside of the `[flags]` block: the flags in hex, the flag letters (separated by
/// spaces, or absent), then the response code.
fn header(inner: &str) -> Result<(Flags, &str), String> {
    let mut words = inner.split_ascii_whitespace();
    words
        .next()
        .filter(|w| is_hex(w, 4))
        .ok_or("the header flags are not hex")?;
    let mut flags = Flags::default();
    let mut response_code = words.next().ok_or("there is no response code")?;
    for next in words {
        flags.add(response_code)?;
        response_code = next;
    }
    // A block that ends in flag letters has lost its response code, and would otherwise read
    // the letters as one.
    let letters_only = response_code
        .bytes()
        .all(|b| matches!(b, b'A' | b'T' | b'D' | b'R'));
    if letters_only || !is_token(response_code) {
        return Err("there is no response code".to_owned());
    }
    Ok((flags, response_code))
}

/// The next run of non-blank text, with `rest` moved past it.
fn word<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let text = rest.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    let (word, after) = text.split_at(end);
    *rest = after;
    Some(word)
}

fn is_hex(text: &str, longest: usize) -> bool {
    (1..=longest).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn starts_with_digit(text: &str) -> bool {
    text.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

fn is_date(text: &str) -> bool {
    starts_with_digit(text)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'/' | b'-' | b'.'))
}

/// Whether `text` can be a day's name, short or long, in any language.
fn is_day_name(text: &str) -> bool {
    let name = text.trim_end_matches(['.', ',']);
    name.chars().nth(1).is_some() && name.chars().all(char::is_alphabetic)
}

fn is_clock(text: &str) -> bool {
    starts_with_digit(text)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'))
}

/// The address, without the zone a link-local IPv6 address may carry.
fn remote_ip(text: &str) -> Option<IpAddr> {
    text.split_once('%')
        .map_or(text, |(addr, _)| addr)
        .parse()
        .ok()
}

/// `text` split at `is_separator` into exactly three parts.
fn three(text: &str, is_separator: fn(char) -> bool) -> Option<[&str; 3]> {
    let mut parts = text.split(is_separator);
    let found = [parts.next()?, parts.next()?, parts.next()?];
    parts.next().is_none().then_some(found)
}

fn number(part: &str, what: &str) -> Result<u16, String> {
    part.parse()
        .map_err(|_| format!("the {what} {part:?} is not a number"))
}

fn small(part: &str, what: &str) -> Result<u8, String> {
    u8::try_from(number(part, what)?).map_err(|_| format!("the {what} {part:?} is too large"))
}

/// The date and time the line starts with. A year of one or two digits is in the 2000s, and a
/// year outside 1970 to 2999 is refused.
fn civil(
    date: &str,
    clock: &str,
    designator: Option<&str>,
    order: DateOrder,
) -> Result<PrimitiveDateTime, String> {
    let Some([first, second, third]) = three(date, |c| matches!(c, '/' | '-' | '.')) else {
        return Err(format!("the date {date:?} is not three numbers"));
    };
    let (year, month, day) = match order {
        DateOrder::Mdy => (third, first, second),
        DateOrder::Dmy => (third, second, first),
        DateOrder::Ymd => (first, second, third),
    };
    let year = match year.len() {
        1 | 2 => 2000 + number(year, "year")?,
        4 => number(year, "year")?,
        _ => return Err(format!("the year {year:?} is not 2 or 4 digits")),
    };
    if !(1970..=2999).contains(&year) {
        return Err(format!("the year {year} is not 1970 to 2999"));
    }
    let month = Month::try_from(small(month, "month")?)
        .map_err(|_| format!("the month {month:?} is not 1 to 12 in the date {date:?}"))?;
    let date = Date::from_calendar_date(i32::from(year), month, small(day, "day")?)
        .map_err(|e| format!("the date {date:?} is not a day: {e}"))?;

    let Some([hour, minute, second]) = three(clock, |c| matches!(c, ':' | '.')) else {
        return Err(format!(
            "the time {clock:?} is not hours, minutes and seconds"
        ));
    };
    let hour = small(hour, "hour")?;
    let hour = match designator {
        None => hour,
        Some(d) => {
            let Some(afternoon) = afternoon(d) else {
                return Err(format!("the time designator {d:?} is not AM or PM"));
            };
            if !(1..=12).contains(&hour) {
                return Err(format!("the hour {hour} is not 1 to 12 with {d}"));
            }
            hour % 12 + if afternoon { 12 } else { 0 }
        }
    };
    let time = Time::from_hms(hour, small(minute, "minute")?, small(second, "second")?)
        .map_err(|e| format!("the time {clock:?} is not a time: {e}"))?;
    Ok(PrimitiveDateTime::new(date, time))
}

/// Whether a time designator is PM: AM and PM with any dots and spaces (`a. m.`), and the
/// Japanese, Chinese, Korean and Arabic ones Windows writes. `None` for any other.
fn afternoon(designator: &str) -> Option<bool> {
    let plain: String = designator
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '.')
        .flat_map(char::to_lowercase)
        .collect();
    match plain.as_str() {
        "am" | "\u{5348}\u{524d}" | "\u{4e0a}\u{5348}" | "\u{c624}\u{c804}" | "\u{0635}" => {
            Some(false)
        }
        "pm" | "\u{5348}\u{5f8c}" | "\u{4e0b}\u{5348}" | "\u{c624}\u{d6c4}" | "\u{0645}" => {
            Some(true)
        }
        _ => None,
    }
}

/// The instant a host-local `civil` time was, by the offsets in force a day either side of it.
///
/// A time that happened twice as the clocks went back is the first one. A time the clocks
/// skipped is read with the offset from before the skip.
fn instant(
    civil: PrimitiveDateTime,
    local: &impl Fn(OffsetDateTime) -> Option<UtcOffset>,
) -> Result<OffsetDateTime, &'static str> {
    const UNKNOWN: &str = "the host's UTC offset is not known";
    let guess = civil.assume_utc();
    let before = guess
        .checked_sub(Duration::DAY)
        .and_then(local)
        .ok_or(UNKNOWN)?;
    let after = guess
        .checked_add(Duration::DAY)
        .and_then(local)
        .ok_or(UNKNOWN)?;
    if before == after {
        return Ok(civil.assume_offset(before));
    }
    let mut first: Option<OffsetDateTime> = None;
    for offset in [before, after] {
        let at = civil.assume_offset(offset);
        if local(at) == Some(offset) && first.is_none_or(|f| at < f) {
            first = Some(at);
        }
    }
    Ok(first.unwrap_or_else(|| civil.assume_offset(before)))
}

/// Where a label of `len` bytes ends in `text`. Windows writes a name's bytes as they came, and
/// the tail has put U+FFFD for each one that is not UTF-8, so that counts as one.
fn label_end(text: &str, len: usize) -> Option<usize> {
    let mut bytes = 0;
    for (at, c) in text.char_indices() {
        if bytes >= len {
            return (bytes == len).then_some(at);
        }
        bytes += if c == '\u{fffd}' { 1 } else { c.len_utf8() };
    }
    (bytes == len).then_some(text.len())
}

/// A question name written as `(3)www(6)google(3)com(0)`, as `www.google.com`. The root,
/// `(0)` alone, is `.`.
fn decode_name(encoded: &str) -> Result<String, String> {
    let bad = || format!("the question name {encoded:?} is not in (length)label form");
    let mut rest = encoded;
    let mut name = String::new();
    let mut bytes = 0;
    loop {
        let (len, after) = rest
            .strip_prefix('(')
            .and_then(|r| r.split_once(')'))
            .ok_or_else(bad)?;
        if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let len: usize = len.parse().map_err(|_| bad())?;
        if len == 0 {
            if !after.is_empty() {
                return Err(format!(
                    "text follows the end of the question name {encoded:?}"
                ));
            }
            return Ok(if name.is_empty() {
                ".".to_owned()
            } else {
                name
            });
        }
        if len > MAX_LABEL_BYTES {
            return Err(format!("a label of {len} bytes is over {MAX_LABEL_BYTES}"));
        }
        let (label, next) = after
            .split_at_checked(label_end(after, len).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        if !name.is_empty() {
            name.push('.');
            bytes += 1;
        }
        name.push_str(label);
        bytes += len;
        if bytes > MAX_NAME_BYTES {
            return Err(format!("the question name is over {MAX_NAME_BYTES} bytes"));
        }
        rest = next;
    }
}

#[cfg(test)]
mod tests {
    use time::format_description::well_known::Rfc3339;

    use super::*;

    const QUERY: &str = "4/11/2026 8:33:36 AM 09B8 PACKET  0000022041EED460 UDP Rcv 192.168.56.1    edaa   Q [2001   D   NOERROR] A      (7)example(3)com(0)";

    fn at(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &Rfc3339).unwrap()
    }

    /// Sydney's offset in 2026: +11 before 5 April 03:00 and from 4 October 02:00, else +10.
    fn sydney(when: OffsetDateTime) -> Option<UtcOffset> {
        let summer = when < at("2026-04-04T16:00:00Z") || when >= at("2026-10-03T16:00:00Z");
        UtcOffset::from_hms(if summer { 11 } else { 10 }, 0, 0).ok()
    }

    /// `QUERY` with its first `from` replaced by `to`.
    fn query(from: &str, to: &str) -> String {
        assert!(QUERY.contains(from), "{from:?} is not in the fixture");
        QUERY.replacen(from, to, 1)
    }

    /// What a line is expected to make: the time, and the fields of `QUERY` unless changed.
    struct Spec {
        time: &'static str,
        thread: &'static str,
        id: &'static str,
        answer: bool,
        op: &'static str,
        flags: &'static [&'static str],
        code: &'static str,
        question: Option<(&'static str, &'static str)>,
        transport: &'static str,
        inbound: bool,
        ip: &'static str,
    }

    const BASE: Spec = Spec {
        time: "2026-04-11T08:33:36+10:00",
        thread: "09B8",
        id: "edaa",
        answer: false,
        op: "QUERY",
        flags: &["RD"],
        code: "NOERROR",
        question: Some(("A", "example.com")),
        transport: "udp",
        inbound: true,
        ip: "192.168.56.1",
    };

    impl Spec {
        fn event(&self) -> Value {
            let mut dns = json!({
                "type": if self.answer { "answer" } else { "query" },
                "id": self.id,
                "op_code": self.op,
                "header_flags": self.flags,
                "response_code": self.code,
                "thread_id": self.thread,
                "packet_id": "0000022041EED460",
            });
            if let Some((kind, name)) = self.question {
                dns["question"] = json!({ "name": name, "type": kind });
            }
            let mut event = json!({
                "dns": dns,
                "network": {
                    "transport": self.transport,
                    "direction": if self.inbound { "inbound" } else { "outbound" },
                },
            });
            event[if self.inbound {
                "source"
            } else {
                "destination"
            }] = json!({ "ip": self.ip });
            event
        }
    }

    #[test]
    fn packet_lines_become_fields_and_a_local_time() {
        use DateOrder::{Dmy, Mdy, Ymd};
        let cases: Vec<(String, DateOrder, Spec)> = vec![
            (QUERY.to_owned(), Mdy, BASE),
            (
                query(
                    "UDP Rcv 192.168.56.1    edaa   Q [2001   D   NOERROR]",
                    "UDP Snd 10.2.0.1       edaa R Q [8081   DR  NOERROR]",
                ),
                Mdy,
                Spec {
                    answer: true,
                    flags: &["RD", "RA"],
                    inbound: false,
                    ip: "10.2.0.1",
                    ..BASE
                },
            ),
            (
                query("UDP", "TCP"),
                Mdy,
                Spec {
                    transport: "tcp",
                    ..BASE
                },
            ),
            (
                query("192.168.56.1", "2001:db8::1f"),
                Mdy,
                Spec {
                    ip: "2001:db8::1f",
                    ..BASE
                },
            ),
            (
                query("192.168.56.1", "fe80::1%11"),
                Mdy,
                Spec {
                    ip: "fe80::1",
                    ..BASE
                },
            ),
            (
                query("Q [2001   D   NOERROR]", "Q [8183   DR  NXDOMAIN]")
                    .replace("edaa", "edaa R"),
                Mdy,
                Spec {
                    answer: true,
                    flags: &["RD", "RA"],
                    code: "NXDOMAIN",
                    ..BASE
                },
            ),
            (
                query("Q [2001   D   NOERROR]", "U [2800 NOERROR]"),
                Mdy,
                Spec {
                    op: "UPDATE",
                    flags: &[],
                    ..BASE
                },
            ),
            (
                query("Q [2001   D   NOERROR]", "N [0400   A   NOERROR]"),
                Mdy,
                Spec {
                    op: "NOTIFY",
                    flags: &["AA"],
                    ..BASE
                },
            ),
            (
                query("Q [2001   D   NOERROR]", "? [0200   T   NOERROR]"),
                Mdy,
                Spec {
                    op: "UNKNOWN",
                    flags: &["TC"],
                    ..BASE
                },
            ),
            (
                query("[2001   D   NOERROR]", "[8085   A DR NOERROR]"),
                Mdy,
                Spec {
                    flags: &["AA", "RD", "RA"],
                    ..BASE
                },
            ),
            (
                query(" A      (7)example(3)com(0)", ""),
                Mdy,
                Spec {
                    question: None,
                    ..BASE
                },
            ),
            (
                query("(7)example(3)com(0)", "(0)"),
                Mdy,
                Spec {
                    question: Some(("A", ".")),
                    ..BASE
                },
            ),
            (
                query("09B8", "5C8"),
                Mdy,
                Spec {
                    thread: "5C8",
                    ..BASE
                },
            ),
            // The same text read in another date order is another day, with another offset.
            (
                QUERY.to_owned(),
                Dmy,
                Spec {
                    time: "2026-11-04T08:33:36+11:00",
                    ..BASE
                },
            ),
            (
                query("4/11/2026 8:33:36 AM", "20.01.2026 23:00:18"),
                Dmy,
                Spec {
                    time: "2026-01-20T23:00:18+11:00",
                    ..BASE
                },
            ),
            (
                query("4/11/2026 8:33:36 AM", "2026-01-20 23:00:18"),
                Ymd,
                Spec {
                    time: "2026-01-20T23:00:18+11:00",
                    ..BASE
                },
            ),
            (
                query("4/11/2026 8:33:36 AM", "4/11/26 12:00:01 AM"),
                Mdy,
                Spec {
                    time: "2026-04-11T00:00:01+10:00",
                    ..BASE
                },
            ),
            (
                query("8:33:36 AM", "12:00:01 PM"),
                Mdy,
                Spec {
                    time: "2026-04-11T12:00:01+10:00",
                    ..BASE
                },
            ),
            // The clocks went back at 03:00 on 5 April, so 02:30 happened twice and the first
            // is +11. They skipped 02:00 to 03:00 on 4 October, so 02:30 takes the offset
            // from before the skip.
            (
                query("4/11/2026 8:33:36 AM", "4/5/2026 2:30:00 AM"),
                Mdy,
                Spec {
                    time: "2026-04-05T02:30:00+11:00",
                    ..BASE
                },
            ),
            (
                query("4/11/2026 8:33:36 AM", "10/4/2026 2:30:00 AM"),
                Mdy,
                Spec {
                    time: "2026-10-04T02:30:00+10:00",
                    ..BASE
                },
            ),
        ];
        for (line, order, spec) in cases {
            let packet = match parse(&line, order, sydney) {
                Some(Ok(packet)) => packet,
                got => panic!("{line}: {got:?}"),
            };
            assert_eq!(packet.at, Ok(at(spec.time)), "{line}");
            let mut event = json!({});
            packet.add_to(&mut event);
            assert_eq!(event, spec.event(), "{line}");
        }
    }

    #[test]
    fn designators_in_other_languages_and_before_the_time_are_read() {
        use DateOrder::{Dmy, Mdy, Ymd};
        let date = "4/11/2026 8:33:36 AM";
        let cases = [
            (
                "2026-04-11 \u{c624}\u{c804} 8:33:36",
                Ymd,
                "2026-04-11T08:33:36+10:00",
            ),
            (
                "2026-04-11 \u{c624}\u{d6c4} 8:33:36",
                Ymd,
                "2026-04-11T20:33:36+10:00",
            ),
            (
                "2026/4/11 \u{4e0b}\u{5348} 08:33:36",
                Ymd,
                "2026-04-11T20:33:36+10:00",
            ),
            (
                "2026/04/11 \u{5348}\u{5f8c} 8:33:36",
                Ymd,
                "2026-04-11T20:33:36+10:00",
            ),
            ("11/04/2026 8:33:36 a. m.", Dmy, "2026-04-11T08:33:36+10:00"),
            ("11/04/2026 8:33:36 p.m.", Dmy, "2026-04-11T20:33:36+10:00"),
            ("4/11/2026 8:33:36 pm", Mdy, "2026-04-11T20:33:36+10:00"),
            ("Sat 4/11/2026 8:33:36 AM", Mdy, "2026-04-11T08:33:36+10:00"),
            ("sam. 11/04/2026 20:33:36", Dmy, "2026-04-11T20:33:36+10:00"),
        ];
        for (written, order, time) in cases {
            let line = query(date, written);
            match parse(&line, order, sydney) {
                Some(Ok(packet)) => assert_eq!(packet.at, Ok(at(time)), "{line}"),
                got => panic!("{line}: {got:?}"),
            }
        }
        // Not a PACKET line: no thread id before the word, or too many words before it.
        for line in [
            "2026-04-11 8:33:36 EVENT 09B8",
            "2026-04-11 8:33:36 a b c 09B8 PACKET",
        ] {
            assert!(parse(line, Ymd, sydney).is_none(), "{line}");
        }
    }

    #[test]
    fn packet_lines_that_do_not_parse_are_errors_and_never_skipped() {
        use DateOrder::{Dmy, Mdy, Ymd};
        let date = "4/11/2026 8:33:36 AM";
        let cases: Vec<(String, DateOrder, &str)> = vec![
            (QUERY.to_owned(), Ymd, "too large"),
            (query(date, "20/01/2026 8:33:36 AM"), Mdy, "month"),
            (query(date, "4/31/2026 8:33:36 AM"), Mdy, "not a day"),
            (query(date, "4/11/2026 13:33:36 PM"), Mdy, "1 to 12"),
            (query(date, "4/11/2026 0:33:36 AM"), Mdy, "1 to 12"),
            (query(date, "4/11/2026 8:33:36 vorm."), Mdy, "designator"),
            (query(date, "4/11/2026 AM"), Mdy, "no time"),
            (query(date, "4/11/2026 25:33:36"), Mdy, "not a time"),
            (query(date, "4/11/2026 8:33 AM"), Mdy, "hours, minutes"),
            (query(date, "4/11 8:33:36 AM"), Mdy, "three numbers"),
            (query(date, "4/11/202 8:33:36 AM"), Dmy, "2 or 4 digits"),
            (query(date, "4/11/1969 8:33:36 AM"), Mdy, "1970 to 2999"),
            (query(date, "4/11/9999 8:33:36 AM"), Mdy, "1970 to 2999"),
            (
                query("0000022041EED460 UDP", "Response packet UDP"),
                Mdy,
                "packet id",
            ),
            (query("UDP", "ICMP"), Mdy, "UDP nor TCP"),
            (query("Rcv", "Fwd"), Mdy, "Snd nor Rcv"),
            (query("192.168.56.1", "not-an-ip"), Mdy, "IP address"),
            (query("edaa", "edaaa"), Mdy, "transaction id"),
            (query("Q [", "X ["), Mdy, "opcode"),
            (query("Q [", "R R Q ["), Mdy, "after an R"),
            (
                query("Q [2001   D   NOERROR]", "Q 2001 D NOERROR"),
                Mdy,
                "[flags]",
            ),
            (
                query("Q [2001   D   NOERROR]", "Q [2001   D   NOERROR"),
                Mdy,
                "not closed",
            ),
            (query("[2001", "[zz01"), Mdy, "not hex"),
            (query("   D   NOERROR]", "   Z   NOERROR]"), Mdy, "flag"),
            (query("   D   NOERROR]", "   D]"), Mdy, "response code"),
            (
                query("   D   NOERROR]", "   D   NO-ERROR]"),
                Mdy,
                "response code",
            ),
            (query("A      (7)example(3)com(0)", "A"), Mdy, "no name"),
        ];
        for (line, order, reason) in cases {
            match parse(&line, order, sydney) {
                Some(Err(got)) => assert!(got.contains(reason), "{line}: {got:?}"),
                got => panic!("{line}: {got:?}, wanted an error with {reason:?}"),
            }
        }
    }

    #[test]
    fn a_name_that_does_not_decode_is_kept_as_written_with_the_other_fields() {
        for name in [
            "example.com",
            "(9)example(3)com(0)",
            "(7)example(3)com",
            "(7)example(3)com(0)(3)net(0)",
        ] {
            let line = query("(7)example(3)com(0)", name);
            let packet = parse(&line, DateOrder::Mdy, sydney).unwrap().unwrap();
            let mut event = json!({});
            packet.add_to(&mut event);
            assert_eq!(event["dns"]["question"]["name"], name);
            assert_eq!(event["source"]["ip"], "192.168.56.1", "{event}");
        }
    }

    #[test]
    fn lines_that_are_not_packets_are_skipped() {
        let junk = [
            "DNS Server log file creation at 4/11/2026 8:30:00 AM",
            "Log file wrap at 4/11/2026 8:31:00 AM",
            "",
            "   ",
            "Message logging key (for packets - other items use a subset of these fields):",
            "\tField #  Information         Values",
            "\t-------  -----------         ------",
            "\t   1     Protocol            UDP",
            "\t   5     Query/Response      R = Response",
            "\t                             blank = Query",
            "4/11/2026 8:33:36 AM 0518 EVENT   The DNS server has started.",
            "4/11/2026 8:33:36 AM 05C8 Note: got GQCS failure on a dead socket context",
            "4/11/2026 8:33:36 AM 05C8 LOOKUP something",
            "UDP question info at 0000022041EED460",
            "Socket = 680",
            "Remote addr 192.168.56.1, port 48210",
            "Time Query=6941, Queued=0, Expire=0",
            "Buf length = 0x0fa0 (4000)",
            "Msg length = 0x0027 (39)",
            "Message:",
            "  XID       0xedaa",
            "  QUESTION SECTION:",
            "  Offset = 0x000c, RR count = 0",
            "a line about a PACKET in the middle",
            "Sat the 09B8 PACKET  0000022041EED460 UDP Rcv 10.0.0.2",
            "4/11/2026 8:33:36 AM",
            "4/11/2026 8:33:36 AM 09B8",
            "4/11/2026 8:33:36 AM 09B8 PACKE",
            "4/11/2026 8:33:36 AM ZZZZ PACKET  0000022041EED460 UDP Rcv 10.0.0.2",
            " 4/11/2026 8:33:36 AM 09B8 PACKET  0000022041EED460 UDP Rcv 10.0.0.2",
            "x 4/11/2026 8:33:36 AM 09B8 PACKET  0000022041EED460 UDP Rcv 10.0.0.2",
        ];
        for line in junk {
            let got = parse(line, DateOrder::Mdy, sydney);
            assert!(got.is_none(), "{line:?} was read as {got:?}");
        }
    }

    #[test]
    fn a_host_with_no_known_offset_keeps_the_fields_and_loses_the_time() {
        let packet = parse(QUERY, DateOrder::Mdy, |_| None).unwrap().unwrap();
        assert_eq!(packet.at, Err("the host's UTC offset is not known"));
        let mut event = json!({});
        packet.add_to(&mut event);
        assert_eq!(event["dns"]["question"]["name"], "example.com");
    }

    #[test]
    fn question_names_decode_by_label_length() {
        let long = format!("(63){}", "a".repeat(63));
        let too_long = format!("(64){}(0)", "a".repeat(64));
        let over_name = long.repeat(5) + "(0)";
        // 128 bytes on the wire and 384 as text, which is no reason to refuse it.
        let raw = "\u{fffd}".repeat(63);
        let raw_name = format!("(63){raw}(63){raw}(0)");
        let raw_text = format!("{raw}.{raw}");
        let cases: Vec<(&str, Result<&str, &str>)> = vec![
            ("(3)www(6)google(3)com(0)", Ok("www.google.com")),
            ("(0)", Ok(".")),
            ("(1)a(0)", Ok("a")),
            ("(4)a b.(3)com(0)", Ok("a b..com")),
            ("(2)(1(0)", Ok("(1")),
            // Bytes 61 FF 63, as the tail decodes them, and a label of two bytes in UTF-8.
            ("(3)a\u{fffd}c(2)zz(0)", Ok("a\u{fffd}c.zz")),
            ("(2)\u{fffd}\u{fffd}(0)", Ok("\u{fffd}\u{fffd}")),
            ("(2)\u{e9}(0)", Ok("\u{e9}")),
            ("(1)\u{e9}(0)", Err("length)label")),
            (&raw_name, Ok(&raw_text)),
            ("", Err("length)label")),
            ("www", Err("length)label")),
            ("(x)a(0)", Err("length)label")),
            ("(+1)a(0)", Err("length)label")),
            ("()a(0)", Err("length)label")),
            ("(3)ab(0)", Err("length)label")),
            ("(3)www", Err("length)label")),
            ("(3)www(0)x", Err("text follows")),
            (&too_long, Err("over 63")),
            (&over_name, Err("over 255")),
        ];
        for (encoded, want) in cases {
            match (decode_name(encoded), want) {
                (Ok(got), Ok(want)) => assert_eq!(got, want, "{encoded}"),
                (Err(got), Err(want)) => assert!(got.contains(want), "{encoded}: {got}"),
                (got, want) => panic!("{encoded}: {got:?}, wanted {want:?}"),
            }
        }
    }
}
