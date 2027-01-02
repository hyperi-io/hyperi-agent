// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail.rs
// Purpose:   Source that tails files matched by glob patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that tails files matched by glob patterns.
//!
//! Each file is a stream named by its identity: device and inode (volume and file index on
//! Windows), or a hash of its first 1024 bytes. A renamed file keeps its position, and so does a
//! file whose device number changed, as an APFS volume's does at every boot. The cursor is the
//! byte offset just past the last complete line handed to the pipeline, with the head of the
//! file it was taken in, so a file replaced while the agent was stopped is read from its start.
//!
//! A source also stores that it has listed its patterns. Under [`Start::Now`] a file with no
//! cursor after that is one made since, and is read from its first byte.
//!
//! With `multiline` set, lines are joined into records. A record held in memory keeps the
//! cursor at its first line, so a restart replays it whole. With a `format` set, a record's
//! fields are split out, and the field names in force are kept in the cursor. A container
//! format (`cri`, `docker-json`) unwraps each line first and joins the partial pieces of a
//! long line, holding the cursor at the first piece the same way. The `windows-dns-debug`
//! format makes a record of each `PACKET` line of a DNS Server debug log and drops the rest.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use file_id::FileId;
use glob::{MatchOptions, Pattern};
use scalo::grippo::charset::{Charset, OnMalformed, Transcoder};
use scalo::grippo::regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, Cursors, StreamId};
use crate::parse_guard::catch_parse;
use crate::record::{
    self, AgentInfo, Host, Interned, Record, SourceInfo, derive_id, derive_id_from,
};
use crate::source::{Envelope, Source, SourceCtx, SourceError};
use crate::source_stats::SourceStats;
use crate::tags::Dataset;
use crate::throttle::Throttle;

use held::Held;
pub use held::{Lease, Lender, set_lender};

#[cfg(feature = "bench-internals")]
pub(crate) mod bench;
mod container;
mod dns;
mod format;
#[doc(hidden)]
pub(crate) mod fuzz;
mod held;

use container::{Origin, Piece, Stream};
pub use container::{docker_fields, pod_fields};
pub use dns::DateOrder;
use format::Names;
pub use format::{Format, MAX_NAMES_BYTES};

/// Bytes hashed for a fingerprint identity, and re-read to spot a rewritten file.
pub const FINGERPRINT_BYTES: usize = 1024;

/// The most bytes before a stored offset that are hashed to spot a file rewritten under it.
const TAIL_BYTES: u64 = 64;
/// How many of the bytes read last stay in memory once their lines are sent. Two more than a check
/// takes, as half a UTF-16 character can wait at the end.
const TAIL_KEPT: usize = 66;

/// Marks a cursor that holds a tail check, in the byte where field names would begin. No
/// names tag has this value, so a cursor written without a tail check never carries it.
const TAIL_MARK: u8 = 0xF0;

/// Set in a stored head's length when state follows the checks. No head is this long.
const STATE_BIT: u16 = 1 << 15;

/// The state: the count of rewrites, then whether the offset is inside a long line whose start was
/// sent.
const STATE_BYTES: usize = 5;

/// The most bytes read from one file in one go.
const READ_CHUNK: u64 = 1 << 20;

/// What a file keeps of the buffer its unfinished last line is held in, once a long read is
/// split into lines.
const PARTIAL_KEEP: usize = 64 << 10;

/// Reads of one file that fail in a row before it is closed and opened again, as a handle on a
/// network file system can go stale.
const REOPEN_AFTER_ERRORS: u32 = 5;

/// Times in a row a file can be rewritten in place before it is read again only after a pause.
const FREE_REWRITES: u32 = 3;

/// How many times longer a missing file's position is kept while some path can't be read.
const HIDDEN_KEPT: u32 = 10;

/// A smaller file, such as a status page written whole each minute, is read at every rewrite.
const PAUSED_REWRITE_BYTES: u64 = 64 << 10;

/// The longest pause before a file rewritten over and over is read again.
const MAX_REWRITE_PAUSE: Duration = Duration::from_hours(1);

/// How long past its pause a file goes without a rewrite before the next counts as the first.
const REWRITE_RUN: Duration = Duration::from_mins(10);

/// How many bytes are read at each step of the search for where a file's padding begins.
const TEXT_END_STEP: u64 = 4096;

/// The longest byte order mark: a file shorter than this may still be growing into one.
const MAX_BOM: usize = 3;

/// How much of a file's head is read to find field names a stream was resumed past.
const NAMES_SCAN_BYTES: usize = 64 * 1024;

/// Lines one CSV record may span. Each line added reads the record again, so a stray quote
/// must not hold the lines after it for long.
const MAX_CSV_LINES: usize = 500;

/// How long pieces of a container line wait for the rest when no multiline wait is set. The
/// same as the default `max_wait_ms` of `multiline`.
pub const DEFAULT_MAX_WAIT_MS: u64 = 1000;

/// How many folders below the fixed part of a pattern containing `**` are walked.
const MAX_WALK_DEPTH: usize = 32;

/// How many directory entries the listing of one pattern visits before it stops.
const MAX_SCAN_ENTRIES: usize = 200_000;

/// Where a file found at the first listing, with no stored position, starts. A file that
/// appears later is read from its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// At its current end.
    Now,
    /// At its first byte.
    Oldest,
}

/// Whether a path through a symbolic link is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// A link below the fixed part of a pattern, or a link as the file, is skipped. A link on
    /// the fixed part is followed only if root or the agent's own account owns it, or on Windows
    /// SYSTEM, Administrators, `TrustedInstaller` or the agent's account. A file with more than
    /// one hard link is skipped too.
    Skip,
    /// Links are followed.
    Follow,
}

/// How file bytes become text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// From the byte order mark, else UTF-16 when a NUL sits beside nearly every character, else UTF-8.
    Auto,
    /// UTF-8.
    Utf8,
    /// UTF-16, little-endian.
    Utf16Le,
    /// UTF-16, big-endian.
    Utf16Be,
    /// A legacy code page that writes `\n` as the byte 0x0A and never inside a character.
    CodePage(Charset),
}

/// How a file is told apart from others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// `Fingerprint` on Windows, where file ids are volatile, and on network file systems.
    /// `Native` elsewhere.
    Auto,
    /// Device and inode, or volume and file index.
    Native,
    /// A hash of the first [`FINGERPRINT_BYTES`]. A shorter file waits until it grows.
    Fingerprint,
}

/// Joins lines into records.
#[derive(Debug, Clone)]
pub struct Multiline {
    /// A line matching this begins a record. The lines after it that do not match join it.
    pub start: Regex,
    /// A record holds at most this many lines. The next line begins a new one.
    pub max_lines: usize,
    /// A record whose next line has not come this long after its last line is sent.
    pub max_wait: Duration,
}

/// What the host knows of a line beside its text, such as the container an audit record is from.
pub trait LineFacts: std::fmt::Debug + Send + Sync {
    /// The fields for `line`, sent as `event.fields`. It is asked once a line, in order.
    fn fields(&self, line: &str) -> Option<Map<String, Value>>;
}

/// One file tail source's settings.
#[derive(Debug, Clone)]
pub struct FileTailConfig {
    /// The configured source name.
    pub name: String,
    /// Glob patterns, `**` included.
    pub paths: Vec<String>,
    /// A line is kept only if it matches one of these, when any are given.
    pub include: Vec<Regex>,
    /// A line is dropped if it matches any of these.
    pub exclude: Vec<Regex>,
    /// How often the files already found are read.
    pub poll: Duration,
    /// How often `paths` are listed for new files.
    pub scan: Duration,
    /// Where a file with no stored cursor starts.
    pub start: Start,
    /// A longer line is cut to this many bytes and marked `truncated`. A multiline record is
    /// cut to the same length, so a record held in memory never passes it.
    pub max_line_bytes: usize,
    /// Joins lines into records, when set.
    pub multiline: Option<Multiline>,
    /// How long pieces of a container line wait for the rest when no multiline wait is set.
    pub piece_wait: Duration,
    /// How a record's text is split into fields.
    pub format: Format,
    /// Adds fields to the lines of a plain log.
    pub facts: Option<Arc<dyn LineFacts>>,
    /// Polls with no growth after which a file that left the glob is let go.
    pub release_after_idle_polls: u32,
    /// Polls with no growth after which a file still in the glob is closed, so a quiet file
    /// holds no handle. It opens again once its size or modified time changes.
    pub close_after_idle_polls: u32,
    /// Whether symbolic links are read.
    pub links: Links,
    /// The most records sent in a second. Past it the source stops reading until the next is
    /// due, and nothing is dropped. `None` leaves the rate alone.
    pub max_events_per_sec: Option<NonZeroU32>,
    /// Accounts one of which must own each file, on Unix. Empty, any owner. A file owned by
    /// another account is refused at the open.
    pub owners: Vec<String>,
    /// A file with no stored cursor, unmodified for this long, is not read until it is written
    /// again. Under [`Start::Now`] one found so at the first listing is then read from where it
    /// ended.
    pub ignore_older: Option<Duration>,
    /// The stored cursor of a file missing this long is dropped.
    pub clean_removed: Duration,
    /// How file bytes become text.
    pub encoding: Encoding,
    /// How a file is told apart from others.
    pub identity: Identity,
    /// What kind of log the files are.
    pub dataset: Interned<Dataset>,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

impl FileTailConfig {
    /// How long a run of container pieces, or a multiline record, waits for its next line.
    fn max_wait(&self) -> Duration {
        self.multiline
            .as_ref()
            .map_or(self.piece_wait, |multiline| multiline.max_wait)
    }
}

/// Tails files matched by glob patterns.
#[derive(Debug, Clone)]
pub struct FileTailSource {
    config: Arc<FileTailConfig>,
    prefix: String,
}

impl FileTailSource {
    /// A source for `config`.
    #[must_use]
    pub fn new(config: FileTailConfig) -> Self {
        let prefix = format!("file:{}:", config.name);
        Self {
            config: Arc::new(config),
            prefix,
        }
    }
}

impl Source for FileTailSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0.starts_with(&self.prefix)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let tail = Tail::new(Arc::clone(&self.config), self.prefix.clone(), ctx);
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || {
            tail.run(&handle);
            Ok(())
        })
    }
}

/// The text layout of one file, settled from its byte order mark or the config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Text {
    Utf8,
    Utf16Le,
    Utf16Be,
    CodePage(Charset),
}

impl Text {
    const fn unit(self) -> usize {
        match self {
            Self::Utf8 | Self::CodePage(_) => 1,
            Self::Utf16Le | Self::Utf16Be => 2,
        }
    }

    /// A newline, as the file writes it.
    const fn newline(self) -> &'static [u8] {
        match self {
            Self::Utf8 | Self::CodePage(_) => b"\n",
            Self::Utf16Le => &[b'\n', 0],
            Self::Utf16Be => &[0, b'\n'],
        }
    }

    const fn bom(self) -> &'static [u8] {
        match self {
            Self::Utf8 => &[0xEF, 0xBB, 0xBF],
            Self::Utf16Le => &[0xFF, 0xFE],
            Self::Utf16Be => &[0xFE, 0xFF],
            Self::CodePage(_) => &[],
        }
    }

    /// The layout and the length of the byte order mark at the head of a file.
    ///
    /// NULs after the text are padding, which says nothing of the encoding.
    fn settle(encoding: Encoding, head: &[u8]) -> (Self, u64) {
        let head = &head[..text_len(head)];
        let fixed = match encoding {
            Encoding::Auto => None,
            Encoding::Utf8 => Some(Self::Utf8),
            Encoding::Utf16Le => Some(Self::Utf16Le),
            Encoding::Utf16Be => Some(Self::Utf16Be),
            Encoding::CodePage(charset) => return (Self::CodePage(charset), 0),
        };
        let candidates: &[Self] = match fixed {
            Some(ref text) => std::slice::from_ref(text),
            None => &[Self::Utf8, Self::Utf16Le, Self::Utf16Be],
        };
        for text in candidates {
            if head.starts_with(text.bom()) {
                return (*text, text.bom().len() as u64);
            }
        }
        let sniffed = fixed.is_none().then(|| Self::sniff_utf16(head)).flatten();
        (fixed.or(sniffed).unwrap_or(Self::Utf8), 0)
    }

    /// UTF-16 with no byte order mark, told by the NUL byte beside each mostly ASCII character.
    fn sniff_utf16(head: &[u8]) -> Option<Self> {
        let pairs = head.as_chunks::<2>().0;
        if pairs.len() < 4 {
            return None;
        }
        let zeros = |i: usize| pairs.iter().filter(|pair| pair[i] == 0).count();
        let (most, few) = (pairs.len() * 3 / 4, pairs.len() / 8);
        match (zeros(0), zeros(1)) {
            (even, odd) if odd >= most && even <= few => Some(Self::Utf16Le),
            (even, odd) if even >= most && odd <= few => Some(Self::Utf16Be),
            _ => None,
        }
    }

    /// Byte index of the first newline character, searched on character boundaries only.
    fn find_newline(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::Utf8 | Self::CodePage(_) => memchr::memchr(b'\n', bytes),
            Self::Utf16Le => (0..bytes.len() / 2)
                .map(|i| i * 2)
                .find(|&i| bytes[i] == b'\n' && bytes[i + 1] == 0),
            Self::Utf16Be => (0..bytes.len() / 2)
                .map(|i| i * 2)
                .find(|&i| bytes[i] == 0 && bytes[i + 1] == b'\n'),
        }
    }

    fn strip_carriage_return(self, bytes: &mut Vec<u8>) {
        let cr: &[u8] = match self {
            Self::Utf8 | Self::CodePage(_) => b"\r",
            Self::Utf16Le => &[b'\r', 0],
            Self::Utf16Be => &[0, b'\r'],
        };
        while bytes.ends_with(cr) {
            bytes.truncate(bytes.len() - cr.len());
        }
    }

    /// The length of the longest prefix of `bytes` within `limit` that ends on a character.
    fn boundary(self, bytes: &[u8], limit: usize) -> usize {
        let mut end = limit.min(bytes.len()) / self.unit() * self.unit();
        if end == bytes.len() {
            return end;
        }
        match self {
            Self::Utf8 => {
                let floor = end.saturating_sub(3);
                while end > floor && bytes[end] & 0xC0 == 0x80 {
                    end -= 1;
                }
            }
            Self::Utf16Le | Self::Utf16Be if end >= 2 => {
                let pair = [bytes[end - 2], bytes[end - 1]];
                let unit = if self == Self::Utf16Le {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                };
                if (0xD800..0xDC00).contains(&unit) {
                    end -= 2;
                }
            }
            // A multi-byte code page character cut here decodes as one U+FFFD.
            Self::Utf16Le | Self::Utf16Be | Self::CodePage(_) => {}
        }
        end
    }

    fn decode(self, bytes: &[u8]) -> Cow<'_, str> {
        self.decode_checked(bytes).0
    }

    /// The text, and whether bytes in it didn't decode and were written as U+FFFD.
    fn decode_checked(self, bytes: &[u8]) -> (Cow<'_, str>, bool) {
        let charset = match self {
            Self::Utf8 => {
                let text = String::from_utf8_lossy(bytes);
                let lossy = matches!(text, Cow::Owned(_));
                return (strip_bom(text), lossy);
            }
            Self::Utf16Le => Charset::UTF_16LE,
            Self::Utf16Be => Charset::UTF_16BE,
            Self::CodePage(charset) => charset,
        };
        // A U+FFFD in the output is taken as a byte that didn't decode.
        let (text, lossy) = transcode(charset, bytes).map_or_else(
            || (String::from_utf8_lossy(bytes), true),
            |text| {
                let lossy = text.contains('\u{FFFD}');
                (Cow::Owned(text), lossy)
            },
        );
        (strip_bom(text), lossy)
    }
}

/// `bytes` in `charset` as UTF-8, a byte that doesn't decode written as U+FFFD.
fn transcode(charset: Charset, bytes: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(bytes.len());
    Transcoder::new(charset, OnMalformed::Replace)
        .push(bytes, true, &mut out)
        .ok()
        .and_then(|()| String::from_utf8(out).ok())
}

/// A whole file's text: UTF-16 or UTF-8 by its byte order mark, else UTF-8.
#[must_use]
pub fn decode_text(bytes: &[u8]) -> String {
    let (charset, skip) = Charset::for_bom(bytes).unwrap_or((Charset::UTF_8, 0));
    let rest = &bytes[skip..];
    transcode(charset, rest).unwrap_or_else(|| String::from_utf8_lossy(rest).into_owned())
}

/// `text` without a byte order mark at its head, as where two files were joined.
fn strip_bom(text: Cow<'_, str>) -> Cow<'_, str> {
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(s.trim_prefix('\u{FEFF}')),
        Cow::Owned(mut s) => {
            if s.starts_with('\u{FEFF}') {
                s.drain(..'\u{FEFF}'.len_utf8());
            }
            Cow::Owned(s)
        }
    }
}

/// The length and a hash of a file's first bytes, re-checked at every scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Head {
    len: u16,
    hash: [u8; 16],
}

impl Head {
    fn of(bytes: &[u8]) -> Self {
        Self::of_parts([bytes, &[]])
    }

    /// The head of two runs of bytes, one after the other.
    fn of_parts(parts: [&[u8]; 2]) -> Self {
        let mut digest = Sha256::new();
        for part in parts {
            digest.update(part);
        }
        let digest = digest.finalize();
        let mut hash = [0_u8; 16];
        hash.copy_from_slice(&digest[..16]);
        Self {
            len: u16::try_from(parts[0].len() + parts[1].len()).unwrap_or(u16::MAX),
            hash,
        }
    }

    /// Whether `current`, a file's present head, starts with the bytes this was taken from.
    fn matches(self, current: &[u8]) -> bool {
        current
            .get(..usize::from(self.len))
            .is_some_and(|prefix| Self::of(prefix) == self)
    }
}

/// A stored position: where reading resumes, the head of the file it was taken in, a hash of
/// the bytes just before the offset, how often the file was rewritten, whether the offset is
/// inside a long line whose start was sent, for each stream of a container log whether the rest of
/// such a line is still to come, and the field names in force there. A cursor of 8
/// bytes, written before heads were stored, is an offset alone. One with a head and no `tail` was
/// written before tail checks were stored.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Position {
    offset: u64,
    head: Option<Head>,
    tail: Option<Head>,
    rewrites: u32,
    skipping: bool,
    dropping: [bool; 2],
    names: Option<Names>,
}

impl Position {
    /// The start of the same file once it holds these first bytes again, as new lines.
    fn refilled(self) -> Self {
        Self {
            offset: 0,
            tail: Some(Head::of(b"")),
            rewrites: self.rewrites.saturating_add(1),
            skipping: false,
            dropping: [false, false],
            names: None,
            ..self
        }
    }
}

/// How much of a file a scan starts on was there before the source was first started.
#[derive(Clone, Copy, PartialEq, Eq)]
enum History {
    Nothing,
    UpTo(u64),
    All,
}

/// The cursor layout is the offset (8 bytes) and the head (2 length, 16 hash), then each of
/// these when there is one: `TAIL_MARK` and the tail check (2 length, 16 hash), the state where
/// the head has `STATE_BIT`, and field names.
fn encode_position(position: &Position) -> Cursor {
    let Position {
        offset,
        head,
        tail,
        rewrites,
        skipping,
        dropping,
        ref names,
    } = *position;
    let inside = u8::from(skipping) | u8::from(dropping[0]) << 1 | u8::from(dropping[1]) << 2;
    let names = names.as_ref().and_then(Names::stored).unwrap_or_default();
    let mut bytes = Vec::with_capacity(50 + names.len());
    bytes.extend_from_slice(&offset.to_le_bytes());
    let Some(head) = head else {
        return Cursor(Bytes::from(bytes));
    };
    let has_state = rewrites > 0 || inside > 0;
    let state_bit = if has_state { STATE_BIT } else { 0 };
    bytes.extend_from_slice(&(head.len | state_bit).to_le_bytes());
    bytes.extend_from_slice(&head.hash);
    if let Some(tail) = tail {
        bytes.push(TAIL_MARK);
        bytes.extend_from_slice(&tail.len.to_le_bytes());
        bytes.extend_from_slice(&tail.hash);
    }
    if has_state {
        bytes.extend_from_slice(&rewrites.to_le_bytes());
        bytes.push(inside);
    }
    bytes.extend_from_slice(names);
    Cursor(Bytes::from(bytes))
}

fn decode_position(cursor: &Cursor) -> Option<Position> {
    let (offset, rest) = cursor.0.as_ref().split_first_chunk::<8>()?;
    let mut position = Position {
        offset: u64::from_le_bytes(*offset),
        head: None,
        tail: None,
        rewrites: 0,
        skipping: false,
        dropping: [false, false],
        names: None,
    };
    if rest.is_empty() {
        return Some(position);
    }
    let (mut head, mut rest) = split_head(rest)?;
    let has_state = head.len & STATE_BIT != 0;
    head.len &= !STATE_BIT;
    position.head = Some(head);
    if let Some((&TAIL_MARK, after)) = rest.split_first() {
        let (tail, after) = split_head(after)?;
        position.tail = Some(tail);
        rest = after;
    }
    if has_state {
        let ([rewrites @ .., inside], after) = rest.split_first_chunk::<STATE_BYTES>()?;
        position.rewrites = u32::from_le_bytes(*rewrites);
        position.skipping = inside & 1 != 0;
        position.dropping = [inside & 2 != 0, inside & 4 != 0];
        rest = after;
    }
    if !rest.is_empty() {
        position.names = Some(Names::decode(rest)?);
    }
    (encode_position(&position) == *cursor).then_some(position)
}

/// A head as stored in a cursor, and what follows it.
fn split_head(bytes: &[u8]) -> Option<(Head, &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<2>()?;
    let (hash, rest) = rest.split_first_chunk::<16>()?;
    let head = Head {
        len: u16::from_le_bytes(*len),
        hash: *hash,
    };
    Some((head, rest))
}

/// The bytes read last, for the tail checks of the cursors sent for their lines. Read from the file
/// again, they could be another filling's, whose lines before the offset would never be read.
#[derive(Default)]
struct TailWindow {
    start: u64,
    /// What is left of the reads before `chunk`.
    kept: Vec<u8>,
    chunk: Vec<u8>,
}

impl TailWindow {
    /// Takes the bytes read at `at`, behind those kept from before them.
    fn take(&mut self, at: u64, chunk: Vec<u8>) {
        self.trim();
        if self.start + self.kept.len() as u64 != at {
            self.start = at;
            self.kept.clear();
        }
        self.chunk = chunk;
    }

    /// Keeps the last [`TAIL_KEPT`] bytes alone.
    fn trim(&mut self) {
        let chunk = std::mem::take(&mut self.chunk);
        let tail = &chunk[chunk.len().saturating_sub(TAIL_KEPT)..];
        let past = (self.kept.len() + tail.len()).saturating_sub(TAIL_KEPT);
        self.kept.drain(..past);
        self.start += (past + chunk.len() - tail.len()) as u64;
        self.kept.extend_from_slice(tail);
    }

    /// The bytes from `start` up to `end`, when the window holds them all: those in `kept`, then
    /// those in `chunk`.
    fn bytes(&self, start: u64, end: u64) -> Option<[&[u8]; 2]> {
        let from = usize::try_from(start.checked_sub(self.start)?).ok()?;
        let to = usize::try_from(end.checked_sub(self.start)?).ok()?;
        let split = self.kept.len();
        let kept = self.kept.get(from.min(split)..to.min(split))?;
        let chunk = from.saturating_sub(split)..to.saturating_sub(split);
        Some([kept, self.chunk.get(chunk)?])
    }
}

/// The bytes just before a place in a file, as the agent read them, which its tail check is of.
#[derive(Debug, Clone, Default)]
struct Mark {
    at: u64,
    before: Vec<u8>,
}

/// The most cuts kept for a stream of a container, while a line of the other stream holds the
/// cursor. Past it a restart can send the rest of the oldest cut line.
const MAX_CUTS: usize = 1024;

/// A container line sent cut at the line limit. A read from `from` up to `to` starts inside it, so
/// its pieces from there are dropped, and `to` is unset until the last arrives.
#[derive(Debug, Clone, Copy)]
struct Cut {
    from: u64,
    to: Option<u64>,
}

impl Cut {
    /// Whether reading on from `offset` starts among the dropped pieces.
    fn holds(self, offset: u64) -> bool {
        self.from <= offset && self.to.is_none_or(|to| offset < to)
    }
}

struct Tracked {
    path: PathBuf,
    /// The path the file is expected to open as.
    real: PathBuf,
    /// `path` as text, for the records.
    path_text: String,
    /// The pod a CRI log path names, or the container a Docker log path names.
    pod: Option<Map<String, Value>>,
    file: Held,
    text: Text,
    head: Head,
    /// Bytes the head held when the layout was settled.
    settled_len: usize,
    /// Offset of the next byte read from `file`.
    read_at: u64,
    /// Offset just past the last complete line consumed: the cursor.
    consumed: u64,
    /// Bytes read past `consumed` that do not yet end in a newline.
    partial: Vec<u8>,
    /// Inside an over-long line whose head has been sent.
    skipping: bool,
    /// When the file last grew, or was opened.
    grew_at: Instant,
    /// NULs past `read_at` at the end of the file when it was last read, which a writer that
    /// pads its log fills in later.
    padding: u64,
    /// The last line end taken. A file refilled past it under the same head does not pass its check.
    mark: Mark,
    /// Where else a cursor can still land: each start and end of what is held in memory, and during
    /// a read the line end before it.
    held: Vec<Mark>,
    /// How often the file was rewritten, so a line of one filling and the same line of the next
    /// get ids of their own.
    rewrites: u32,
    /// The file's own index when it was tracked, which tells apart files that share a
    /// fingerprint.
    index: Option<String>,
    /// Offset of the first line of the file, past any byte order mark.
    first: u64,
    /// The multiline record being joined. The cursor stays at its first line until it is sent.
    pending: Option<Pending>,
    /// The container line being joined from its pieces, one per stream. The cursor stays at
    /// the first piece until the last arrives.
    runs: [Option<Run>; 2],
    /// Per container stream: the lines cut, up to the last, that a cursor can still land in.
    cuts: [Vec<Cut>; 2],
    /// Where the line about to join the multiline record begins: a record sent ahead of it
    /// must not move the cursor past it.
    holding: Option<u64>,
    /// The field names in force after the last record taken.
    names: Option<Names>,
    tail_window: TailWindow,
}

impl Tracked {
    /// The furthest the cursor may move: up to the first record or container line held in
    /// memory, if there is one.
    fn safe(&self) -> u64 {
        self.pending
            .iter()
            .map(|p| p.start)
            .chain(self.runs.iter().flatten().map(|r| r.start))
            .chain(self.holding)
            .fold(self.consumed, u64::min)
    }

    /// Records where the file now is, with the pod its path names.
    fn set_path(&mut self, path: &Path, format: &Format) {
        if self.path == path {
            return;
        }
        self.path_text = path.display().to_string();
        self.pod = match format {
            Format::Cri => container::pod_fields(path),
            Format::DockerJson => container::docker_fields(path),
            _ => None,
        };
        self.path = path.to_path_buf();
    }

    /// The cursor for `offset`, with the head, the tail check and the field names in force.
    fn cursor(&self, offset: u64) -> Cursor {
        encode_position(&self.position(offset, self.tail(offset)))
    }

    /// Where reading got to in a file that has since been rewritten, whose bytes no longer give
    /// the tail check.
    fn last_position(&self) -> Position {
        self.position(self.mark.at, Head::of(&self.mark.before))
    }

    fn position(&self, offset: u64, tail: Head) -> Position {
        Position {
            offset,
            head: Some(self.head),
            tail: Some(tail),
            rewrites: self.rewrites,
            // An offset before this one is at or before the long line, which is read again.
            skipping: self.skipping && offset == self.consumed,
            dropping: self
                .cuts
                .each_ref()
                .map(|cuts| cuts.iter().any(|cut| cut.holds(offset))),
            names: self.names.clone(),
        }
    }

    /// Keeps the check of each place in this read where a cursor can still land, and lets the bytes go.
    fn hold(&mut self) {
        let pending = self.pending.iter().flat_map(|p| [p.start, p.end]);
        let runs = self.runs.iter().flatten().flat_map(|r| [r.start, r.end]);
        let held = pending.chain(runs);
        let held = held.filter_map(|at| self.mark_at(at)).collect();
        self.held = held;
        self.tail_window.trim();
    }

    /// Moves the mark to where the lines taken end. The place it leaves is where the first of them
    /// starts, so it's kept until they are sent.
    fn move_mark(&mut self) {
        if let Some(mark) = self.mark_at(self.consumed) {
            self.held.push(std::mem::replace(&mut self.mark, mark));
        }
    }

    /// The bytes read just before `offset`, unless they are gone.
    fn before(&self, offset: u64) -> Option<[&[u8]; 2]> {
        let len = tail_len(offset, self.first);
        if len == 0 {
            return Some([&[], &[]]);
        }
        let mut known = std::iter::once(&self.mark).chain(&self.held);
        if let Some(mark) = known.find(|mark| mark.at == offset) {
            return Some([&mark.before, &[]]);
        }
        self.tail_window.bytes(offset - len, offset)
    }

    fn mark_at(&self, offset: u64) -> Option<Mark> {
        let before = self.before(offset)?.concat();
        Some(Mark { at: offset, before })
    }

    /// Keeps the mark at the end of `partial[from..to]`, which follows the last line end. A long
    /// line can start further back than the window goes.
    fn keep(&mut self, from: usize, to: usize) {
        let at = self.consumed + (to - from) as u64;
        let len = usize::try_from(tail_len(at, self.first)).unwrap_or(0);
        let passed = &self.partial[from..to];
        let mut before = if passed.len() >= len {
            Vec::new()
        } else if let Some(mark) = self.mark_at(self.consumed) {
            mark.before
        } else {
            return;
        };
        before.extend_from_slice(&passed[passed.len().saturating_sub(len)..]);
        before.drain(..before.len().saturating_sub(len));
        self.held.push(Mark { at, before });
    }

    /// The check of the bytes just before `offset`. The file isn't read again for it, as they could
    /// be another filling's by now, whose lines before the offset would never be read.
    fn tail(&self, offset: u64) -> Head {
        if let Some(before) = self.before(offset) {
            return Head::of_parts(before);
        }
        debug_assert!(false, "no mark was kept for {offset}");
        // One no file passes sends its lines again, where an empty one could lose some.
        Head {
            len: u16::try_from(tail_len(offset, self.first)).unwrap_or(u16::MAX),
            hash: [0; 16],
        }
    }
}

/// Lines joined into one record and not yet sent.
struct Pending {
    /// Offset of the first line.
    start: u64,
    /// Offset just past the last line.
    end: u64,
    lines: usize,
    /// The lines joined by the file's newline, cut at the record limit.
    joined: Vec<u8>,
    /// The record was cut, by the line or the record limit.
    truncated: bool,
    /// Whether the record limit was reached: later lines add no bytes.
    full: bool,
    /// When the last line joined.
    last_at: Instant,
    /// What the first line said of itself, for a container format.
    origin: Option<Origin>,
}

impl Pending {
    fn begin(line: Line) -> Self {
        Self {
            start: line.start,
            end: line.end,
            lines: 1,
            joined: line.bytes,
            truncated: line.truncated,
            full: false,
            last_at: Instant::now(),
            origin: line.origin,
        }
    }

    /// Adds a line, keeping the joined bytes within `limit`.
    fn join(&mut self, line: &Line, text: Text, limit: usize) {
        self.start = self.start.min(line.start);
        self.end = self.end.max(line.end);
        self.lines += 1;
        self.last_at = Instant::now();
        self.truncated |= line.truncated;
        if self.full {
            return;
        }
        let newline = text.newline();
        let room = limit.saturating_sub(self.joined.len());
        let fits = newline.len() + line.bytes.len() <= room;
        let take = if fits {
            line.bytes.len()
        } else {
            self.full = true;
            self.truncated = true;
            text.boundary(&line.bytes, room.saturating_sub(newline.len()))
        };
        if fits || room >= newline.len() {
            self.joined.extend_from_slice(newline);
            self.joined.extend_from_slice(&line.bytes[..take]);
        }
    }
}

/// The pieces of one container line read so far, from its first piece to the last.
struct Run {
    /// Offset of the first piece.
    start: u64,
    /// Offset just past the last piece.
    end: u64,
    /// The pieces' content joined with nothing between, cut at the line limit.
    content: Vec<u8>,
    truncated: bool,
    /// The time of the first piece, as written and parsed.
    time: String,
    at: OffsetDateTime,
    /// When the last piece joined.
    last_at: Instant,
}

impl Run {
    fn begin(line: &Line, time: String, at: OffsetDateTime) -> Self {
        Self {
            start: line.start,
            end: line.end,
            content: Vec::new(),
            truncated: false,
            time,
            at,
            last_at: Instant::now(),
        }
    }

    /// Adds a piece, keeping the bytes within `limit`. Returns whether the piece was cut.
    fn add(&mut self, line: &Line, content: &[u8], limit: usize) -> bool {
        self.end = self.end.max(line.end);
        self.last_at = Instant::now();
        self.truncated |= line.truncated;
        let take = Text::Utf8.boundary(content, limit.saturating_sub(self.content.len()));
        let cut = take < content.len();
        self.truncated |= cut;
        self.content.extend_from_slice(&content[..take]);
        cut
    }

    fn into_line(self, stream: Stream) -> Line {
        Line {
            start: self.start,
            end: self.end,
            bytes: self.content,
            truncated: self.truncated,
            origin: Some(Origin::Parsed {
                time: self.time,
                at: self.at,
                stream,
            }),
        }
    }
}

/// What a scan found at the head of a tracked file.
enum HeadCheck {
    Same,
    Rewritten,
}

/// How much one read of a stream took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Growth {
    Idle,
    Grew,
    /// The read filled a whole chunk, so more is waiting.
    Full,
}

struct Tail {
    config: Arc<FileTailConfig>,
    stamp: Interned<record::Stamp>,
    prefix: String,
    ctx: SourceCtx,
    tracked: HashMap<StreamId, Tracked>,
    /// Streams the last scan found.
    seen: HashSet<StreamId>,
    /// Streams with a stored cursor that scans have not found, and since when.
    missing: HashMap<StreamId, Instant>,
    /// The streams tracked, by the index of the file each holds.
    by_index: HashMap<String, StreamId>,
    /// Quiet files closed while still in the glob.
    closed: HashMap<StreamId, Shut>,
    /// Files too old to read at the first listing under [`Start::Now`], with the size they had
    /// then, so a line written later is read from there and not from the first byte.
    dormant: HashMap<StreamId, u64>,
    /// The fixed part of each pattern, resolved through its links.
    canonical: HashMap<PathBuf, Prefix>,
    /// Fixed prefixes refused for a link nobody trustworthy owns, so each is reported once.
    refused: HashSet<PathBuf>,
    /// Listed files that would not open, with why, so each is reported once a cause.
    unopened: HashMap<PathBuf, io::ErrorKind>,
    /// Folders and paths the last listing could not read, with why.
    unlisted: HashMap<PathBuf, io::ErrorKind>,
    /// Files and folders the first listing under [`Start::Now`] could not read, until it can. What
    /// they held then is history, as it is in the files it read: up to the size here, or all of it
    /// where that isn't known.
    left_out: HashMap<PathBuf, Option<u64>>,
    /// Whether the last listing stopped at the entry limit.
    capped: bool,
    /// Streams whose last read failed, with why and how often in a row.
    failing: HashMap<StreamId, (io::ErrorKind, u32)>,
    /// Listed files that are not text, so each is reported once.
    binary: HashSet<StreamId>,
    /// Large files rewritten in place, by their index.
    rewritten: HashMap<String, Rewritten>,
    /// Who must own each file, when the config names anyone.
    owners: Option<Owners>,
    /// Paces every record of the source, when it has a cap.
    throttle: Option<Throttle>,
    last_scan: Option<Instant>,
    /// What the store holds for these patterns, when they have been listed before.
    listed: Option<Listed>,
    /// A file taken back is not where it was, so the paths are listed at the next poll.
    rescan: bool,
    /// What the source reports to the heartbeat.
    stats: Arc<SourceStats>,
}

/// Records why `path` would not open. Returns whether that cause is new for it.
fn note_unopened(
    unopened: &mut HashMap<PathBuf, io::ErrorKind>,
    path: &Path,
    kind: io::ErrorKind,
) -> bool {
    unopened.insert(path.to_path_buf(), kind) != Some(kind)
}

/// The pipeline has closed. Not an error: the source stops.
struct Closed;

impl Drop for Tail {
    /// A stopped tail has closed its files, so they hold nothing.
    fn drop(&mut self) {
        self.stats.set_held_deleted_bytes(0);
    }
}

/// A quiet file closed while still in the glob.
struct Shut {
    /// The size and modified time it had.
    stamp: Stamp,
    index: Option<String>,
    path: PathBuf,
    real: PathBuf,
}

/// How often a file has been rewritten in place with no long break.
struct Rewritten {
    times: u32,
    /// The next rewrite is not followed before this.
    until: Instant,
}

/// How long the rewrite after `times` in a row is left alone.
fn rewrite_pause(times: u32, scan: Duration) -> Duration {
    if times <= FREE_REWRITES {
        return Duration::ZERO;
    }
    let doublings = (times - FREE_REWRITES).min(16);
    scan.saturating_mul(1 << doublings).min(MAX_REWRITE_PAUSE)
}

/// A file a scan opened, with its index as the scan read it.
struct Opened {
    file: Held,
    index: Option<String>,
}

/// What a source stores once it has listed its patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listed {
    /// When these patterns were first listed, in milliseconds since 1970.
    since: u64,
    /// Whether the last listing left a file or folder unread, so a file with no cursor may be
    /// an old one.
    unread: bool,
    /// A hash of the settings that decide which files are found and how they are named.
    patterns: [u8; 16],
}

impl Listed {
    fn stream(prefix: &str) -> StreamId {
        StreamId(format!("{prefix}@listed"))
    }

    fn patterns(config: &FileTailConfig) -> [u8; 16] {
        Head::of(format!("{:?}", (&config.paths, config.links, config.identity)).as_bytes()).hash
    }

    fn encode(self) -> Cursor {
        let mut bytes = Vec::with_capacity(25);
        bytes.extend_from_slice(&self.since.to_le_bytes());
        bytes.push(u8::from(self.unread));
        bytes.extend_from_slice(&self.patterns);
        Cursor(Bytes::from(bytes))
    }

    fn decode(cursor: &Cursor) -> Option<Self> {
        let (since, rest) = cursor.0.split_first_chunk::<8>()?;
        let (unread, patterns) = rest.split_first()?;
        Some(Self {
            since: u64::from_le_bytes(*since),
            unread: *unread != 0,
            patterns: patterns.try_into().ok()?,
        })
    }

    /// Whether a file with no cursor was made since the patterns were first listed. Where an old
    /// file could have none, its creation time decides, and one without that counts as old.
    fn is_new(self, meta: &fs::Metadata) -> bool {
        !self.unread
            || meta
                .created()
                .is_ok_and(|created| unix_millis(created) >= self.since)
    }
}

fn unix_millis(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or_default()
}

/// A file's size and modified time, to tell whether a closed file has changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(meta: io::Result<fs::Metadata>) -> Self {
        let meta = meta.ok();
        Self {
            len: meta.as_ref().map_or(u64::MAX, fs::Metadata::len),
            modified: meta.and_then(|m| m.modified().ok()),
        }
    }
}

impl Tail {
    fn new(config: Arc<FileTailConfig>, prefix: String, ctx: SourceCtx) -> Self {
        let listed = ctx
            .cursors
            .get(&Listed::stream(&prefix))
            .and_then(Listed::decode)
            .filter(|l| l.patterns == Listed::patterns(&config));
        Self {
            stamp: Interned::new(record::Stamp {
                host: config.host.clone(),
                agent: config.agent.clone(),
                source: SourceInfo {
                    kind: "file".into(),
                    name: config.name.as_str().into(),
                },
            }),
            stats: ctx.registry.source(&config.name),
            throttle: config.max_events_per_sec.map(Throttle::new),
            owners: (!config.owners.is_empty()).then(|| Owners::resolve(&config.owners)),
            config,
            prefix,
            ctx,
            tracked: HashMap::new(),
            seen: HashSet::new(),
            missing: HashMap::new(),
            by_index: HashMap::new(),
            closed: HashMap::new(),
            dormant: HashMap::new(),
            canonical: HashMap::new(),
            refused: HashSet::new(),
            unopened: HashMap::new(),
            unlisted: HashMap::new(),
            left_out: HashMap::new(),
            capped: false,
            failing: HashMap::new(),
            binary: HashSet::new(),
            rewritten: HashMap::new(),
            last_scan: None,
            listed,
            rescan: false,
        }
    }

    /// Polls until shutdown or until the pipeline closes.
    fn run(mut self, handle: &Handle) {
        while !self.ctx.shutdown.is_cancelled() {
            let scan_due = self.rescan
                || self
                    .last_scan
                    .is_none_or(|at| at.elapsed() >= self.config.scan);
            if scan_due && self.scan().is_err() {
                return;
            }
            let Ok(more) = self.read_all() else {
                return;
            };
            if more {
                continue;
            }
            let shutdown = self.ctx.shutdown.clone();
            let wait = self.next_wake();
            handle.block_on(async move {
                tokio::select! {
                    () = shutdown.cancelled() => {}
                    () = tokio::time::sleep(wait) => {}
                }
            });
        }
    }

    /// How long to sleep: a poll, or less when a multiline record or a run of container
    /// pieces falls due sooner.
    fn next_wake(&self) -> Duration {
        let wait = self.config.max_wait();
        self.tracked
            .values()
            .flat_map(|t| {
                t.pending
                    .iter()
                    .map(|p| p.last_at)
                    .chain(t.runs.iter().flatten().map(|r| r.last_at))
            })
            .map(|last_at| wait.saturating_sub(last_at.elapsed()))
            .fold(self.config.poll, Duration::min)
    }

    /// Re-checks tracked heads, lists the patterns, starts new files and drops cursors of
    /// files gone longer than `clean_removed`.
    fn scan(&mut self) -> Result<(), Closed> {
        let first = self.last_scan.is_none();
        self.last_scan = Some(Instant::now());
        let began = SystemTime::now();
        self.rescan = false;

        let streams: Vec<StreamId> = self.tracked.keys().cloned().collect();
        for stream in streams {
            self.check_head(&stream)?;
        }

        let network = network_mounts();
        let mut seen = HashSet::new();
        let (listed, folders, complete) = self.discover(first);
        self.unopened.retain(|path, _| listed.contains_key(path));
        let mut moved = Moved::new(&listed);
        for (path, real) in &listed {
            let fingerprint = match self.config.identity {
                Identity::Native => false,
                Identity::Fingerprint => true,
                Identity::Auto => {
                    cfg!(windows)
                        || ((network.covers(path) || network.covers(real))
                            && !self.has_native_cursor(path))
                }
            };
            let Some((stream, opened)) = self.identify(path, real, fingerprint) else {
                // A file that can't be opened is still there, so its position is kept.
                if !fingerprint && let Some(id) = path_id(path) {
                    seen.insert(StreamId(format!("{}{id}", self.prefix)));
                }
                continue;
            };
            seen.insert(stream.clone());
            if let Some(tracked) = self.tracked.get_mut(&stream) {
                tracked.set_path(path, &self.config.format);
                tracked.real.clone_from(real);
                tracked.file.found();
            } else if let Some(opened) = opened {
                let stamp = Stamp::of(opened.file.metadata());
                if self.closed.get(&stream).is_some_and(|c| c.stamp == stamp) {
                    continue;
                }
                self.closed.remove(&stream);
                let history = match path.ancestors().find_map(|p| self.left_out.get(p)) {
                    Some(Some(size)) => History::UpTo(*size),
                    Some(None) => History::All,
                    None if first => History::All,
                    None => History::Nothing,
                };
                let from_end = self.config.start == Start::Now && history != History::Nothing;
                self.track(stream.clone(), (path, real), opened, history, &mut moved)?;
                let is_known = self.tracked.contains_key(&stream)
                    || self.dormant.contains_key(&stream)
                    || self.binary.contains(&stream)
                    || self.ctx.cursors.contains_key(&stream);
                if from_end && !is_known {
                    // The next listing would read what couldn't be read now from its start.
                    note_unopened(&mut self.unopened, path, io::ErrorKind::ResourceBusy);
                }
            }
        }
        self.keep_hidden(&mut seen);
        self.keep_left_out(first);
        let left: Vec<(StreamId, Shut)> = self
            .closed
            .extract_if(|stream, _| !seen.contains(stream))
            .collect();
        self.follow_renamed(left, &folders, &seen, &mut moved)?;
        self.dormant.retain(|stream, _| seen.contains(stream));
        self.binary.retain(|stream| seen.contains(stream));
        self.failing
            .retain(|stream, _| seen.contains(stream) || self.tracked.contains_key(stream));
        self.rewritten
            .retain(|_, was| was.until.elapsed() < REWRITE_RUN);
        self.seen = seen;
        self.note_listed(began, complete)?;
        self.publish_held();
        self.clean_removed()
    }

    /// Keeps [`Tail::left_out`] to what no listing has read yet. A folder that opens at last hands
    /// it on to what in it still doesn't.
    fn keep_left_out(&mut self, first: bool) {
        if self.config.start != Start::Now || (!first && self.left_out.is_empty()) {
            return;
        }
        let unread = self.unopened.keys().chain(self.unlisted.keys());
        let unread = unread.chain(&self.refused);
        let inherits = |p: &&PathBuf| first || p.ancestors().any(|p| self.left_out.contains_key(p));
        let size_now = |path: &PathBuf| {
            let meta = fs::metadata(path).ok().filter(fs::Metadata::is_file)?;
            Some(meta.len())
        };
        let size = |path: &PathBuf| {
            let known = self.left_out.get(path).copied();
            known.unwrap_or_else(|| size_now(path))
        };
        let mut left_out: HashMap<PathBuf, Option<u64>> = unread
            .filter(inherits)
            .map(|path| (path.clone(), size(path)))
            .collect();
        // Behind a folder that can't be listed now, a file is as unread as it was.
        let hidden = |p: &Path| p.ancestors().any(|p| self.unlisted.contains_key(p));
        let still = self.left_out.iter().filter(|(path, _)| hidden(path));
        left_out.extend(still.map(|(path, size)| (path.clone(), *size)));
        self.left_out = left_out;
    }

    /// Adds the streams of files known from an earlier listing that this one could not reach. Left
    /// out, each would be let go with a line half written.
    fn keep_hidden(&self, seen: &mut HashSet<StreamId>) {
        if self.unopened.is_empty() && self.unlisted.is_empty() {
            return;
        }
        // Another file may have the path by now, as after a rotation.
        let same = |path: &Path, index: Option<&str>| {
            path_id(path).is_none_or(|id| index.is_none_or(|index| *index == id))
        };
        let hidden = |path: &Path, index: Option<&str>| {
            (self.unopened.contains_key(path) && same(path, index))
                || path.ancestors().any(|p| self.unlisted.contains_key(p))
        };
        let tracked = self
            .tracked
            .iter()
            .map(|(stream, t)| (stream, &t.path, &t.index));
        let closed = self
            .closed
            .iter()
            .map(|(stream, c)| (stream, &c.path, &c.index));
        for (stream, path, index) in tracked.chain(closed) {
            if hidden(path, index.as_deref()) {
                seen.insert(stream.clone());
            }
        }
    }

    /// Whether a position is stored for the file at `path` under its device and inode. Such a file
    /// keeps that stream where its mount is only now known to be a network one.
    fn has_native_cursor(&self, path: &Path) -> bool {
        path_id(path).is_some_and(|id| {
            let native = StreamId(format!("{}{id}", self.prefix));
            self.ctx.cursors.contains_key(&native)
        })
    }

    /// Reads the rest of each file renamed out of the patterns while no handle was held on it, as
    /// logrotate renames a log that was quiet, or one of a stopped agent. `left` holds the closed
    /// files the listing no longer finds. At the first listing every stored stream it does not
    /// find may be such a file, unless the patterns have changed since, which leaves files out on
    /// purpose. Each is looked for by its index in the folder it was in. `watched` has each folder
    /// the patterns name files in, at the first listing alone.
    fn follow_renamed(
        &mut self,
        left: Vec<(StreamId, Shut)>,
        watched: &Paths,
        seen: &HashSet<StreamId>,
        moved: &mut Moved<'_>,
    ) -> Result<(), Closed> {
        let mut wanted: HashMap<String, StreamId> = HashMap::new();
        let mut folders = Paths::new();
        for (stream, shut) in left {
            if let Some(index) = shut.index {
                if let (Some(folder), Some(real)) = (shut.path.parent(), shut.real.parent()) {
                    folders.insert(folder.to_path_buf(), real.to_path_buf());
                }
                wanted.insert(index, stream);
            }
        }
        // `listed` is dropped at the start when it was stored for other patterns.
        if !watched.is_empty() && self.listed.is_some() {
            for stream in self.ctx.cursors.keys() {
                if native_parts(&self.prefix, stream).is_some()
                    && !seen.contains(stream)
                    && let Some(index) = stream.0.strip_prefix(&self.prefix)
                {
                    wanted.insert(index.to_owned(), stream.clone());
                }
            }
            if !wanted.is_empty() {
                folders.extend(watched.clone());
            }
        }
        let mut left = MAX_SCAN_ENTRIES;
        for (folder, real) in folders {
            let entries = fs::read_dir(readable(&folder)).into_iter().flatten();
            for entry in entries.filter_map(Result::ok) {
                if wanted.is_empty() {
                    return Ok(());
                }
                if left == 0 {
                    tracing::warn!(
                        limit = MAX_SCAN_ENTRIES,
                        "too many files to look through for the renamed ones; the unread end of some may not be sent"
                    );
                    self.stats
                        .note_error("too many files to look through for the renamed ones");
                    return Ok(());
                }
                left -= 1;
                let path = folder.join(entry.file_name());
                if moved.listed.contains_key(&path)
                    || !entry.file_type().is_ok_and(|kind| kind.is_file())
                {
                    continue;
                }
                let Some(index) = path_id(&path) else {
                    continue;
                };
                if let Some(stream) = wanted.get(&index).cloned() {
                    let real = real.join(entry.file_name());
                    if self.follow(stream, (&path, &real), &index, moved)? {
                        wanted.remove(&index);
                    }
                }
            }
        }
        Ok(())
    }

    /// Tracks the file at `path` as `stream` when it holds bytes past the stored position. No
    /// pattern names the file, and an inode freed by one file is given to another, so it must
    /// have the head and the tail the position was taken with.
    fn follow(
        &mut self,
        stream: StreamId,
        (path, real): (&Path, &Path),
        wanted: &str,
        moved: &mut Moved<'_>,
    ) -> Result<bool, Closed> {
        let opened = open_held(path, self.config.links, real, self.owners.as_ref());
        let Ok(Opened { mut file, index }) = opened else {
            return Ok(false);
        };
        let stored = self.ctx.cursors.get(&stream).and_then(decode_position);
        let (Some(position), Ok(meta)) = (stored, file.metadata()) else {
            return Ok(false);
        };
        let size = meta.len();
        let same = index.as_deref() == Some(wanted)
            && position.head.is_some_and(|head| head.len > 0)
            && position.offset < size
            && read_head(&mut file, FINGERPRINT_BYTES)
                .and_then(|head| describes(&position, &head, &mut file, size))
                .unwrap_or(false);
        if same {
            tracing::info!(path = %path.display(), "reading the rest of a file renamed out of the patterns");
            let opened = Opened { file, index };
            self.track(stream, (path, real), opened, History::Nothing, moved)?;
        }
        Ok(same)
    }

    /// Stores that the patterns have been listed, after the cursors of the files found. Sent
    /// again only when what it says changes.
    fn note_listed(&mut self, began: SystemTime, complete: bool) -> Result<(), Closed> {
        let stream = Listed::stream(&self.prefix);
        self.seen.insert(stream.clone());
        let now = Listed {
            since: self.listed.map_or_else(|| unix_millis(began), |l| l.since),
            unread: !complete || !self.unopened.is_empty() || !self.dormant.is_empty(),
            patterns: Listed::patterns(&self.config),
        };
        if self.listed != Some(now) {
            self.send_cursor(stream, None, now.encode())?;
            self.listed = Some(now);
        }
        Ok(())
    }

    /// Reports the bytes held in files that are open here and deleted from disk.
    fn publish_held(&self) {
        let held = self
            .tracked
            .values()
            .filter_map(|t| deleted_len(&t.file, &t.path))
            .sum();
        self.stats.set_held_deleted_bytes(held);
    }

    /// Reads every tracked stream once. Returns whether one filled its chunk, so the caller
    /// reads again at once instead of sleeping.
    fn read_all(&mut self) -> Result<bool, Closed> {
        let mut more = false;
        let streams: Vec<StreamId> = self.tracked.keys().cloned().collect();
        let held = streams.len();
        let quiet_for = |polls: u32| self.config.poll.saturating_mul(polls);
        let release_after = quiet_for(self.config.release_after_idle_polls);
        let close_after = quiet_for(self.config.close_after_idle_polls);
        for stream in streams {
            self.take_back(&stream)?;
            let growth = self.read_stream(&stream)?;
            more |= growth == Growth::Full;
            let Some(tracked) = self.tracked.get_mut(&stream) else {
                continue;
            };
            shaper(
                &self.config,
                self.stamp,
                &self.stats,
                &self.ctx,
                self.throttle.as_ref(),
                &stream,
            )
            .send_if_due(tracked)?;
            if growth != Growth::Idle {
                tracked.grew_at = Instant::now();
            }
            // Passes run back to back while a file has more to read, so time is what counts.
            let quiet = tracked.grew_at.elapsed();
            if !self.seen.contains(&stream) && quiet >= release_after {
                tracing::debug!(path = %tracked.path.display(), "file left the glob and went quiet; releasing it");
                self.release(&stream)?;
            } else if quiet >= close_after {
                let stamp = Stamp::of(tracked.file.metadata());
                // Bytes written since the last read would sit under the stamp and never reopen it.
                if stamp.len != tracked.read_at + tracked.padding {
                    tracked.grew_at = Instant::now();
                    continue;
                }
                // Nor would the lines of a file refilled to the same length.
                match head_check(tracked) {
                    Ok(HeadCheck::Same) => {}
                    Ok(HeadCheck::Rewritten) => {
                        tracked.grew_at = Instant::now();
                        self.follow_rewrite(&stream)?;
                        continue;
                    }
                    Err(e) => {
                        tracing::debug!(path = %tracked.path.display(), error = %e, "head check failed; keeping the file open");
                        tracked.grew_at = Instant::now();
                        continue;
                    }
                }
                tracing::debug!(path = %tracked.path.display(), "file went quiet; closing it until it changes");
                let shut = Shut {
                    stamp,
                    index: tracked.index.clone(),
                    path: tracked.path.clone(),
                    real: tracked.real.clone(),
                };
                self.close(&stream)?;
                self.closed.insert(stream, shut);
            }
        }
        if self.tracked.len() != held {
            self.publish_held();
        }
        Ok(more)
    }

    /// Opens a file again that another program was given, and reads on from where it was. One
    /// that has left its path is followed, and the paths are listed at the next poll.
    fn take_back(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        if tracked.file.is_lent() {
            let path = &tracked.path;
            let opened = open_held(path, self.config.links, &tracked.real, self.owners.as_ref());
            match opened {
                Ok(Opened { mut file, index }) if index == tracked.index => {
                    if file.seek(SeekFrom::Start(tracked.read_at)).is_err() {
                        return Ok(());
                    }
                    tracked.file = file;
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    tracing::debug!(path = %path.display(), error = %e, "cannot take the file back yet; will retry");
                    return Ok(());
                }
                Ok(_) | Err(_) => {
                    self.rescan = true;
                    let from = SeekFrom::Start(tracked.read_at);
                    let followed = tracked.file.follow();
                    if let Err(e) = followed.and_then(|()| tracked.file.seek(from)) {
                        tracing::debug!(path = %tracked.path.display(), error = %e, "cannot follow the file that was here");
                        return self.close(stream);
                    }
                }
            }
        }
        tracked.file.renew();
        Ok(())
    }

    /// Stops reading a stream, remembering where it got to for a later rediscovery. A last
    /// line with no newline is sent first, because none is coming, and so is a record still
    /// being joined.
    fn release(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(mut tracked) = self.untrack(stream) else {
            return Ok(());
        };
        let shaper = shaper(
            &self.config,
            self.stamp,
            &self.stats,
            &self.ctx,
            self.throttle.as_ref(),
            stream,
        );
        shaper.send_last_line(&mut tracked)?;
        shaper.flush(&mut tracked)?;
        self.ctx
            .cursors
            .insert(stream.clone(), tracked.cursor(tracked.consumed));
        Ok(())
    }

    fn untrack(&mut self, stream: &StreamId) -> Option<Tracked> {
        let tracked = self.tracked.remove(stream)?;
        if let Some(index) = &tracked.index {
            self.by_index.remove(index);
        }
        Some(tracked)
    }

    /// Closes a quiet file still in the glob. An unfinished last line stays unread, so the
    /// file reopens before it.
    fn close(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        shaper(
            &self.config,
            self.stamp,
            &self.stats,
            &self.ctx,
            self.throttle.as_ref(),
            stream,
        )
        .flush(tracked)?;
        let Some(tracked) = self.untrack(stream) else {
            return Ok(());
        };
        self.ctx
            .cursors
            .insert(stream.clone(), tracked.cursor(tracked.consumed));
        Ok(())
    }

    /// Every file the patterns match, with the path each is expected to open as, links
    /// skipped unless followed, and whether every folder on the way could be listed.
    fn discover(&mut self, first: bool) -> (Paths, Paths, bool) {
        let config = Arc::clone(&self.config);
        let mut walk = Walk::new(config.links);
        walk.keep_folders = first;
        let mut capped = None;
        for pattern in &config.paths {
            let (fixed, parts) = match split_pattern(pattern) {
                Ok(split) => split,
                Err(e) => {
                    tracing::error!(%pattern, error = %e, "bad glob pattern");
                    self.stats
                        .note_error(&format!("bad glob pattern {pattern}: {e}"));
                    continue;
                }
            };
            let Some(real) = self.canonical_prefix(&fixed) else {
                continue;
            };
            walk.expand(&fixed, &real, &parts);
            if walk.capped {
                capped = Some(pattern);
            }
        }
        if let Some(pattern) = capped
            && !self.capped
        {
            tracing::warn!(
                limit = walk.max_entries,
                %pattern,
                "listing stopped at the entry limit; some files may not be read until the pattern is narrowed"
            );
            self.stats.note_error(&format!(
                "listing stopped at {MAX_SCAN_ENTRIES} entries; some files may not be read until this pattern is narrowed: {pattern}"
            ));
        }
        self.capped = capped.is_some();
        let complete = capped.is_none() && walk.failed.is_empty() && self.refused.is_empty();
        self.note_unlisted(walk.failed);
        (walk.found, walk.folders, complete)
    }

    /// Reports each folder or path the listing could not read, once a cause.
    fn note_unlisted(&mut self, failed: Vec<(PathBuf, io::Error)>) {
        let before = std::mem::take(&mut self.unlisted);
        for (path, e) in failed {
            let known = before.get(&path) == Some(&e.kind());
            if note_unopened(&mut self.unlisted, &path, e.kind()) && !known {
                tracing::warn!(path = %path.display(), error = %e, "cannot list this path; no file below it is read");
                self.stats
                    .note_error(&format!("cannot list path: {e}: {}", path.display()));
            }
        }
    }

    /// The fixed part of a pattern resolved through its links. One that was a link at the first
    /// listing may be pointed elsewhere, as a release is switched. A folder that has since become
    /// a link keeps the path it had, so a link swapped in under it is caught at the open. `None`
    /// when a link on it is one that [`Links::Skip`] does not trust.
    fn canonical_prefix(&mut self, fixed: &Path) -> Option<PathBuf> {
        if self.config.links == Links::Follow {
            let real = fs::canonicalize(readable(fixed));
            return Some(real.unwrap_or_else(|_| fixed.to_path_buf()));
        }
        match resolve_prefix(fixed, own_uid()) {
            Ok(now) => {
                self.refused.remove(fixed);
                let known = self
                    .canonical
                    .entry(fixed.to_path_buf())
                    .or_insert_with(|| now.clone());
                if now.links.iter().all(|link| known.links.contains(link)) {
                    known.real = now.real;
                }
                Some(known.real.clone())
            }
            Err(Unresolved::Missing) => {
                self.refused.remove(fixed);
                if let Some(known) = self.canonical.get(fixed) {
                    return Some(known.real.clone());
                }
                // A file that is gone still has a folder, where it may lie under another name.
                let folder = fixed.parent().zip(fixed.file_name());
                let real = folder.and_then(|(folder, name)| {
                    Some(resolve_prefix(folder, own_uid()).ok()?.real.join(name))
                });
                Some(real.unwrap_or_else(|| fixed.to_path_buf()))
            }
            Err(Unresolved::Untrusted(link)) => {
                if self.refused.insert(fixed.to_path_buf()) {
                    tracing::warn!(link = %link.display(), "a link on the path is owned by an account the agent does not trust; not reading below it");
                    self.stats.note_error(&format!(
                        "not reading below {}: the link is owned by an account the agent does not trust",
                        link.display()
                    ));
                }
                None
            }
        }
    }

    /// The stream a file belongs to, with the file opened when that took opening it. On Unix a
    /// native identity is read from the open file, so it cannot name a different file than the
    /// one read. Windows reads it by path, before and after the open, and a path that named
    /// another file in between is left to the next scan: a file deleted and made again under
    /// its name would otherwise be read from its start, under the new file's stream.
    fn identify(
        &mut self,
        path: &Path,
        real: &Path,
        fingerprint: bool,
    ) -> Option<(StreamId, Option<Opened>)> {
        let before = if fingerprint && cfg!(unix) {
            None
        } else {
            path_id(path)
        };
        if !fingerprint && let Some(id) = &before {
            // A tracked file is recognised from its path alone, which costs no open.
            let stream = StreamId(format!("{}{id}", self.prefix));
            if self.tracked.contains_key(&stream) {
                return Some((stream, None));
            }
        }
        // Nor does a fingerprinted one, whose head the scan has checked in the file it holds.
        if fingerprint && let Some(stream) = before.as_ref().and_then(|id| self.by_index.get(id)) {
            return Some((stream.clone(), None));
        }
        let encoding = self.config.encoding;
        let opened = open_held(path, self.config.links, real, self.owners.as_ref()).and_then(
            |mut opened| {
                let head = if fingerprint {
                    fingerprint_head(&mut opened.file, encoding)
                } else {
                    read_head(&mut opened.file, BINARY_HEAD).map(|_| None)
                };
                match head {
                    Err(e) if !opened.file.is_lent() => Err(e),
                    head => Ok((opened, head.ok().flatten())),
                }
            },
        );
        if let Ok((Opened { file, .. }, _)) = &opened
            && file.is_lent()
        {
            note_unopened(&mut self.unopened, path, io::ErrorKind::ResourceBusy);
            return None;
        }
        let (Opened { file, index }, head) = match opened {
            Ok(opened) => {
                if self.unopened.remove(path).is_some() {
                    tracing::info!(path = %path.display(), "file opens now");
                }
                opened
            }
            Err(e) => {
                if note_unopened(&mut self.unopened, path, e.kind()) {
                    tracing::warn!(path = %path.display(), error = %e, "cannot open file; will retry, and warn again only if the cause changes");
                    self.stats
                        .note_error(&format!("cannot open file: {e}: {}", path.display()));
                } else {
                    tracing::debug!(path = %path.display(), error = %e, "cannot open file; will retry");
                }
                return None;
            }
        };
        if cfg!(not(unix)) && index != before {
            tracing::debug!(path = %path.display(), "the path named another file during the open; reading it at the next scan");
            return None;
        }
        if !fingerprint {
            let stream = StreamId(format!("{}{}", self.prefix, index.as_deref()?));
            return Some((stream, Some(Opened { file, index })));
        }
        let Some(head) = head else {
            tracing::trace!(path = %path.display(), "file shorter than its fingerprint; waiting for it to grow");
            return None;
        };
        let hash = derive_id(&[&head]);
        let shared = StreamId(format!("{}fp-{hash}", self.prefix));
        let Some(id) = index.as_deref() else {
            return Some((shared, Some(Opened { file, index })));
        };
        // A second file with the same head is keyed by its own index too, so both are read.
        let own = self.stream_of_file(&shared, id);
        if self.tracked.contains_key(&own) || self.ctx.cursors.contains_key(&own) {
            return Some((own, Some(Opened { file, index })));
        }
        let holder = match (self.tracked.get(&shared), self.closed.get(&shared)) {
            (Some(tracked), _) => tracked.index.as_deref(),
            (None, Some(closed)) => closed.index.as_deref(),
            (None, None) => None,
        };
        let taken = holder.is_some_and(|other| other != id);
        Some((
            if taken { own } else { shared },
            Some(Opened { file, index }),
        ))
    }

    fn is_fingerprinted(&self, stream: &StreamId) -> bool {
        stream
            .0
            .strip_prefix(&self.prefix)
            .is_some_and(|rest| rest.starts_with("fp-"))
    }

    /// The stream of the file `index` alone, among those that share the fingerprint in `stream`.
    fn stream_of_file(&self, stream: &StreamId, index: &str) -> StreamId {
        let rest = stream.0.strip_prefix(&self.prefix).unwrap_or(&stream.0);
        let hash = rest.strip_prefix("fp-").unwrap_or(rest);
        let hash = hash.split_once('-').map_or(hash, |(hash, _)| hash);
        StreamId(format!("{}fp-{hash}-{index}", self.prefix))
    }

    /// Starts reading a file. [`Start::Now`] leaves out its `history`.
    fn track(
        &mut self,
        stream: StreamId,
        (path, real): (&Path, &Path),
        opened: Opened,
        history: History,
        moved: &mut Moved<'_>,
    ) -> Result<(), Closed> {
        let Opened { mut file, index } = opened;
        let Ok(meta) = file.metadata() else {
            return Ok(());
        };
        let size = meta.len();
        if read_head(&mut file, BINARY_HEAD).is_ok_and(|head| is_binary(&head)) {
            if self.binary.insert(stream) {
                tracing::warn!(path = %path.display(), "a compressed or binary file is not read as a log; narrow the pattern to leave it out");
            }
            return Ok(());
        }
        self.take_moved(&stream, path, &mut file, size, moved)?;
        let stored = self.ctx.cursors.get(&stream).and_then(decode_position);
        let from_end = history != History::Nothing
            && self.config.start == Start::Now
            && !self.listed.is_some_and(|l| l.is_new(&meta));
        let too_old = stored.is_none() && self.is_too_old(&meta);
        if too_old && !from_end {
            return Ok(());
        }
        let Ok(head_bytes) = read_head(&mut file, FINGERPRINT_BYTES) else {
            return Ok(());
        };
        let (text, bom) = Text::settle(self.config.encoding, &head_bytes);
        if too_old {
            // Left out after a failed read, it is read whole once written.
            if let Ok(end) = text_end(&mut file, size, bom, text) {
                self.dormant.insert(stream, end);
            }
            return Ok(());
        }
        let then = match history {
            // Shorter than it was then, it holds new lines.
            History::UpTo(was) if from_end && (was > size || was < MAX_BOM as u64) => Some(0),
            // Its writer fills in padding, which counted in the size.
            History::UpTo(was) if from_end => match text_end(&mut file, size, bom, text) {
                Ok(end) => Some(end.min(was)),
                Err(_) => return Ok(()),
            },
            _ => self.dormant.get(&stream).copied(),
        };
        let head = Head::of(unpadded(&head_bytes));
        let had_cursor = stored.is_some();
        let mut rewrites = stored.as_ref().map_or_default(|p| p.rewrites);
        let mut skipping = false;
        let mut dropping = [false, false];
        let mut checked = None;
        let format = &self.config.format;
        let mut names = format.initial_names();
        let replaced = match &stored {
            Some(position) => match describes(position, &head_bytes, &mut file, size) {
                Ok(same) => !same,
                Err(e) => return self.unread(&stream, path, &file, &e),
            },
            None => false,
        };
        let from_start = |rewrites| {
            encode_position(&Position {
                offset: bom,
                head: Some(head),
                tail: Some(Head::of(b"")),
                rewrites,
                skipping: false,
                dropping: [false, false],
                names: None,
            })
        };
        let offset = match stored {
            Some(Position { offset, .. }) if replaced => {
                tracing::warn!(path = %path.display(), "file was replaced since its cursor was stored; reading from the start");
                let gap = self.gap_record(
                    &stream,
                    &path.display().to_string(),
                    "rewritten",
                    (offset, rewrites),
                );
                rewrites = rewrites.saturating_add(1);
                self.send_cursor(stream.clone(), Some(gap), from_start(rewrites))?;
                bom
            }
            Some(Position {
                offset,
                skipping: inside_long_line,
                dropping: inside_cut_lines,
                names: stored_names,
                tail,
                ..
            }) if offset <= size => {
                names = stored_names.filter(|n| format.accepts(n)).or(names);
                skipping = inside_long_line;
                checked = tail;
                if format.is_container() {
                    dropping = inside_cut_lines;
                }
                // A file first seen empty got its byte order mark since.
                offset.max(bom)
            }
            Some(Position { offset, .. }) => {
                tracing::warn!(path = %path.display(), offset, size, "file is shorter than its cursor; reading from the start");
                let gap = self.gap_record(
                    &stream,
                    &path.display().to_string(),
                    "shorter_than_cursor",
                    (offset, rewrites),
                );
                rewrites = rewrites.saturating_add(1);
                self.send_cursor(stream.clone(), Some(gap), from_start(rewrites))?;
                bom
            }
            None => match then {
                Some(end) if end <= size => align(end.max(bom), bom, text),
                // A file shorter than a byte order mark may be growing into one, so it is read
                // from the head and settled again.
                _ if from_end && size >= MAX_BOM as u64 => {
                    let Ok(end) = text_end(&mut file, size, bom, text) else {
                        return Ok(());
                    };
                    align(end.max(bom), bom, text)
                }
                _ => bom,
            },
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(());
        }
        if offset > bom && names.is_none() && format.names_in_file() {
            names = scan_names(&mut file, text, format, bom, offset);
        }
        let kept = match tail_bytes(&mut file, offset, bom) {
            Ok(bytes) => bytes,
            Err(e) => return self.unread(&stream, path, &file, &e),
        };
        let tail = Head::of(&kept);
        // Rewritten since the position was checked against it. The next listing finds that out.
        if checked.is_some_and(|was| was.len == tail.len && was != tail) {
            return Ok(());
        }
        if !had_cursor {
            let cursor = encode_position(&Position {
                offset,
                head: Some(head),
                tail: Some(tail),
                rewrites,
                skipping: false,
                dropping: [false, false],
                names: names.clone(),
            });
            self.send_cursor(stream.clone(), None, cursor)?;
        }
        self.missing.remove(&stream);
        let mut tracked = Tracked {
            index,
            path: PathBuf::new(),
            real: real.to_path_buf(),
            path_text: String::new(),
            pod: None,
            file,
            text,
            head,
            settled_len: text_len(&head_bytes),
            read_at: offset,
            consumed: offset,
            partial: Vec::new(),
            skipping,
            grew_at: Instant::now(),
            padding: 0,
            mark: Mark {
                at: offset,
                before: kept.clone(),
            },
            held: Vec::new(),
            rewrites,
            first: bom,
            pending: None,
            runs: [None, None],
            cuts: dropping.map(|inside| {
                let cut = Cut {
                    from: offset,
                    to: None,
                };
                inside.then_some(cut).into_iter().collect()
            }),
            holding: None,
            names,
            tail_window: TailWindow {
                start: offset - kept.len() as u64,
                kept,
                chunk: Vec::new(),
            },
        };
        tracked.set_path(path, &self.config.format);
        self.dormant.remove(&stream);
        if let Some(index) = &tracked.index {
            self.by_index.insert(index.clone(), stream.clone());
        }
        self.tracked.insert(stream, tracked);
        Ok(())
    }

    /// Takes up a file's position stored under another device number. APFS numbers a volume
    /// again at every boot, and Linux can renumber LVM and removable disks, so a file can come
    /// back with its inode under a new device. A stored stream of that inode on another device,
    /// named by no listed path, whose head and tail checks the file passes, was this file. The
    /// file's stream takes the furthest of those positions and its own, and those streams are
    /// dropped. A position counts as stored, as lines read past it may not have settled.
    fn take_moved(
        &mut self,
        stream: &StreamId,
        path: &Path,
        file: &mut Held,
        size: u64,
        moved: &mut Moved<'_>,
    ) -> Result<(), Closed> {
        let Some((device, inode)) = native_parts(&self.prefix, stream) else {
            return Ok(());
        };
        let others: Vec<StreamId> = moved
            .stored_of(inode, &self.prefix, &self.ctx.cursors)
            .iter()
            .filter(|other| {
                *other != stream
                    && !self.tracked.contains_key(*other)
                    && native_parts(&self.prefix, other).is_some_and(|(d, _)| d != device)
            })
            .cloned()
            .collect();
        if others.is_empty() {
            return Ok(());
        }
        let Ok(head) = read_head(file, FINGERPRINT_BYTES) else {
            return Ok(());
        };
        let mut offset_here = |cursor: &Cursor| {
            decode_position(cursor)
                .filter(|p| p.head.is_some() && p.offset <= size)
                .filter(|p| describes(p, &head, file, size).unwrap_or(false))
                .map(|p| p.offset)
        };
        let mut found: Vec<(StreamId, u64)> = Vec::new();
        let stored_at = |id: &StreamId| self.ctx.stored.lock().get(id).cloned();
        for other in others {
            let Some(offset) = stored_at(&other).as_ref().and_then(&mut offset_here) else {
                continue;
            };
            let id = other.0.strip_prefix(&self.prefix).unwrap_or_default();
            if !moved.names(id) {
                found.push((other, offset));
            }
        }
        let own = self.ctx.cursors.get(stream).and_then(&mut offset_here);
        found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let Some((furthest, at)) = found.first() else {
            return Ok(());
        };
        if own.is_none_or(|own| own < *at)
            && let Some(cursor) = stored_at(furthest)
        {
            tracing::info!(path = %path.display(), from = %furthest, to = %stream, "the file's device number changed; reading on from its stored position");
            self.ctx.cursors.insert(stream.clone(), cursor.clone());
            self.send_cursor(stream.clone(), None, cursor)?;
        }
        for (other, _) in found {
            self.ctx.cursors.remove(&other);
            self.send_cursor(other, None, Cursor::forget())?;
        }
        Ok(())
    }

    fn is_too_old(&self, meta: &fs::Metadata) -> bool {
        let Some(limit) = self.config.ignore_older else {
            return false;
        };
        meta.modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > limit)
    }

    /// Compares a tracked file's first bytes with what it had. A file rewritten in place,
    /// even one grown back past the read position, is read again from its start.
    fn check_head(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        match head_check(tracked) {
            Ok(HeadCheck::Same) => Ok(()),
            Ok(HeadCheck::Rewritten) => self.follow_rewrite(stream),
            Err(e) => {
                tracing::debug!(path = %tracked.path.display(), error = %e, "head check failed; will retry");
                Ok(())
            }
        }
    }

    /// Reads a file rewritten in place again from its start. A large one rewritten over and over,
    /// as a database changes its header with each write and some writers a closing line, would be
    /// sent whole each time, so after a few it waits, longer each time.
    fn follow_rewrite(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get(stream) else {
            return Ok(());
        };
        let large = tracked
            .file
            .metadata()
            .is_ok_and(|meta| meta.len() >= PAUSED_REWRITE_BYTES);
        if large && let Some(index) = &tracked.index {
            let times = match self.rewritten.get(index) {
                Some(was) if Instant::now() < was.until => return Ok(()),
                Some(was) => was.times + 1,
                None => 1,
            };
            let pause = rewrite_pause(times, self.config.scan);
            if times == FREE_REWRITES + 1 {
                let path = tracked.path.display();
                tracing::warn!(%path, "file keeps being rewritten in place; reading it again less and less often");
                self.stats.note_error(&format!(
                    "file keeps being rewritten in place, so it is read less often: {path}"
                ));
            }
            let until = Instant::now() + pause;
            self.rewritten
                .insert(index.clone(), Rewritten { times, until });
        }
        self.rewrite(stream, "rewritten")
    }

    /// Reads a rewritten or truncated file again from its start. A record being joined is sent
    /// first. An in-place file restarts under its own stream. A fingerprinted file is a new
    /// stream by its new head, so it is let go and the next scan finds it, which reads it once.
    fn rewrite(&mut self, stream: &StreamId, reason: &str) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        shaper(
            &self.config,
            self.stamp,
            &self.stats,
            &self.ctx,
            self.throttle.as_ref(),
            stream,
        )
        .flush(tracked)?;
        let path = tracked.path.display().to_string();
        let lost_after = tracked.consumed;
        let rewrites = tracked.rewrites;
        let old = tracked.last_position();
        let index = tracked.index.clone();
        tracing::warn!(%path, reason, "file was rewritten; reading from the start");
        let gap = self.gap_record(stream, &path, reason, (lost_after, rewrites));
        if self.is_fingerprinted(stream) {
            self.untrack(stream);
            let again = encode_position(&old.clone().refilled());
            let own = index.map(|index| self.stream_of_file(stream, &index));
            // A copy of the file goes on from the old position, under the stream they share, and
            // `clean_removed` drops that stream when there is none.
            if let Some(own) = own.filter(|own| own != stream) {
                self.ctx.cursors.insert(own.clone(), again.clone());
                self.send_cursor(own, None, again)?;
                let old = encode_position(&old);
                self.ctx.cursors.insert(stream.clone(), old.clone());
                return self.send_cursor(stream.clone(), Some(gap), old);
            }
            self.ctx.cursors.insert(stream.clone(), again.clone());
            return self.send_cursor(stream.clone(), Some(gap), again);
        }
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        if restart(tracked, &self.config).is_ok() {
            tracked.rewrites = rewrites.saturating_add(1);
            let cursor = tracked.cursor(tracked.read_at);
            self.send_cursor(stream.clone(), Some(gap), cursor)?;
        }
        Ok(())
    }

    /// Drops the stored cursor of each file the scans have not found for `clean_removed`, or for
    /// [`HIDDEN_KEPT`] times as long while there is a path they can't read, which could hold it.
    fn clean_removed(&mut self) -> Result<(), Closed> {
        let now = Instant::now();
        let hides = !(self.unopened.is_empty() && self.unlisted.is_empty());
        let limit = self.config.clean_removed;
        let limit = limit.saturating_mul(if hides { HIDDEN_KEPT } else { 1 });
        let absent: HashSet<StreamId> = self
            .ctx
            .cursors
            .keys()
            .filter(|s| !self.seen.contains(*s) && !self.tracked.contains_key(*s))
            .cloned()
            .collect();
        self.missing.retain(|s, _| absent.contains(s));
        for stream in absent {
            let since = *self.missing.entry(stream.clone()).or_insert(now);
            if now.duration_since(since) >= limit {
                tracing::info!(%stream, "file gone too long; dropping its position");
                self.ctx.cursors.remove(&stream);
                self.missing.remove(&stream);
                self.send_cursor(stream, None, Cursor::forget())?;
            }
        }
        Ok(())
    }

    /// Reads what a stream has grown by, up to one chunk.
    fn read_stream(&mut self, stream: &StreamId) -> Result<Growth, Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(Growth::Idle);
        };
        if tracked.file.is_lent() {
            return Ok(Growth::Idle);
        }
        let size = tracked.file.metadata().map_or(tracked.read_at, |m| m.len());
        if size < tracked.read_at {
            tracing::warn!(path = %tracked.path.display(), "file was truncated; reading from the start");
            self.rewrite(stream, "truncated")?;
            return Ok(Growth::Grew);
        }
        let paused = size >= PAUSED_REWRITE_BYTES
            && tracked
                .index
                .as_ref()
                .and_then(|index| self.rewritten.get(index))
                .is_some_and(|was| Instant::now() < was.until);
        if paused && matches!(head_check(tracked), Ok(HeadCheck::Rewritten)) {
            if tracked.file.seek(SeekFrom::Start(tracked.read_at)).is_err() {
                self.close(stream)?;
                return Ok(Growth::Idle);
            }
            return Ok(Growth::Grew);
        }
        let mut chunk = match read_chunk(&mut tracked.file, tracked.read_at) {
            Ok(chunk) => chunk,
            Err(_) if tracked.file.is_lent() => return Ok(Growth::Idle),
            Err(e) => {
                let path = tracked.path.display().to_string();
                return self.read_failed(stream, &path, &e);
            }
        };
        if !self.failing.is_empty() {
            self.failing.remove(stream);
        }
        let full = chunk.len() as u64 >= READ_CHUNK;
        let ahead = tracked.read_at + chunk.len() as u64;
        // A chunk of NULs alone is a hole where text follows it, and padding where none does.
        let hole = full
            && unpadded(&chunk).is_empty()
            && text_after(&mut tracked.file, ahead, size).unwrap_or(false);
        let kept = if hole {
            chunk.len()
        } else {
            let past = tracked.read_at.abs_diff(tracked.first);
            before_padding(&chunk, past, tracked.text.unit())
        };
        tracked.padding = if full && kept == 0 {
            size.saturating_sub(tracked.read_at)
        } else {
            (chunk.len() - kept) as u64
        };
        if kept < chunk.len() {
            chunk.truncate(kept);
            let unread = SeekFrom::Start(tracked.read_at + kept as u64);
            if tracked.file.seek(unread).is_err() {
                // The next listing opens the file again at its last whole line.
                self.close(stream)?;
                return Ok(Growth::Idle);
            }
        }
        if chunk.is_empty() {
            return Ok(Growth::Idle);
        }
        if resettle(tracked, &self.config, tracked.read_at + chunk.len() as u64) {
            return Ok(Growth::Grew);
        }
        // A file replaced between the last head check and this read must not be read from the
        // old offset, so what was read is dropped.
        match head_check(tracked) {
            Ok(HeadCheck::Same) => {}
            Ok(HeadCheck::Rewritten) => {
                if tracked.file.seek(SeekFrom::Start(tracked.read_at)).is_err() {
                    self.close(stream)?;
                    return Ok(Growth::Idle);
                }
                self.follow_rewrite(stream)?;
                return Ok(Growth::Grew);
            }
            Err(e) => {
                tracing::debug!(path = %tracked.path.display(), error = %e, "head check failed; reading on");
            }
        }
        // What NULs cut short is most often padded, with nothing after it to go straight on to.
        let more = chunk.len() as u64 >= READ_CHUNK;
        let before = tracked.safe();
        tracked.partial.extend_from_slice(&chunk);
        let read_to = tracked.read_at + chunk.len() as u64;
        tracked.tail_window.take(tracked.read_at, chunk);
        tracked.read_at = read_to;

        let lines = take_lines(tracked, self.config.max_line_bytes);
        if tracked.partial.capacity() > PARTIAL_KEEP {
            tracked.partial.shrink_to(PARTIAL_KEEP);
        }
        tracked.move_mark();
        shaper(
            &self.config,
            self.stamp,
            &self.stats,
            &self.ctx,
            self.throttle.as_ref(),
            stream,
        )
        .lines(tracked, lines, before)?;
        tracked.hold();
        Ok(if more { Growth::Full } else { Growth::Grew })
    }

    /// Reports a file that couldn't be read as it was opened, bar one lent to another program or cut
    /// shorter meanwhile. The next listing opens it again.
    fn unread(
        &mut self,
        stream: &StreamId,
        path: &Path,
        file: &Held,
        e: &io::Error,
    ) -> Result<(), Closed> {
        if file.is_lent() || e.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(());
        }
        let path = path.display().to_string();
        self.read_failed(stream, &path, e).map(drop)
    }

    /// Reports a read that failed, once a cause. After several in a row the file is closed, so
    /// the next listing opens it again at its last whole line.
    fn read_failed(
        &mut self,
        stream: &StreamId,
        path: &str,
        e: &io::Error,
    ) -> Result<Growth, Closed> {
        let failed = self
            .failing
            .entry(stream.clone())
            .or_insert_with(|| (e.kind(), 0));
        let new = failed.1 == 0 || failed.0 != e.kind();
        *failed = (e.kind(), failed.1.saturating_add(1));
        let reopen = failed.1.is_multiple_of(REOPEN_AFTER_ERRORS);
        if new {
            tracing::warn!(%path, error = %e, "read failed; will retry, and warn again only if the cause changes");
            self.stats
                .note_error(&format!("cannot read file: {e}: {path}"));
        }
        if reopen {
            self.close(stream)?;
        }
        Ok(Growth::Idle)
    }

    /// A record saying lines may have been lost from a stream after `offset`, in the filling of
    /// the file that came after `rewrites` others.
    fn gap_record(
        &self,
        stream: &StreamId,
        path: &str,
        reason: &str,
        (offset, rewrites): (u64, u32),
    ) -> Record {
        record::gap_record(
            gap_id(
                record::id_scope(&self.config.host),
                stream,
                reason,
                (offset, rewrites),
            ),
            self.stamp,
            &format!("possible gap in {path}: {reason}"),
            reason,
            serde_json::json!({ "path": path, "lost_after_offset": offset }),
        )
        .tagged(self.config.dataset)
    }

    fn send_cursor(
        &self,
        stream: StreamId,
        record: Option<Record>,
        cursor: Cursor,
    ) -> Result<(), Closed> {
        let envelope = Envelope {
            stream,
            record,
            cursor,
            start_no: self.ctx.start_no,
        };
        self.stats
            .send_blocking(&self.ctx.out, envelope)
            .map_err(|_| Closed)
    }
}

/// Turns the lines read from one stream into records and sends them with their cursors.
struct Shaper<'a> {
    config: &'a FileTailConfig,
    stamp: Interned<record::Stamp>,
    stats: &'a SourceStats,
    out: &'a mpsc::Sender<Envelope>,
    shutdown: &'a CancellationToken,
    throttle: Option<&'a Throttle>,
    start_no: u32,
    stream: &'a StreamId,
}

const fn shaper<'a>(
    config: &'a FileTailConfig,
    stamp: Interned<record::Stamp>,
    stats: &'a SourceStats,
    ctx: &'a SourceCtx,
    throttle: Option<&'a Throttle>,
    stream: &'a StreamId,
) -> Shaper<'a> {
    Shaper {
        config,
        stamp,
        stats,
        out: &ctx.out,
        shutdown: &ctx.shutdown,
        throttle,
        start_no: ctx.start_no,
        stream,
    }
}

impl Shaper<'_> {
    fn send(&self, tracked: &Tracked, record: Option<Record>, offset: u64) -> Result<(), Closed> {
        let envelope = Envelope {
            stream: self.stream.clone(),
            record,
            cursor: tracked.cursor(offset),
            start_no: self.start_no,
        };
        self.stats
            .send_blocking(self.out, envelope)
            .map_err(|_| Closed)
    }

    /// Sends the records `lines` make, then moves the cursor over what made none. `sent` is
    /// where the cursor was before them.
    fn lines(&self, tracked: &mut Tracked, lines: Vec<Line>, before: u64) -> Result<(), Closed> {
        let mut sent = before;
        for line in lines {
            if let Some(end) = self.feed(tracked, line)? {
                sent = sent.max(end);
            }
        }
        self.settle(tracked, sent)
    }

    /// Lines the patterns dropped, and directives, still move the cursor, or a restart
    /// rereads them. It stops at a record or container line being joined.
    fn settle(&self, tracked: &Tracked, sent: u64) -> Result<(), Closed> {
        let safe = tracked.safe();
        if safe > sent {
            self.send(tracked, None, safe)?;
        }
        Ok(())
    }

    /// How the bytes of a line after `feed` are read: a container line is rebuilt as UTF-8.
    const fn line_text(&self, tracked: &Tracked) -> Text {
        if self.config.format.is_container() {
            Text::Utf8
        } else {
            tracked.text
        }
    }

    /// Takes one line off the file. A container line is unwrapped first, and a piece of a
    /// longer line waits for the rest. Returns the offset a record was sent up to.
    fn feed(&self, tracked: &mut Tracked, mut line: Line) -> Result<Option<u64>, Closed> {
        let format = &self.config.format;
        if !format.is_container() {
            return self.feed_line(tracked, line);
        }
        let raw = if tracked.text == Text::Utf8 {
            std::mem::take(&mut line.bytes)
        } else {
            let (text, lossy) = tracked.text.decode_checked(&line.bytes);
            if lossy {
                self.stats.note_undecodable();
            }
            text.into_owned().into_bytes()
        };
        match catch_parse("container", || format.piece(&raw)).and_then(|piece| piece) {
            Ok(piece) => self.feed_piece(tracked, &line, piece),
            Err(reason) => {
                // A run with an unreadable line inside it is not one line: what it holds is
                // sent, so no later piece joins across the gap. The cursor waits for the rest
                // of the chunk, whose lines `consumed` has already passed.
                let mut sent = None;
                for stream in Stream::ALL {
                    sent = self.take_run(tracked, stream)?.max(sent);
                    // This may be the torn end of a line cut at the limit.
                    if let Some(cut) = tracked.cuts[stream.slot()].last_mut() {
                        cut.to.get_or_insert_with(|| line.end.max(line.start + 1));
                    }
                }
                line.bytes = raw;
                line.origin = Some(Origin::Unparsed(reason));
                Ok(self.feed_line(tracked, line)?.max(sent))
            }
        }
    }

    /// Adds one container piece to the run of its stream. The last piece makes the line. A run
    /// that reaches the line limit is sent cut there, and the rest of its line is dropped.
    fn feed_piece(
        &self,
        tracked: &mut Tracked,
        line: &Line,
        piece: Piece,
    ) -> Result<Option<u64>, Closed> {
        let slot = piece.stream.slot();
        if let Some(cut) = tracked.cuts[slot].last_mut()
            && cut.to.is_none()
        {
            // A piece past the line limit ends where it starts, and that's inside the cut line too.
            cut.to = piece.last.then_some(line.end.max(line.start + 1));
            return Ok(None);
        }
        let limit = line_limit(self.config.max_line_bytes, 1);
        let Some(mut run) = tracked.runs[slot].take() else {
            if !piece.last {
                let mut run = Run::begin(line, piece.time, piece.at);
                let cut = run.add(line, &piece.content, limit);
                return self.hold_or_send(tracked, run, piece.stream, cut);
            }
            let Piece {
                time,
                at,
                stream,
                mut content,
                ..
            } = piece;
            let truncated = line.truncated || content.len() > limit;
            content.truncate(Text::Utf8.boundary(&content, limit));
            return self.feed_line(
                tracked,
                Line {
                    start: line.start,
                    end: line.end,
                    bytes: content,
                    truncated,
                    origin: Some(Origin::Parsed { time, at, stream }),
                },
            );
        };
        let cut = run.add(line, &piece.content, limit);
        if piece.last {
            self.feed_line(tracked, run.into_line(piece.stream))
        } else {
            self.hold_or_send(tracked, run, piece.stream, cut)
        }
    }

    /// Keeps a run that has more pieces coming, or sends it at once when a piece was cut at
    /// the limit, because later pieces add nothing.
    fn hold_or_send(
        &self,
        tracked: &mut Tracked,
        run: Run,
        stream: Stream,
        cut: bool,
    ) -> Result<Option<u64>, Closed> {
        if !cut {
            tracked.runs[stream.slot()] = Some(run);
            return Ok(None);
        }
        let first = tracked.safe().min(run.start);
        let cuts = &mut tracked.cuts[stream.slot()];
        cuts.retain(|cut| cut.to.is_none_or(|to| to > first));
        if cuts.len() >= MAX_CUTS {
            cuts.remove(0);
        }
        // The other stream can hold the cursor between two pieces of this line.
        cuts.push(Cut {
            from: run.start + 1,
            to: None,
        });
        self.feed_line(tracked, run.into_line(stream))
    }

    /// Takes one whole line: a record of its own, or a part of the multiline record it joins.
    fn feed_line(&self, tracked: &mut Tracked, line: Line) -> Result<Option<u64>, Closed> {
        let Some(multiline) = &self.config.multiline else {
            if matches!(self.config.format, Format::Csv { .. }) {
                return self.feed_csv_line(tracked, line);
            }
            return self.record(tracked, &line);
        };
        let text = self.line_text(tracked);
        let message = text.decode(&line.bytes);
        let mut sent = if tracked.pending.is_some() && multiline.start.is_match(&message) {
            tracked.holding = Some(line.start);
            let sent = self.take_pending(tracked);
            tracked.holding = None;
            sent?
        } else {
            None
        };
        let limit = line_limit(self.config.max_line_bytes, text.unit());
        match tracked.pending.as_mut() {
            Some(pending) => pending.join(&line, text, limit),
            None => tracked.pending = Some(Pending::begin(line)),
        }
        if tracked
            .pending
            .as_ref()
            .is_some_and(|p| p.lines >= multiline.max_lines)
        {
            sent = self.take_pending(tracked)?.or(sent);
        }
        Ok(sent)
    }

    /// Joins a CSV line whose quoted field holds a newline to the lines after it, until the
    /// quote closes, the record fills or has [`MAX_CSV_LINES`], or no line comes in the wait.
    fn feed_csv_line(&self, tracked: &mut Tracked, line: Line) -> Result<Option<u64>, Closed> {
        let text = self.line_text(tracked);
        let open = |bytes: &[u8]| bytes.contains(&b'"') && format::unclosed(&text.decode(bytes));
        match tracked.pending.as_mut() {
            Some(pending) => {
                let limit = line_limit(self.config.max_line_bytes, text.unit());
                pending.join(&line, text, limit);
            }
            None if open(&line.bytes) => tracked.pending = Some(Pending::begin(line)),
            None => return self.record(tracked, &line),
        }
        let done = tracked
            .pending
            .as_ref()
            .is_some_and(|p| p.full || p.lines >= MAX_CSV_LINES || !open(&p.joined));
        if done {
            return self.take_pending(tracked);
        }
        Ok(None)
    }

    /// Sends the record being joined.
    fn take_pending(&self, tracked: &mut Tracked) -> Result<Option<u64>, Closed> {
        let Some(pending) = tracked.pending.take() else {
            return Ok(None);
        };
        self.record(
            tracked,
            &Line {
                start: pending.start,
                end: pending.end,
                bytes: pending.joined,
                truncated: pending.truncated,
                origin: pending.origin,
            },
        )
    }

    /// Sends the container line made of the pieces of `stream` so far, as the line it is.
    fn take_run(&self, tracked: &mut Tracked, stream: Stream) -> Result<Option<u64>, Closed> {
        let Some(run) = tracked.runs[stream.slot()].take() else {
            return Ok(None);
        };
        self.feed_line(tracked, run.into_line(stream))
    }

    /// Sends the pieces of `stream` as a line and moves the cursor over them.
    fn send_run(&self, tracked: &mut Tracked, stream: Stream) -> Result<(), Closed> {
        let before = tracked.safe();
        let sent = self
            .take_run(tracked, stream)?
            .map_or(before, |end| before.max(end));
        self.settle(tracked, sent)
    }

    /// Sends the record being joined and moves the cursor past it.
    fn send_pending(&self, tracked: &mut Tracked) -> Result<(), Closed> {
        let before = tracked.safe();
        let sent = self
            .take_pending(tracked)?
            .map_or(before, |end| before.max(end));
        self.settle(tracked, sent)
    }

    /// Sends the pieces and the record being joined, and moves the cursor past them.
    fn flush(&self, tracked: &mut Tracked) -> Result<(), Closed> {
        for stream in Stream::ALL {
            self.send_run(tracked, stream)?;
        }
        self.send_pending(tracked)
    }

    /// Sends the pieces and the record being joined whose wait has passed with nothing
    /// joining them.
    fn send_if_due(&self, tracked: &mut Tracked) -> Result<(), Closed> {
        let wait = self.config.max_wait();
        for stream in Stream::ALL {
            let due = tracked.runs[stream.slot()]
                .as_ref()
                .is_some_and(|run| run.last_at.elapsed() >= wait);
            if due {
                self.send_run(tracked, stream)?;
            }
        }
        if tracked
            .pending
            .as_ref()
            .is_some_and(|pending| pending.last_at.elapsed() >= wait)
        {
            self.send_pending(tracked)?;
        }
        Ok(())
    }

    /// The last line of a file that has no newline, sent as a line because none is coming.
    fn send_last_line(&self, tracked: &mut Tracked) -> Result<(), Closed> {
        let unit = tracked.text.unit();
        let whole = tracked.partial.len() / unit * unit;
        if whole == 0 {
            return Ok(());
        }
        let limit = line_limit(self.config.max_line_bytes, unit);
        let start = tracked.consumed;
        let end = start + whole as u64;
        let mut bytes = tracked.partial[..whole].to_vec();
        tracked.text.strip_carriage_return(&mut bytes);
        let truncated = bytes.len() > limit;
        bytes.truncate(tracked.text.boundary(&bytes, limit));
        let before = tracked.safe();
        tracked.consumed = end;
        tracked.partial.clear();
        self.lines(
            tracked,
            vec![Line {
                start,
                end,
                bytes,
                truncated,
                origin: None,
            }],
            before,
        )
    }

    /// Sends the record one finished line or joined record makes, unless it is a header, a
    /// directive, blank or filtered out. Returns the offset it was sent up to, which stops at
    /// the first line or container line still held.
    fn record(&self, tracked: &mut Tracked, line: &Line) -> Result<Option<u64>, Closed> {
        let (mut message, lossy) = self.line_text(tracked).decode_checked(&line.bytes);
        if lossy {
            self.stats.note_undecodable();
        }
        let format = &self.config.format;
        // A NUL run, as a preallocated or crashed log leaves, is padding, not text.
        if message.contains('\0') {
            message.to_mut().retain(|c| c != '\0');
        }
        if format.is_tabular()
            && (message.trim().is_empty()
                || format.takes_state(&message, &mut tracked.names, line.start == tracked.first))
        {
            return Ok(None);
        }
        self.stats.note_read();
        let mut packet = None;
        if let Format::WindowsDnsDebug { date_order } = format {
            match catch_parse("windows-dns-debug", || {
                dns::parse(&message, *date_order, dns::host_offset)
            }) {
                Ok(None) => {
                    self.stats.note_dropped();
                    return Ok(None);
                }
                Ok(parsed) => packet = parsed,
                Err(reason) => packet = Some(Err(reason)),
            }
        }
        // Before the filters, as a line they drop may be the one that names an event's process.
        let facts = self.config.facts.as_ref();
        let facts = facts.filter(|_| matches!(format, Format::Plain));
        let facts = facts.and_then(|facts| {
            let mut told = None;
            for line in message.lines() {
                let now = facts.fields(line);
                told = told.or(now);
            }
            told
        });
        let excluded = self.config.exclude.iter().any(|re| re.is_match(&message));
        let unmatched = !self.config.include.is_empty()
            && !self.config.include.iter().any(|re| re.is_match(&message));
        if excluded || unmatched {
            self.stats.note_dropped();
            return Ok(None);
        }
        let mut event = serde_json::json!({ "message": message, "path": tracked.path_text, "offset": line.start });
        if line.truncated {
            event["truncated"] = Value::Bool(true);
        }
        if format.is_tabular() {
            match catch_parse("tabular", || {
                format.fields(&message, tracked.names.as_ref())
            })
            .and_then(|fields| fields)
            {
                Ok(fields) => event["fields"] = Value::Object(fields),
                Err(reason) => event["parse_error"] = Value::String(reason),
            }
        }
        if let Some(facts) = facts {
            event["fields"] = Value::Object(facts);
        }
        let mut time = None;
        match packet {
            Some(Ok(packet)) => {
                packet.add_to(&mut event);
                match packet.at {
                    Ok(at) => time = Some(at),
                    Err(reason) => event["parse_error"] = Value::String(reason.to_owned()),
                }
            }
            Some(Err(reason)) => event["parse_error"] = Value::String(reason),
            None => {}
        }
        if format.is_container() {
            let mut fields = Map::new();
            match &line.origin {
                Some(Origin::Parsed {
                    time: written,
                    at,
                    stream,
                }) => {
                    time = Some(*at);
                    fields.insert("time".into(), written.as_str().into());
                    fields.insert("stream".into(), stream.name().into());
                }
                Some(Origin::Unparsed(reason)) => {
                    event["parse_error"] = Value::String(reason.clone());
                }
                None => {}
            }
            if let Some(pod) = &tracked.pod {
                fields.extend(pod.clone());
            }
            if !fields.is_empty() {
                event["fields"] = Value::Object(fields);
            }
        }
        let record = Record {
            id: line_id(
                record::id_scope(&self.config.host),
                self.stream,
                (line.start, tracked.rewrites),
                &line.bytes,
            ),
            time,
            collected: OffsetDateTime::now_utc(),
            stamp: self.stamp,
            labels: Interned::default(),
            tags: self.config.dataset.into(),
            sequence: None,
            threat: None,
            event,
        };
        let upto = line.end.min(tracked.safe());
        if let Some(throttle) = self.throttle
            && !throttle.wait(self.shutdown)
        {
            return Err(Closed);
        }
        self.send(tracked, Some(record), upto)?;
        Ok(Some(upto))
    }
}

/// The id of a line's record: the same bytes at the same offset of the same filling of a stream,
/// under the same `scope` (see [`record::id_scope`]), are the same id.
fn line_id(scope: &str, stream: &StreamId, (start, rewrites): (u64, u32), bytes: &[u8]) -> String {
    let start = start.to_le_bytes();
    let parts = [scope.as_bytes(), stream.0.as_bytes(), &start, bytes];
    let filling = rewrites.to_le_bytes();
    derive_id_from(parts.into_iter().chain(filling_part(&filling)))
}

/// The id of a gap record: the same gap in the same filling of a stream is the same id, so a
/// replay does not count it twice.
fn gap_id(scope: &str, stream: &StreamId, reason: &str, (offset, rewrites): (u64, u32)) -> String {
    let offset = offset.to_le_bytes();
    let parts = [
        scope.as_bytes(),
        stream.0.as_bytes(),
        b"gap",
        reason.as_bytes(),
        &offset,
    ];
    let filling = rewrites.to_le_bytes();
    derive_id_from(parts.into_iter().chain(filling_part(&filling)))
}

/// What an id adds for how often the file was rewritten: nothing for the first filling, whose
/// ids stay as they were before rewrites were counted.
fn filling_part(rewrites: &[u8; 4]) -> Option<&[u8]> {
    (*rewrites != [0; 4]).then_some(&rewrites[..])
}

struct Line {
    start: u64,
    end: u64,
    bytes: Vec<u8>,
    truncated: bool,
    /// What a container format made of the line, once it has been unwrapped.
    origin: Option<Origin>,
}

/// The longest line kept, in bytes, on a character boundary.
fn line_limit(max_line_bytes: usize, unit: usize) -> usize {
    (max_line_bytes / unit).max(1) * unit
}

/// Splits complete lines off `tracked.partial` and advances `consumed` past them.
fn take_lines(tracked: &mut Tracked, max_line_bytes: usize) -> Vec<Line> {
    let text = tracked.text;
    let unit = text.unit();
    let limit = line_limit(max_line_bytes, unit);
    let mut lines = Vec::new();
    let mut at = 0;
    while let Some(newline) = text.find_newline(&tracked.partial[at..]) {
        let mut start = tracked.consumed;
        let end = start + (newline + unit) as u64;
        let mut from = at;
        // The hole a writer leaves when its file is truncated under it is no part of the line.
        if newline > limit {
            from += leading_nuls(&tracked.partial[at..at + newline], unit);
            start += (from - at) as u64;
            tracked.keep(at, from);
        }
        let mut bytes = tracked.partial[from..at + newline].to_vec();
        at += newline + unit;
        text.strip_carriage_return(&mut bytes);
        tracked.consumed = end;
        if tracked.skipping {
            tracked.skipping = false;
            continue;
        }
        let truncated = bytes.len() > limit;
        bytes.truncate(text.boundary(&bytes, limit));
        lines.push(Line {
            start,
            end,
            bytes,
            truncated,
            origin: None,
        });
    }
    tracked.partial.drain(..at);
    if tracked.partial.len() > limit && !tracked.skipping {
        let hole = leading_nuls(&tracked.partial, unit);
        tracked.keep(0, hole);
        tracked.partial.drain(..hole);
        tracked.consumed += hole as u64;
    }
    if tracked.partial.len() > limit && !tracked.skipping {
        let start = tracked.consumed;
        let bytes = tracked.partial[..text.boundary(&tracked.partial, limit)].to_vec();
        lines.push(Line {
            start,
            end: start,
            bytes,
            truncated: true,
            origin: None,
        });
        tracked.skipping = true;
    }
    if tracked.skipping {
        // One stray byte in UTF-16, such as an ANSI append, puts every later newline on the
        // other byte. A newline there ends the skip and lines the reads up again.
        if unit == 2
            && let Some(newline) = text.find_newline(tracked.partial.get(1..).unwrap_or_default())
        {
            let past = 1 + newline + unit;
            tracked.keep(0, past);
            tracked.consumed += past as u64;
            tracked.partial.drain(..past);
            tracked.skipping = false;
            lines.extend(take_lines(tracked, max_line_bytes));
            return lines;
        }
        let whole = tracked.partial.len() / unit * unit;
        tracked.consumed += whole as u64;
        tracked.partial.drain(..whole);
    }
    lines
}

/// The NULs `bytes` begins with, in whole characters of `unit` bytes.
fn leading_nuls(bytes: &[u8], unit: usize) -> usize {
    bytes.iter().take_while(|&&b| b == 0).count() / unit * unit
}

/// `bytes` without the NULs it ends with.
fn unpadded(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
    &bytes[..end]
}

/// How much of `head` comes before the NULs it is padded with, less the one a UTF-16 character
/// may end in.
fn text_len(head: &[u8]) -> usize {
    before_padding(head, 0, 2)
}

/// Where the NULs `chunk` ends with begin, on a character of `unit` bytes. `chunk` was read
/// `past` bytes after the first line of the file. The length of `chunk` when it ends with none.
fn before_padding(chunk: &[u8], past: u64, unit: usize) -> usize {
    let text = unpadded(chunk).len();
    let into = usize::try_from(past % unit as u64).unwrap_or(0);
    ((into + text).next_multiple_of(unit) - into).min(chunk.len())
}

/// Whether a file of `size` bytes ends in text, and not only NULs, somewhere past `from`. Text
/// followed by more than a chunk of padding is not looked for.
fn text_after<F: Read + Seek>(file: &mut F, from: u64, size: u64) -> io::Result<bool> {
    for len in [16, READ_CHUNK] {
        let start = size.saturating_sub(len).max(from);
        let span = usize::try_from(size.saturating_sub(start)).map_err(io::Error::other)?;
        if !unpadded(&read_span(file, start, span)?).is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Where the text of a file of `size` bytes ends, before any NULs it is padded with: `first` when
/// it holds only those. A hole can make this too early, and nothing makes it too late.
fn text_end<F: Read + Seek>(file: &mut F, size: u64, first: u64, text: Text) -> io::Result<u64> {
    let mut ends = |from: u64, to: u64| -> io::Result<Option<u64>> {
        let span = usize::try_from(to.saturating_sub(from)).map_err(io::Error::other)?;
        let written = unpadded(&read_span(file, from, span)?).len() as u64;
        Ok((written > 0).then_some(from + written))
    };
    // Most files end in text, so a few bytes settle it.
    let end = if let Some(end) = ends(size.saturating_sub(16).max(first), size)? {
        end
    } else {
        let (mut from, mut to) = (first, size);
        while to.saturating_sub(from) > READ_CHUNK {
            let middle = from.midpoint(to);
            match ends(middle, middle + TEXT_END_STEP)? {
                Some(end) => from = end,
                None => to = middle,
            }
        }
        ends(from, to)?.unwrap_or(from)
    };
    let past = end.saturating_sub(first);
    Ok((first + past.next_multiple_of(text.unit() as u64)).min(size))
}

/// How many bytes [`is_binary`] needs.
const BINARY_HEAD: usize = 10;

/// Whether a file that starts with `head` is compressed or a systemd journal, whose bytes make
/// no lines. No text starts so.
fn is_binary(head: &[u8]) -> bool {
    const MAGIC: &[&[u8]] = &[
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"LPKSHHRH",
    ];
    // bzip2 has its block size, a digit, between two fixed parts.
    MAGIC.iter().any(|magic| head.starts_with(magic))
        || (head.starts_with(b"BZh") && head.get(4..10) == Some(b"1AY&SY"))
}

/// Up to one chunk from `reader`. After an error the reader is put back at `at`, so the bytes
/// read before it are read again and none is skipped.
fn read_chunk<R: Read + Seek>(reader: &mut R, at: u64) -> io::Result<Vec<u8>> {
    let mut chunk = Vec::new();
    match reader.by_ref().take(READ_CHUNK).read_to_end(&mut chunk) {
        Ok(_) => Ok(chunk),
        Err(e) => {
            reader.seek(SeekFrom::Start(at))?;
            Err(e)
        }
    }
}

/// The fixed part of a pattern, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Prefix {
    /// The path with every link on it resolved.
    real: PathBuf,
    /// The links on the path as the pattern writes it.
    links: Vec<PathBuf>,
}

/// Why the fixed part of a pattern does not resolve.
#[derive(Debug, PartialEq, Eq)]
enum Unresolved {
    /// Part of it is not there, or changed while it was read.
    Missing,
    /// This link on it is one that [`Links::Skip`] does not trust.
    Untrusted(PathBuf),
}

/// The most links followed on one path, as the Linux kernel has it.
const MAX_LINKS: usize = 40;

/// `fixed` resolved one step at a time, through links that root or `own`, the agent's account,
/// owns: whoever can create files in a link's folder can point one of their own anywhere. Where
/// `own` is not known only root's links are trusted. Each link is read where it was checked, so
/// one swapped in behind the check is not followed.
#[cfg(unix)]
fn resolve_prefix(fixed: &Path, own: Option<u32>) -> Result<Prefix, Unresolved> {
    use std::os::unix::fs::MetadataExt;
    let missing = |_: io::Error| Unresolved::Missing;
    let steps = |path: &Path| -> Vec<OsString> {
        let steps = path.components().rev();
        steps.map(|c| c.as_os_str().to_os_string()).collect()
    };
    let written = std::path::absolute(readable(fixed)).map_err(missing)?;
    // The steps still to take, the next one last, and how many of them the pattern writes.
    let mut ahead = steps(&written);
    let mut as_written = ahead.len();
    let (mut at, mut real) = (PathBuf::new(), PathBuf::new());
    let mut links = Vec::new();
    let mut followed = 0;
    while let Some(step) = ahead.pop() {
        let from_pattern = ahead.len() < as_written;
        if from_pattern {
            as_written = ahead.len();
            at.push(&step);
        }
        match step.as_encoded_bytes() {
            b"." => continue,
            b".." => {
                real.pop();
                continue;
            }
            _ => real.push(&step),
        }
        let meta = fs::symlink_metadata(&real).map_err(missing)?;
        if !meta.file_type().is_symlink() {
            continue;
        }
        if meta.uid() != 0 && Some(meta.uid()) != own {
            let link = if from_pattern { at } else { real };
            return Err(Unresolved::Untrusted(link));
        }
        let target = fs::read_link(&real).map_err(missing)?;
        let again = fs::symlink_metadata(&real).map_err(missing)?;
        followed += 1;
        if (again.dev(), again.ino(), again.uid()) != (meta.dev(), meta.ino(), meta.uid())
            || followed > MAX_LINKS
        {
            return Err(Unresolved::Missing);
        }
        if from_pattern {
            links.push(at.clone());
        }
        real.pop();
        ahead.extend(steps(&target));
    }
    Ok(Prefix { real, links })
}

/// `fixed` resolved one step at a time, through links and junctions whose owner the installed
/// [`LinkCheck`] trusts. Each step is judged by what was opened there and where Windows says that
/// is, so a folder swapped for a junction in between never leads out.
#[cfg(windows)]
fn resolve_prefix(fixed: &Path, _own: Option<u32>) -> Result<Prefix, Unresolved> {
    let missing = |_: io::Error| Unresolved::Missing;
    let Some(&check) = LINK_CHECK.get() else {
        // Nobody's links can be trusted then.
        if let Some(link) = first_link(fixed) {
            return Err(Unresolved::Untrusted(link));
        }
        let real = fs::canonicalize(readable(fixed)).map_err(missing)?;
        return Ok(Prefix {
            real,
            links: Vec::new(),
        });
    };
    // Windows takes `..`, and the dots and spaces a name ends in, out of a path before it opens it.
    let written = std::path::absolute(readable(fixed)).map_err(missing)?;
    // The steps still to take, the next one last, and how many of them the pattern writes.
    let (mut at, mut ahead) = split_root(&written);
    let mut as_written = ahead.len();
    let (mut real, above) = split_root(&root_place(check, &at)?);
    ahead.extend(above);
    // Windows takes a link such as `..\v2` from the path it was reached by, which has the junctions
    // on it as written: each one here, with how many steps are left once its target is walked.
    let mut reached = real.clone();
    let mut junctions: Vec<(usize, PathBuf)> = Vec::new();
    let mut links = Vec::new();
    let mut followed = 0;
    while let Some(step) = ahead.pop() {
        while let Some((_, junction)) = junctions.pop_if(|(left, _)| ahead.len() < *left) {
            reached = junction;
        }
        let from_pattern = ahead.len() < as_written;
        if from_pattern {
            as_written = ahead.len();
            at.push(&step);
        }
        let next = real.join(&step);
        let untrusted = || {
            let link = if from_pattern { &at } else { &next };
            Unresolved::Untrusted(link.clone())
        };
        match look_at(check, &next, &real, 0) {
            Ok(seen) if seen.is_link => {}
            Ok(seen) => {
                real = seen.place;
                reached.push(&step);
                continue;
            }
            Err(e) if is_closed(&e) => {
                // The folder's own listing says what a closed one is.
                if fs::symlink_metadata(&next).is_ok_and(|meta| meta.is_symlink()) {
                    return Err(untrusted());
                }
                // Folders below it can be open.
                real = (check.long_path)(&next).unwrap_or(next);
                reached.push(&step);
                continue;
            }
            Err(_) => return Err(Unresolved::Missing),
        }
        // The owner and the target are read from the one open link, whatever is at its path by then.
        let link = match look_at(check, &next, &real, READ_CONTROL) {
            Ok(link) if link.is_link => link,
            Err(e) if is_closed(&e) => return Err(untrusted()),
            _ => return Err(Unresolved::Missing),
        };
        if !(check.trusted_owner)(&link.opened).unwrap_or(false) {
            return Err(untrusted());
        }
        let target = (check.target)(&link.opened).map_err(missing)?;
        followed += 1;
        if followed > MAX_LINKS {
            return Err(Unresolved::Missing);
        }
        if from_pattern {
            links.push(at.clone());
        }
        // A file server follows its own junctions, and they hold its paths and not this host's.
        if target.is_junction && share_of(&real).is_some() {
            real = through(check, &next, &link).map_err(missing)?;
            reached.push(&step);
            continue;
        }
        let leads_to = std::path::absolute(reached.join(target.path)).map_err(missing)?;
        let (root, below) = split_root(&leads_to);
        let place = root_place(check, &root)?;
        // A volume with no drive letter is where it's mounted, and so is one whose root is closed.
        if below.is_empty() && (same_path(&place, &next) || is_volume(&place)) {
            real = link.place;
            reached.push(&step);
            continue;
        }
        if target.is_junction {
            junctions.push((ahead.len(), reached.join(&step)));
        }
        ahead.extend(below);
        let (root, above) = split_root(&place);
        ahead.extend(above);
        reached.clone_from(&root);
        real = root;
    }
    Ok(Prefix { real, links })
}

/// The drive or share a path is on, and the steps below it, the first one last.
#[cfg(windows)]
fn split_root(path: &Path) -> (PathBuf, Vec<OsString>) {
    let is_root = |step: &Component<'_>| matches!(step, Component::Prefix(_) | Component::RootDir);
    let root = path.components().take_while(is_root).collect();
    let steps = path.components().skip_while(is_root);
    let mut below: Vec<_> = steps.map(|c| c.as_os_str().to_os_string()).collect();
    below.reverse();
    (root, below)
}

/// Where a drive or share is, as a drive letter can stand for a folder or a share. One closed to
/// the account stays as it's written.
#[cfg(windows)]
fn root_place(check: LinkCheck, root: &Path) -> Result<PathBuf, Unresolved> {
    match open_itself(check, root, 0, FILE_SHARE_READ_WRITE | FILE_SHARE_DELETE) {
        Ok(step) => Ok(step.place),
        Err(e) if is_closed(&e) => Ok(root.to_path_buf()),
        Err(_) => Err(Unresolved::Missing),
    }
}

#[cfg(windows)]
fn is_closed(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
}

/// Whether a path is on a volume named by its id, which Windows does for one it can't look into.
#[cfg(windows)]
fn is_volume(path: &Path) -> bool {
    use std::path::Prefix::Verbatim;

    matches!(path.components().next(), Some(Component::Prefix(p))
        if matches!(p.kind(), Verbatim(name) if name.to_string_lossy().starts_with("Volume{")))
}

/// The server and share a path is on, in lower case.
#[cfg(windows)]
fn share_of(path: &Path) -> Option<OsString> {
    use std::path::Prefix::{UNC, VerbatimUNC};

    match path.components().next()? {
        Component::Prefix(p) if matches!(p.kind(), UNC(..) | VerbatimUNC(..)) => {
            Some(p.as_os_str().to_ascii_lowercase())
        }
        _ => None,
    }
}

/// What one step of a path is, open.
#[cfg(windows)]
struct Step {
    place: PathBuf,
    is_link: bool,
    opened: File,
}

/// The access that reads a file's owner.
#[cfg(windows)]
const READ_CONTROL: u32 = 0x0002_0000;
#[cfg(windows)]
const FILE_SHARE_READ_WRITE: u32 = 0x3;
#[cfg(windows)]
const FILE_SHARE_DELETE: u32 = 0x4;

/// Opens what is at `at`, itself and not what it points to. Unless `share` has
/// `FILE_SHARE_DELETE`, it can't be renamed or deleted until it's dropped.
#[cfg(windows)]
fn open_itself(check: LinkCheck, at: &Path, access: u32, share: u32) -> io::Result<Step> {
    use std::os::windows::fs::OpenOptionsExt;

    // FILE_FLAG_BACKUP_SEMANTICS opens a folder and FILE_FLAG_OPEN_REPARSE_POINT a link itself.
    const ITSELF: u32 = 0x0200_0000 | 0x0020_0000;
    let opened = OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(ITSELF)
        .open(at)?;
    Ok(Step {
        place: (check.final_path)(&opened)?,
        is_link: opened.metadata()?.is_symlink(),
        opened,
    })
}

/// [`open_itself`], and an error when what is at `at` is no longer in `folder` under that name.
#[cfg(windows)]
fn look_at(check: LinkCheck, at: &Path, folder: &Path, access: u32) -> io::Result<Step> {
    let look = || open_itself(check, at, access, FILE_SHARE_READ_WRITE | FILE_SHARE_DELETE);
    let step = look()?;
    let is_in = |its: &Path| same_path(its, folder);
    if step.place.parent().is_some_and(is_in) {
        // A folder renamed once it's open gives its later name.
        if is_named(check, at, &step.place) {
            return Ok(step);
        }
    } else if is_referral(folder, &step.place) {
        // A link to another share swapped in for the folder looks the same, so the folder is held
        // for a second look.
        let above = held(check, folder, 0)?;
        let step = look()?;
        // An empty folder can become a link while it's held.
        let is_folder = !above.is_link && !above.opened.metadata()?.is_symlink();
        if is_folder && same_path(&above.place, folder) && is_referral(folder, &step.place) {
            return Ok(step);
        }
    }
    Err(io::ErrorKind::NotFound.into())
}

/// Whether `place` has the name `at` ends in, or the long one for it.
#[cfg(windows)]
fn is_named(check: LinkCheck, at: &Path, place: &Path) -> bool {
    let is_its = |path: &Path| {
        path.file_name()
            .zip(place.file_name())
            .is_some_and(|(asked, name)| same_name_ignoring_case(asked, name))
    };
    is_its(at) || (check.long_path)(at).is_ok_and(|long| is_its(&long))
}

/// The folder, open so that nobody can rename or delete it. Windows holds one only for an open
/// with a right to its data, and an account that may read a folder need not have both.
#[cfg(windows)]
fn held(check: LinkCheck, folder: &Path, access: u32) -> io::Result<Step> {
    const FILE_LIST_DIRECTORY: u32 = 0x1;
    const FILE_TRAVERSE: u32 = 0x20;
    let open = |right| open_itself(check, folder, access | right, FILE_SHARE_READ_WRITE);
    open(FILE_LIST_DIRECTORY).or_else(|_| open(FILE_TRAVERSE))
}

/// Where the trusted `link` at `at` leads, as Windows says once it's followed. It's held for that,
/// so nobody can swap it.
#[cfg(windows)]
fn through(check: LinkCheck, at: &Path, link: &Step) -> io::Result<PathBuf> {
    let kept = held(check, at, READ_CONTROL)?;
    if !kept.is_link
        || !same_path(&kept.place, &link.place)
        || !(check.trusted_owner)(&kept.opened)?
    {
        return Err(io::ErrorKind::NotFound.into());
    }
    fs::canonicalize(at)
}

/// Whether `place`, a step below `folder`, is on another share, as DFS has folders on other servers
/// than its root.
#[cfg(windows)]
fn is_referral(folder: &Path, place: &Path) -> bool {
    matches!((share_of(folder), share_of(place)), (Some(from), Some(to)) if from != to)
}

/// The first link or junction on `fixed`.
#[cfg(windows)]
fn first_link(fixed: &Path) -> Option<PathBuf> {
    let mut at = PathBuf::new();
    for component in fixed.components() {
        at.push(component);
        // A bare drive such as `C:` names that drive's working folder, not a step of the path.
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        if fs::symlink_metadata(&at).ok()?.file_type().is_symlink() {
            return Some(at);
        }
    }
    None
}

/// Where a link points.
#[derive(Debug, PartialEq, Eq)]
pub struct LinkTarget {
    /// The path as the link holds it. A symbolic link's can be relative to the link's folder.
    pub path: PathBuf,
    /// Whether the link is a junction or a volume mounted in a folder.
    pub is_junction: bool,
}

/// What the file tail needs to know about links on Windows, which this crate can't ask
/// without unsafe code.
#[derive(Debug, Clone, Copy)]
pub struct LinkCheck {
    /// Whether an account the agent trusts owns the open link or junction.
    pub trusted_owner: fn(&File) -> io::Result<bool>,
    /// Where an open link points.
    pub target: fn(&File) -> io::Result<LinkTarget>,
    /// The path Windows gives an open file, with every link and junction on it resolved.
    pub final_path: fn(&File) -> io::Result<PathBuf>,
    /// The path with each short name on it, such as `PROGRA~1`, spelt out.
    pub long_path: fn(&Path) -> io::Result<PathBuf>,
    /// How many hard links an open file has.
    pub hard_links: fn(&File) -> io::Result<u32>,
}

static LINK_CHECK: std::sync::OnceLock<LinkCheck> = std::sync::OnceLock::new();

/// Sets the link check Windows applies, once, at start.
///
/// The Windows binary sets it. Without one, a link on the fixed part of a pattern is not
/// followed, and hard links and the opened path go unchecked.
pub fn set_link_check(check: LinkCheck) {
    let _ = LINK_CHECK.set(check);
}

/// The account the agent runs as: the owner of its `/proc` entry. Linux only.
#[cfg(target_os = "linux")]
fn own_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

#[cfg(not(target_os = "linux"))]
const fn own_uid() -> Option<u32> {
    None
}

/// Opens a regular file for reading. The open never blocks, so a pipe swapped in for the file
/// does not hold the source. With [`Links::Skip`] a symbolic link as the file is refused at
/// the open itself, so is a file with a second hard link, and the open file must be the one the
/// listing named, so a folder swapped for a link in between is caught too. With `owners`, the open
/// file must belong to one of them.
fn open_held(
    path: &Path,
    links: Links,
    expected: &Path,
    owners: Option<&Owners>,
) -> io::Result<Opened> {
    let mut options = OpenOptions::new();
    options.read(true);
    open_flags(&mut options, links);
    // macOS can't name an open file's path, so it opens the resolved path and refuses any link.
    let to_open = if cfg!(target_os = "macos") && links == Links::Skip {
        expected
    } else {
        path
    };
    let file = Held::open(path, links, || options.open(to_open))?;
    match file.with(|file| check_file(file, links, expected, owners)) {
        // Another program has it already, and a lent file can't be read, checked or not.
        Err(_) if file.is_lent() => {}
        checked => checked?,
    }
    let index = native_id(&file, path);
    Ok(Opened { file, index })
}

/// Refuses an open file that [`open_held`] must not read.
fn check_file(
    file: &File,
    links: Links,
    expected: &Path,
    owners: Option<&Owners>,
) -> io::Result<()> {
    let meta = file.metadata()?;
    let file_type = meta.file_type();
    if links == Links::Skip && file_type.is_symlink() {
        return Err(io::Error::other(
            "a symbolic link, and links are not followed",
        ));
    }
    if !file_type.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    if links == Links::Skip && hard_linked(file, &meta)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "more than one hard link, and links are not followed",
        ));
    }
    if links == Links::Skip && !opened_as(file, expected)? {
        return Err(io::Error::other(
            "the open file is not the one listed: a folder on its path was swapped for a link",
        ));
    }
    if let Some(owners) = owners {
        owners.check(&meta)?;
    }
    Ok(())
}

/// The accounts one of which must own a file, by id, with their names for a refusal.
#[derive(Debug)]
#[cfg_attr(
    not(unix),
    expect(dead_code, reason = "accounts are checked on Unix only")
)]
struct Owners {
    names: String,
    ids: Vec<u32>,
}

impl Owners {
    /// An account the host does not have owns nothing, so a file is refused rather than read.
    fn resolve(names: &[String]) -> Self {
        Self {
            names: names.join(", "),
            ids: names.iter().filter_map(|name| account_id(name)).collect(),
        }
    }

    #[cfg(unix)]
    fn check(&self, meta: &fs::Metadata) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if self.ids.contains(&meta.uid()) {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "owned by uid {}, not by {}, the account whose config names it",
                meta.uid(),
                self.names
            ),
        ))
    }

    /// Accounts are named only on Linux.
    #[cfg(not(unix))]
    #[allow(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the same signature as the Unix check, which can fail"
    )]
    const fn check(&self, _meta: &fs::Metadata) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn account_id(name: &str) -> Option<u32> {
    pwd_grp::getpwnam(name)
        .ok()
        .flatten()
        .map(|account| account.uid)
}

#[cfg(not(unix))]
const fn account_id(_name: &str) -> Option<u32> {
    None
}

/// The size of `file` when it is open but its name is gone from disk, so deleting it has freed
/// nothing yet. Unix says so from the link count. Elsewhere the check is whether `path` still
/// resolves, so a file moved out from under the patterns counts as well.
#[cfg(unix)]
fn deleted_len(file: &Held, _path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    (meta.nlink() == 0).then_some(meta.len())
}

#[cfg(not(unix))]
fn deleted_len(file: &Held, path: &Path) -> Option<u64> {
    if !matches!(fs::metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return None;
    }
    file.metadata().ok().map(|meta| meta.len())
}

/// Whether the file has a second name. No owner is trusted: a hard link keeps the owner of the
/// file it names, so a root-owned secret linked into a log folder still reads as root's.
#[cfg(unix)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Windows check, which can fail"
)]
fn hard_linked(_file: &File, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(meta.nlink() > 1)
}

/// Windows counts the links from the open file, through the installed [`LinkCheck`].
#[cfg(not(unix))]
fn hard_linked(file: &File, _meta: &fs::Metadata) -> io::Result<bool> {
    LINK_CHECK
        .get()
        .map_or(Ok(false), |check| Ok((check.hard_links)(file)? > 1))
}

#[cfg(unix)]
fn open_flags(options: &mut OpenOptions, links: Links) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut flags = libc::O_NONBLOCK;
    if links == Links::Skip {
        // macOS refuses a link anywhere on the path, and rejects the two flags together.
        #[cfg(target_os = "macos")]
        let no_links = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        let no_links = libc::O_NOFOLLOW;
        flags |= no_links;
    }
    options.custom_flags(flags);
}

#[cfg(windows)]
fn open_flags(options: &mut OpenOptions, links: Links) {
    use std::os::windows::fs::OpenOptionsExt;
    /// Win32 `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    if links == Links::Skip {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

#[cfg(not(any(unix, windows)))]
const fn open_flags(_options: &mut OpenOptions, _links: Links) {}

/// Whether the kernel's own path for the open file is `expected`.
#[cfg(target_os = "linux")]
fn opened_as(file: &File, expected: &Path) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let real = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    Ok(real == expected)
}

#[cfg(not(unix))]
fn opened_as(file: &File, expected: &Path) -> io::Result<bool> {
    let Some(&check) = LINK_CHECK.get() else {
        return Ok(true);
    };
    Ok(same_path(&(check.final_path)(file)?, expected))
}

/// On macOS the open itself refuses a path with a link on it.
#[cfg(all(unix, not(target_os = "linux")))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Linux check, which can fail"
)]
const fn opened_as(_file: &File, _expected: &Path) -> io::Result<bool> {
    Ok(true)
}

/// Whether two Windows paths name the same file: `\\?\` and drive letter forms match, and
/// letters match in either case, as NTFS does.
#[cfg(not(unix))]
fn same_path(a: &Path, b: &Path) -> bool {
    use std::path::Prefix;

    const fn plain(prefix: Prefix<'_>) -> Prefix<'_> {
        match prefix {
            Prefix::VerbatimDisk(drive) => Prefix::Disk(drive),
            Prefix::VerbatimUNC(server, share) => Prefix::UNC(server, share),
            other => other,
        }
    }

    fn same(a: Component<'_>, b: Component<'_>) -> bool {
        match (a, b) {
            (Component::Prefix(a), Component::Prefix(b)) => {
                match (plain(a.kind()), plain(b.kind())) {
                    (Prefix::Disk(a), Prefix::Disk(b)) => a.eq_ignore_ascii_case(&b),
                    (Prefix::UNC(a, a_share), Prefix::UNC(b, b_share)) => {
                        a.eq_ignore_ascii_case(b) && a_share.eq_ignore_ascii_case(b_share)
                    }
                    (a, b) => a == b,
                }
            }
            (Component::Normal(a), Component::Normal(b)) => same_name_ignoring_case(a, b),
            (a, b) => a == b,
        }
    }

    // Windows ends a drive's own path with a backslash, and a share's without one.
    let [a, b] = [a, b].map(|path| path.components().filter(|c| *c != Component::RootDir));
    a.clone().count() == b.clone().count() && a.zip(b).all(|(a, b)| same(a, b))
}

/// The identity of an open file, as `device-inode`.
#[cfg(unix)]
fn native_id(file: &Held, _path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    Some(format!("{}-{}", meta.dev(), meta.ino()))
}

/// The identity of the file at `path`, read by path and not from the open handle.
#[cfg(not(unix))]
fn native_id(_file: &Held, path: &Path) -> Option<String> {
    path_id(path)
}

/// The identity of the file `path` names now, as `device-inode` or `volume-index`.
fn path_id(path: &Path) -> Option<String> {
    file_id::get_file_id(path).ok().map(format_file_id)
}

/// The first [`FINGERPRINT_BYTES`] of a file, or `None` while it holds fewer that stay as they are.
/// Padding is filled in later, which would give the file another identity. A hole with text after
/// it stays.
fn fingerprint_head(file: &mut Held, encoding: Encoding) -> io::Result<Option<Vec<u8>>> {
    let head = read_head(file, FINGERPRINT_BYTES)?;
    if head.len() < FINGERPRINT_BYTES {
        return Ok(None);
    }
    let (text, _) = Text::settle(encoding, &head);
    let size = file.metadata()?.len();
    let whole = before_padding(&head, 0, text.unit()) == FINGERPRINT_BYTES
        || text_after(file, head.len() as u64, size)?;
    Ok(whole.then_some(head))
}

/// Up to `max` bytes from the start of `file`, leaving its position where it was.
fn read_head<F: Read + Seek>(file: &mut F, max: usize) -> io::Result<Vec<u8>> {
    let position = file.stream_position()?;
    file.seek(SeekFrom::Start(0))?;
    let mut head = Vec::with_capacity(max);
    let read = (&mut *file).take(max as u64).read_to_end(&mut head);
    file.seek(SeekFrom::Start(position))?;
    read?;
    Ok(head)
}

/// How many bytes before `offset` the tail check covers: none at the first line.
fn tail_len(offset: u64, first: u64) -> u64 {
    offset.saturating_sub(first).min(TAIL_BYTES)
}

/// `len` bytes of `file` from `start`, leaving its position where it was.
fn read_span<F: Read + Seek>(file: &mut F, start: u64, len: usize) -> io::Result<Vec<u8>> {
    let position = file.stream_position()?;
    let read = file.seek(SeekFrom::Start(start)).and_then(|_| {
        let mut bytes = vec![0; len];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    });
    file.seek(SeekFrom::Start(position))?;
    read
}

/// The bytes of `file` just before `offset` that its check covers.
fn tail_bytes<F: Read + Seek>(file: &mut F, offset: u64, first: u64) -> io::Result<Vec<u8>> {
    let len = tail_len(offset, first);
    match usize::try_from(len) {
        Ok(taken @ 1..) => read_span(file, offset - len, taken),
        _ => Ok(Vec::new()),
    }
}

/// Whether the bytes of `file` just before `offset` are the ones `check` was taken from.
fn tail_matches<F: Read + Seek>(file: &mut F, offset: u64, check: Head) -> io::Result<bool> {
    let len = u64::from(check.len);
    let Some(start) = offset.checked_sub(len) else {
        return Ok(false);
    };
    if len == 0 {
        return Ok(Head::of(b"") == check);
    }
    let bytes = read_span(file, start, usize::from(check.len))?;
    Ok(Head::of(&bytes) == check)
}

/// Whether `position` was taken in `file`, whose first bytes are `head`: the stored head starts
/// it, and the bytes before the offset are the ones stored. A check the position lacks passes.
fn describes<F: Read + Seek>(
    position: &Position,
    head: &[u8],
    file: &mut F,
    size: u64,
) -> io::Result<bool> {
    if position.head.is_some_and(|was| !was.matches(head)) {
        return Ok(false);
    }
    match position.tail {
        Some(tail) if position.offset <= size => tail_matches(file, position.offset, tail),
        _ => Ok(true),
    }
}

/// The device and inode a native stream is named by, or the volume and file index on Windows.
fn native_parts<'a>(prefix: &str, stream: &'a StreamId) -> Option<(&'a str, &'a str)> {
    let (device, inode) = stream.0.strip_prefix(prefix)?.split_once('-')?;
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    (number(device) && number(inode)).then_some((device, inode))
}

/// What one scan needs to find a file whose device number changed, worked out the first time a
/// file needs it, as most scans track no file.
struct Moved<'a> {
    listed: &'a BTreeMap<PathBuf, PathBuf>,
    /// The native ids the listed paths name.
    named: Option<HashSet<String>>,
    /// The stored native streams of each inode.
    by_inode: Option<HashMap<String, Vec<StreamId>>>,
}

impl<'a> Moved<'a> {
    const fn new(listed: &'a BTreeMap<PathBuf, PathBuf>) -> Self {
        Self {
            listed,
            named: None,
            by_inode: None,
        }
    }

    /// The streams of `cursors` named by `inode`.
    fn stored_of(&mut self, inode: &str, prefix: &str, cursors: &Cursors) -> &[StreamId] {
        self.by_inode
            .get_or_insert_with(|| {
                let mut by_inode: HashMap<String, Vec<StreamId>> = HashMap::new();
                for stream in cursors.keys() {
                    if let Some((_, inode)) = native_parts(prefix, stream) {
                        by_inode
                            .entry(inode.to_owned())
                            .or_default()
                            .push(stream.clone());
                    }
                }
                by_inode
            })
            .get(inode)
            .map_or_default(Vec::as_slice)
    }

    /// Whether a listed path names the file `id`, as `device-inode`.
    fn names(&mut self, id: &str) -> bool {
        let listed = self.listed;
        self.named
            .get_or_insert_with(|| listed.keys().filter_map(|path| path_id(path)).collect())
            .contains(id)
    }
}

/// Whether a file is still the one read so far: its first bytes and those before the last line
/// end taken are what they were.
fn head_check(tracked: &mut Tracked) -> io::Result<HeadCheck> {
    let size = tracked.file.metadata()?.len();
    if size < u64::from(tracked.head.len) {
        return Ok(HeadCheck::Rewritten);
    }
    let head = read_head(&mut tracked.file, FINGERPRINT_BYTES)?;
    if !tracked.head.matches(&head) {
        return Ok(HeadCheck::Rewritten);
    }
    let Mark { at, before } = &tracked.mark;
    if *at <= size && !tail_matches(&mut tracked.file, *at, Head::of(before))? {
        return Ok(HeadCheck::Rewritten);
    }
    tracked.head = Head::of(unpadded(&head));
    Ok(HeadCheck::Same)
}

/// Starts a tracked file over from its first line, its encoding read again and any record or
/// container line being joined dropped.
fn restart(tracked: &mut Tracked, config: &FileTailConfig) -> io::Result<()> {
    let head = read_head(&mut tracked.file, FINGERPRINT_BYTES)?;
    let (text, bom) = Text::settle(config.encoding, &head);
    tracked.file.seek(SeekFrom::Start(bom))?;
    tracked.text = text;
    tracked.head = Head::of(unpadded(&head));
    tracked.settled_len = text_len(&head);
    tracked.read_at = bom;
    tracked.consumed = bom;
    tracked.partial.clear();
    tracked.skipping = false;
    tracked.padding = 0;
    tracked.mark = Mark {
        at: bom,
        before: Vec::new(),
    };
    tracked.first = bom;
    tracked.pending = None;
    tracked.runs = [None, None];
    tracked.cuts = [Vec::new(), Vec::new()];
    tracked.names = config.format.initial_names();
    tracked.held.clear();
    tracked.tail_window = TailWindow::default();
    Ok(())
}

/// A file settled on fewer bytes than a byte order mark may be growing into one, so while
/// nothing has been consumed a read reaching past those bytes settles it again and is dropped.
/// Returns whether the read was dropped.
fn resettle(tracked: &mut Tracked, config: &FileTailConfig, read_to: u64) -> bool {
    if tracked.settled_len >= MAX_BOM
        || tracked.consumed != 0
        || read_to <= tracked.settled_len as u64
    {
        return false;
    }
    // A head that is still a hole settles as it did, and would drop every read.
    let grown = read_head(&mut tracked.file, MAX_BOM)
        .is_ok_and(|head| text_len(&head) > tracked.settled_len);
    if !grown {
        return false;
    }
    match restart(tracked, config) {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!(path = %tracked.path.display(), error = %e, "cannot settle the encoding again; reading on");
            false
        }
    }
}

/// The field names the head of a file holds before `limit`, found by taking its lines as they
/// would have been taken, for a stream resumed past them.
fn scan_names<F: Read + Seek>(
    file: &mut F,
    text: Text,
    format: &Format,
    first: u64,
    limit: u64,
) -> Option<Names> {
    let head = read_head(file, NAMES_SCAN_BYTES).ok()?;
    let mut rest = head.get(usize::try_from(first).ok()?..)?;
    let mut start = first;
    let mut names = None;
    while let Some(newline) = text.find_newline(rest) {
        let end = start + (newline + text.unit()) as u64;
        if end > limit {
            break;
        }
        let mut bytes = rest[..newline].to_vec();
        text.strip_carriage_return(&mut bytes);
        let mut line = text.decode(&bytes).into_owned();
        line.retain(|c| c != '\0');
        format.takes_state(&line, &mut names, start == first);
        rest = &rest[newline + text.unit()..];
        start = end;
    }
    names
}

/// `offset` moved down to a character boundary.
const fn align(offset: u64, bom: u64, text: Text) -> u64 {
    let unit = text.unit() as u64;
    bom + (offset - bom) / unit * unit
}

/// One part of a glob pattern below its fixed prefix.
enum Part {
    Literal(OsString),
    Glob(Pattern),
    /// `**`: any number of folders, none included.
    AnyDepth,
}

/// Windows file systems ignore case in names, so its patterns do too.
const CASE_SENSITIVE: bool = !cfg!(windows);

impl Part {
    fn matches(&self, name: &OsStr) -> bool {
        match self {
            Self::Literal(literal) if CASE_SENSITIVE => literal == name,
            Self::Literal(literal) => same_name_ignoring_case(literal, name),
            Self::Glob(pattern) => pattern.matches_with(
                &name.to_string_lossy(),
                MatchOptions {
                    case_sensitive: CASE_SENSITIVE,
                    ..MatchOptions::new()
                },
            ),
            Self::AnyDepth => false,
        }
    }
}

/// Whether two names are the same with case ignored: ASCII names are compared in place, and
/// only a name with other characters is lowercased.
fn same_name_ignoring_case(a: &OsStr, b: &OsStr) -> bool {
    a.eq_ignore_ascii_case(b)
        || (!(a.is_ascii() && b.is_ascii())
            && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase())
}

/// The name a pattern component spells when it holds no wildcard: a `*`, `?` or `[` in a
/// class of its own (`[[]`, as `Pattern::escape` writes them) is that character. `None` when
/// the component is a wildcard.
pub(crate) fn literal_name(component: &OsStr) -> Option<OsString> {
    let text = component.to_string_lossy();
    let mut decoded = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' | '?' => return None,
            '[' => {
                let mut class = chars.clone();
                match (class.next(), class.next()) {
                    (Some(escaped @ ('*' | '?' | '[' | ']')), Some(']')) => {
                        decoded.push(escaped);
                        chars = class;
                    }
                    _ => return None,
                }
            }
            c => decoded.push(c),
        }
    }
    Some(if decoded == *text {
        component.to_os_string()
    } else {
        OsString::from(decoded)
    })
}

/// A pattern split into its fixed prefix, the part before its first wildcard where links were
/// chosen by whoever wrote the config, and the parts below it.
fn split_pattern(pattern: &str) -> Result<(PathBuf, Vec<Part>), glob::PatternError> {
    let mut fixed = PathBuf::new();
    let mut parts: Vec<Part> = Vec::new();
    for component in Path::new(pattern).components() {
        let literal = match component {
            Component::Normal(name) => literal_name(name),
            other => Some(other.as_os_str().to_os_string()),
        };
        if parts.is_empty()
            && let Some(name) = &literal
        {
            fixed.push(name);
            continue;
        }
        match component {
            Component::Normal(name) => {
                let text = name.to_string_lossy();
                if text == "**" {
                    if !matches!(parts.last(), Some(Part::AnyDepth)) {
                        parts.push(Part::AnyDepth);
                    }
                } else if let Some(name) = literal {
                    parts.push(Part::Literal(name));
                } else {
                    parts.push(Part::Glob(Pattern::new(&text)?));
                }
            }
            Component::CurDir => {}
            other => parts.push(Part::Literal(other.as_os_str().to_os_string())),
        }
    }
    if matches!(parts.last(), Some(Part::AnyDepth)) {
        parts.push(Part::Glob(Pattern::new("*")?));
    }
    Ok((fixed, parts))
}

/// A path that can be handed to the file system: an empty one is the working folder.
fn readable(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Other,
}

fn kind_of(file_type: fs::FileType) -> Kind {
    if file_type.is_file() {
        Kind::File
    } else if file_type.is_dir() {
        Kind::Dir
    } else {
        Kind::Other
    }
}

struct Entry {
    name: OsString,
    kind: Kind,
}

/// The folder being walked, as listed and as the kernel names it.
#[derive(Clone, Copy)]
struct Here<'a> {
    listed: &'a Path,
    real: &'a Path,
}

/// Paths as listed, each with the path it resolves to.
type Paths = BTreeMap<PathBuf, PathBuf>;

/// Expands patterns by listing folders itself, so it decides which links to cross. The glob
/// crate follows every link it meets, and a loop of links stalls it.
struct Walk {
    links: Links,
    max_depth: usize,
    max_entries: usize,
    /// Entries visited for the pattern being expanded.
    entries: usize,
    /// Whether the last pattern expanded was cut at `max_entries`.
    capped: bool,
    /// Paths that exist, or may, and could not be read, with why.
    failed: Vec<(PathBuf, io::Error)>,
    /// Folders already entered, as device and inode, when links are followed.
    visited: HashSet<(u64, u64, usize)>,
    /// Each file found, mapped to the path it is expected to open as.
    found: Paths,
    /// Whether to fill `folders`.
    keep_folders: bool,
    /// Each folder a pattern names files in, whether or not it holds one.
    folders: Paths,
}

impl Walk {
    fn new(links: Links) -> Self {
        Self {
            links,
            max_depth: 0,
            max_entries: MAX_SCAN_ENTRIES,
            entries: 0,
            capped: false,
            failed: Vec::new(),
            visited: HashSet::new(),
            found: Paths::new(),
            keep_folders: false,
            folders: Paths::new(),
        }
    }

    /// Adds the files `parts` match below `fixed`, which resolves to `real`. Each pattern has
    /// the whole entry limit, so a folder filled up under one hides no file of another.
    fn expand(&mut self, fixed: &Path, real: &Path, parts: &[Part]) {
        self.entries = 0;
        self.capped = false;
        if parts.is_empty() {
            if let (Some(folder), Some(real)) = (fixed.parent(), real.parent()) {
                self.note_folder(folder, real);
            }
            if self.stat(fixed) == Some(Kind::File) {
                self.found
                    .entry(fixed.to_path_buf())
                    .or_insert_with(|| real.to_path_buf());
            }
            return;
        }
        self.max_depth = if parts.iter().any(|p| matches!(p, Part::AnyDepth)) {
            MAX_WALK_DEPTH
        } else {
            parts.len()
        };
        self.visited.clear();
        if self.links == Links::Follow {
            self.first_visit(readable(fixed), parts.len());
        }
        self.walk(
            Here {
                listed: fixed,
                real,
            },
            parts,
            0,
        );
    }

    fn walk(&mut self, here: Here<'_>, parts: &[Part], depth: usize) {
        let Some((part, rest)) = parts.split_first() else {
            return;
        };
        if self.capped {
            return;
        }
        match part {
            Part::AnyDepth => {
                let entries = self.list(here.listed);
                if let Some((next, after)) = rest.split_first() {
                    self.visit(here, &entries, next, after, depth);
                }
                if depth < self.max_depth {
                    for entry in entries.iter().filter(|e| e.kind == Kind::Dir) {
                        self.descend(here, entry, parts, depth);
                    }
                }
            }
            Part::Literal(name) => {
                let entries: Vec<Entry> = self.stat_entry(here.listed, name).into_iter().collect();
                self.visit(here, &entries, part, rest, depth);
            }
            Part::Glob(_) => {
                let entries = self.list(here.listed);
                self.visit(here, &entries, part, rest, depth);
            }
        }
    }

    /// Takes the entries `part` matches: files are found when `rest` is empty, folders are
    /// walked on with `rest`.
    fn visit(
        &mut self,
        here: Here<'_>,
        entries: &[Entry],
        part: &Part,
        rest: &[Part],
        depth: usize,
    ) {
        if rest.is_empty() {
            self.note_folder(here.listed, here.real);
        }
        for entry in entries.iter().filter(|e| part.matches(&e.name)) {
            if rest.is_empty() {
                if entry.kind == Kind::File {
                    self.found
                        .entry(here.listed.join(&entry.name))
                        .or_insert_with(|| here.real.join(&entry.name));
                }
            } else if entry.kind == Kind::Dir {
                self.descend(here, entry, rest, depth);
            }
        }
    }

    fn note_folder(&mut self, listed: &Path, real: &Path) {
        if self.keep_folders {
            self.folders
                .entry(listed.to_path_buf())
                .or_insert_with(|| real.to_path_buf());
        }
    }

    fn descend(&mut self, here: Here<'_>, entry: &Entry, parts: &[Part], depth: usize) {
        let listed = here.listed.join(&entry.name);
        if self.links == Links::Follow && !self.first_visit(readable(&listed), parts.len()) {
            return;
        }
        let real = here.real.join(&entry.name);
        self.walk(
            Here {
                listed: &listed,
                real: &real,
            },
            parts,
            depth + 1,
        );
    }

    /// The entries of a folder. A link is a plain entry unless links are followed.
    fn list(&mut self, dir: &Path) -> Vec<Entry> {
        let read = match fs::read_dir(readable(dir)) {
            Ok(read) => read,
            Err(e) => {
                self.fail(dir, e);
                return Vec::new();
            }
        };
        let mut entries = Vec::new();
        for item in read {
            if !self.count() {
                break;
            }
            let item = match item {
                Ok(item) => item,
                Err(e) => {
                    self.fail(dir, e);
                    continue;
                }
            };
            let kind = match item.file_type() {
                Ok(file_type) if file_type.is_symlink() && self.links == Links::Follow => {
                    self.stat(&item.path()).unwrap_or(Kind::Other)
                }
                Ok(file_type) => kind_of(file_type),
                Err(e) => {
                    self.fail(&item.path(), e);
                    continue;
                }
            };
            entries.push(Entry {
                name: item.file_name(),
                kind,
            });
        }
        entries
    }

    /// Keeps why `path` could not be read. One that is not there is only not written yet.
    fn fail(&mut self, path: &Path, e: io::Error) {
        if !matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) {
            self.failed.push((path.to_path_buf(), e));
        }
    }

    fn stat_entry(&mut self, dir: &Path, name: &OsStr) -> Option<Entry> {
        if !self.count() {
            return None;
        }
        let kind = self.stat(&dir.join(name))?;
        Some(Entry {
            name: name.to_os_string(),
            kind,
        })
    }

    /// What a path is, following links only when links are followed.
    fn stat(&mut self, path: &Path) -> Option<Kind> {
        let meta = match self.links {
            Links::Skip => fs::symlink_metadata(readable(path)),
            Links::Follow => fs::metadata(readable(path)),
        };
        meta.map(|m| kind_of(m.file_type()))
            .map_err(|e| self.fail(path, e))
            .ok()
    }

    /// Counts one directory entry against the limit. False once it is spent.
    const fn count(&mut self) -> bool {
        self.entries += 1;
        if self.entries > self.max_entries {
            self.capped = true;
        }
        !self.capped
    }

    /// Whether a folder is entered for the first time in this expansion with `left` parts of the
    /// pattern to match, as `**` can enter one again with more. Where a folder has
    /// no inode to tell it by, only the depth and entry limits stop a loop.
    #[cfg(unix)]
    fn first_visit(&mut self, dir: &Path, left: usize) -> bool {
        use std::os::unix::fs::MetadataExt;
        match fs::metadata(dir) {
            Ok(meta) => self.visited.insert((meta.dev(), meta.ino(), left)),
            Err(e) => {
                self.fail(dir, e);
                false
            }
        }
    }

    #[cfg(not(unix))]
    #[allow(
        clippy::unused_self,
        clippy::missing_const_for_fn,
        clippy::needless_pass_by_ref_mut,
        reason = "the same signature as the Unix check, which records each folder in self"
    )]
    fn first_visit(&mut self, _dir: &Path, _left: usize) -> bool {
        true
    }
}

/// Mount points of network file systems, where file ids are not stable.
struct NetworkMounts(Vec<PathBuf>);

impl NetworkMounts {
    fn covers(&self, path: &Path) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        self.0.iter().any(|mount| path.starts_with(mount))
    }
}

#[cfg(target_os = "linux")]
fn network_mounts() -> NetworkMounts {
    let mounts = fs::read_to_string("/proc/self/mountinfo");
    network_mounts_in(&mounts.unwrap_or_default())
}

/// The network mounts a mountinfo file lists.
#[cfg(target_os = "linux")]
fn network_mounts_in(mountinfo: &str) -> NetworkMounts {
    const NETWORK: &[&str] = &[
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "9p",
        "ceph",
        "glusterfs",
        "sshfs",
    ];
    let mounts: Vec<PathBuf> = mountinfo
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            // A FUSE mount is typed `fuse.<name>`.
            let fs_type = right.split(' ').next()?.trim_prefix("fuse.");
            let mount_point = left.split(' ').nth(4)?;
            NETWORK
                .contains(&fs_type)
                .then(|| PathBuf::from(unescape_mountinfo(mount_point)))
        })
        .collect();
    NetworkMounts(mounts)
}

#[cfg(not(target_os = "linux"))]
const fn network_mounts() -> NetworkMounts {
    NetworkMounts(Vec::new())
}

/// A path as it is, from one where mountinfo writes a space, tab, newline or backslash as a
/// backslash and three octal digits.
#[cfg(target_os = "linux")]
#[must_use]
pub fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).and_then(|digits| {
            std::str::from_utf8(digits)
                .ok()
                .and_then(|d| u8::from_str_radix(d, 8).ok())
        });
        match (bytes[i], octal) {
            (b'\\', Some(byte)) => {
                out.push(byte);
                i += 4;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy_owned(out)
}

fn format_file_id(id: FileId) -> String {
    match id {
        FileId::Inode {
            device_id,
            inode_number,
        } => format!("{device_id}-{inode_number}"),
        FileId::LowRes {
            volume_serial_number,
            file_index,
        } => format!("{volume_serial_number}-{file_index}"),
        FileId::HighRes {
            volume_serial_number,
            file_id,
        } => format!("{volume_serial_number}-{file_id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unopened_file_is_reported_once_a_cause() {
        let mut unopened = HashMap::new();
        let path = Path::new("/var/log/app.log");
        let cases = [
            (io::ErrorKind::PermissionDenied, true),
            (io::ErrorKind::PermissionDenied, false),
            (io::ErrorKind::NotFound, true),
            (io::ErrorKind::NotFound, false),
        ];
        for (kind, new) in cases {
            assert_eq!(note_unopened(&mut unopened, path, kind), new, "{kind:?}");
        }
    }

    const AT: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    #[test]
    fn the_byte_order_mark_picks_the_encoding_and_is_skipped() {
        let cases: &[(Encoding, &[u8], Text, u64)] = &[
            (Encoding::Auto, b"\xEF\xBB\xBFab", Text::Utf8, 3),
            (Encoding::Auto, b"\xFF\xFEa\0", Text::Utf16Le, 2),
            (Encoding::Auto, b"\xFE\xFF\0a", Text::Utf16Be, 2),
            (Encoding::Auto, b"plain", Text::Utf8, 0),
            (Encoding::Auto, b"", Text::Utf8, 0),
            (Encoding::Utf16Le, b"a\0b\0", Text::Utf16Le, 0),
            (Encoding::Utf16Le, b"\xFF\xFEa\0", Text::Utf16Le, 2),
            (Encoding::Utf8, b"\xFF\xFEa\0", Text::Utf8, 0),
            (
                Encoding::Auto,
                b"l\0o\0g\0 \0l\0i\0n\0e\0",
                Text::Utf16Le,
                0,
            ),
            (
                Encoding::Auto,
                b"\0l\0o\0g\0 \0l\0i\0n\0e",
                Text::Utf16Be,
                0,
            ),
            (Encoding::Auto, b"a\0b\0", Text::Utf8, 0),
            (Encoding::Auto, &[0; 16], Text::Utf8, 0),
            (Encoding::Utf8, b"l\0o\0g\0 \0l\0i\0n\0e\0", Text::Utf8, 0),
        ];
        for (encoding, head, text, bom) in cases {
            assert_eq!(
                Text::settle(*encoding, head),
                (*text, *bom),
                "{encoding:?} {head:?}"
            );
        }
    }

    #[test]
    fn a_code_page_decodes_and_says_when_a_byte_did_not() {
        let page = |label| Text::CodePage(Charset::for_label(label).expect(label));
        // (layout, bytes, text, whether a byte didn't decode)
        let cases: &[(Text, &[u8], &str, bool)] = &[
            (
                page("windows-1252"),
                b"caf\xE9 \x80 \x93ok\x94",
                "caf\u{e9} \u{20ac} \u{201c}ok\u{201d}",
                false,
            ),
            (page("windows-1252"), b"\x81", "\u{81}", false),
            (
                page("windows-1251"),
                b"\xCF\xF0\xE8\xE2\xE5\xF2",
                "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}",
                false,
            ),
            (
                page("shift_jis"),
                b"\x83\x65\x83\x58\x83\x67",
                "\u{30c6}\u{30b9}\u{30c8}",
                false,
            ),
            (page("shift_jis"), b"ab\x83", "ab\u{fffd}", true),
            (page("gbk"), b"\xC4\xE3\xBA\xC3", "\u{4f60}\u{597d}", false),
            (page("windows-1252"), b"", "", false),
            (Text::Utf8, b"caf\xC3\xA9", "caf\u{e9}", false),
            (Text::Utf8, b"caf\xE9", "caf\u{fffd}", true),
            (Text::Utf16Le, b"a\0b\0", "ab", false),
            (Text::Utf16Le, b"a\0\0\xD8", "a\u{fffd}", true),
            (Text::Utf16Le, b"a\0b", "a\u{fffd}", true),
        ];
        for (text, bytes, want, lossy) in cases {
            let (got, was_lossy) = text.decode_checked(bytes);
            assert_eq!(
                (got.as_ref(), was_lossy),
                (*want, *lossy),
                "{text:?} {bytes:?}"
            );
        }
        let windows = page("windows-1252");
        assert_eq!(
            Text::settle(
                Encoding::CodePage(Charset::for_label("windows-1252").expect("label")),
                b"\xEF\xBB\xBFa"
            ),
            (windows, 0)
        );
        assert_eq!(windows.find_newline(b"a\x93\nb"), Some(2));
    }

    #[test]
    fn lines_are_cut_on_a_character_and_lose_every_carriage_return_and_a_stray_bom() {
        let le = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        // (layout, bytes, limit, length kept)
        let cuts: &[(Text, Vec<u8>, usize, usize)] = &[
            (Text::Utf8, "a\u{e9}".into(), 2, 1),
            (Text::Utf8, "a\u{20ac}".into(), 3, 1),
            (Text::Utf8, "a\u{1f600}".into(), 4, 1),
            (Text::Utf8, "a\u{e9}".into(), 3, 3),
            (Text::Utf8, "ab".into(), 1, 1),
            (Text::Utf8, b"a\x80\x80\x80\x80\x80".to_vec(), 5, 2),
            (Text::Utf16Le, le("a\u{1f600}"), 4, 2),
            (Text::Utf16Le, le("a\u{1f600}"), 6, 6),
            (Text::Utf16Le, le("ab"), 3, 2),
        ];
        for (text, bytes, limit, kept) in cuts {
            assert_eq!(
                text.boundary(bytes, *limit),
                *kept,
                "{text:?} {bytes:?} {limit}"
            );
        }
        for (raw, wanted) in [("a\r\r", "a"), ("a\r", "a"), ("a\rb", "a\rb")] {
            let mut bytes = raw.as_bytes().to_vec();
            Text::Utf8.strip_carriage_return(&mut bytes);
            assert_eq!(bytes, wanted.as_bytes(), "{raw:?}");
        }
        assert_eq!(
            Text::Utf8.decode("\u{feff}#Fields: a".as_bytes()),
            "#Fields: a"
        );
        assert_eq!(Text::Utf16Le.decode(&le("\u{feff}x")), "x");
        assert_eq!(Text::Utf8.decode("a\u{feff}".as_bytes()), "a\u{feff}");
    }

    #[test]
    fn utf16_newlines_are_found_only_on_character_boundaries() {
        // U+0A00 is 0x00 0x0A in little-endian, so a byte search would split it.
        let le: Vec<u8> = "\u{0a00}x\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(Text::Utf16Le.find_newline(&le), Some(4));
        let be: Vec<u8> = "\u{0a00}x\n"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(Text::Utf16Be.find_newline(&be), Some(4));
        assert_eq!(Text::Utf16Le.find_newline(b"a\0b"), None);
        assert_eq!(Text::Utf16Le.decode(&le[..4]), "\u{0a00}x");
    }

    #[test]
    fn a_whole_file_is_decoded_by_its_byte_order_mark() {
        let bom = |head: &[u8], to: fn(u16) -> [u8; 2]| -> Vec<u8> {
            head.iter()
                .copied()
                .chain("hi".encode_utf16().flat_map(to))
                .collect()
        };
        let cases: [(Vec<u8>, &str); 5] = [
            (bom(&[0xFF, 0xFE], u16::to_le_bytes), "hi"),
            (bom(&[0xFE, 0xFF], u16::to_be_bytes), "hi"),
            (b"\xEF\xBB\xBFhi".to_vec(), "hi"),
            (b"hi".to_vec(), "hi"),
            (b"h\xFFi".to_vec(), "h\u{FFFD}i"),
        ];
        for (bytes, want) in cases {
            assert_eq!(decode_text(&bytes), want, "{bytes:?}");
        }
    }

    #[test]
    fn the_fixed_prefix_stops_at_the_first_wildcard() {
        let cases = [
            ("/var/log/*.log", "/var/log"),
            ("/var/log/**/app?.log", "/var/log"),
            ("/srv/a[bc]/x.log", "/srv"),
            ("/var/log/syslog", "/var/log/syslog"),
            ("*.log", ""),
            // `Pattern::escape` writes a literal `[`, `*`, `?` or `]` as a class of its own.
            ("/srv/logs[[]old]/*.log", "/srv/logs[old]"),
            ("/srv/a[*]b[?]c[]]/x/*.log", "/srv/a*b?c]/x"),
            ("/srv/[[]a/[bc]/x.log", "/srv/[a"),
            ("/srv/a[b]c/x.log", "/srv"),
        ];
        for (pattern, fixed) in cases {
            let (prefix, _) = split_pattern(pattern).unwrap();
            assert_eq!(prefix, PathBuf::from(fixed), "{pattern}");
        }
    }

    #[test]
    fn a_pattern_below_its_prefix_splits_into_parts_and_a_bad_one_is_refused() {
        let (_, parts) = split_pattern("/var/log/**/**/sub/a?.log").unwrap();
        let shape: Vec<&str> = parts
            .iter()
            .map(|p| match p {
                Part::Literal(_) => "literal",
                Part::Glob(_) => "glob",
                Part::AnyDepth => "any",
            })
            .collect();
        assert_eq!(shape, ["any", "literal", "glob"]);
        let (_, parts) = split_pattern("/srv/*/logs[[]old]/x.log").unwrap();
        assert!(
            matches!(&parts[1], Part::Literal(name) if name == "logs[old]"),
            "an escaped name below the prefix is the literal it spells"
        );
        // A trailing `**` also takes the files it holds.
        let (_, parts) = split_pattern("/var/log/**").unwrap();
        assert_eq!(parts.len(), 2);
        assert!(split_pattern("/var/log/[ab").is_err());
        assert!(split_pattern("/var/log/a**b/x.log").is_err());

        // A name in another case matches on Windows alone.
        let (_, parts) = split_pattern("/logs/*/W3SVC1/u_ex*.log").unwrap();
        for (part, same, other) in [
            (&parts[1], "W3SVC1", "w3svc1"),
            (&parts[2], "u_ex261121.log", "U_EX261121.LOG"),
        ] {
            assert!(part.matches(OsStr::new(same)), "{same}");
            assert_eq!(part.matches(OsStr::new(other)), cfg!(windows), "{other}");
        }
    }

    #[test]
    fn names_are_the_same_with_case_ignored_for_ascii_and_beyond() {
        let cases = [
            ("W3SVC1", "w3svc1", true),
            ("W3SVC1", "w3svc2", false),
            ("caf\u{e9}", "CAF\u{c9}", true),
            ("caf\u{e9}", "cafe", false),
            ("", "", true),
        ];
        for (a, b, same) in cases {
            assert_eq!(
                same_name_ignoring_case(OsStr::new(a), OsStr::new(b)),
                same,
                "{a} {b}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_on_the_fixed_prefix_is_trusted_only_when_root_or_the_agent_owns_it() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let untrusted_link = |path: &Path, own: Option<u32>| match resolve_prefix(path, own) {
            Err(Unresolved::Untrusted(link)) => Some(link),
            _ => None,
        };
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        let owner = fs::symlink_metadata(&link).unwrap().uid();
        let below = link.join("sub");
        let missing = dir.path().join("missing");

        let cases: [(&Path, Option<u32>, Option<&Path>); 6] = [
            (&real, Some(owner), None),
            (&below, Some(owner), None),
            (&below, Some(owner + 1), Some(&link)),
            (&below, None, Some(&link)),
            (&link, Some(owner + 1), Some(&link)),
            (&missing, None, None),
        ];
        for (path, own, want) in cases {
            assert_eq!(
                untrusted_link(path, own).as_deref(),
                want,
                "{} as {own:?}",
                path.display()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_a_step_onto_another_share_is_a_referral() {
        let cases = [
            (r"\\?\UNC\corp\dfs", r"\\?\UNC\fs1\logs\web", true),
            (r"\\?\UNC\fs1\logs", r"\\?\UNC\FS1\Logs\other\web", false),
            (r"\\?\UNC\fs1\logs", r"\\?\C:\logs\web", false),
            (r"\\?\C:\logs", r"\\?\UNC\fs1\logs\web", false),
            (r"\\?\C:\logs", r"\\?\D:\other\web", false),
        ];
        for (folder, place, referral) in cases {
            let is = is_referral(Path::new(folder), Path::new(place));
            assert_eq!(is, referral, "{folder} to {place}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_match_across_the_verbatim_prefix_and_letter_case() {
        // (the path Windows gives the open file, the listed path, the same file).
        let cases = [
            (r"\\?\C:\Logs\app.log", r"C:\Logs\app.log", true),
            (r"\\?\C:\Logs\app.log", r"c:\logs\APP.LOG", true),
            (r"\\?\UNC\host\share\a.log", r"\\HOST\Share\a.log", true),
            (r"\\?\C:\Logs\app.log", r"\\?\C:\Logs\app.log", true),
            (r"\\?\C:\Other\app.log", r"C:\Logs\app.log", false),
            (r"\\?\D:\Logs\app.log", r"C:\Logs\app.log", false),
            (r"\\?\C:\Logs\sub\app.log", r"C:\Logs\app.log", false),
            (r"\\?\UNC\other\share\a.log", r"\\host\share\a.log", false),
            (r"\\?\UNC\host\share", r"\\?\UNC\host\share\", true),
            (
                "\\\\?\\C:\\Logs\\CAF\u{c9}.log",
                "C:\\Logs\\caf\u{e9}.log",
                true,
            ),
            ("\\\\?\\C:\\\u{424}\\a.log", "C:\\\u{444}\\a.log", true),
            (
                "\\\\?\\C:\\Logs\\caf\u{e9}.log",
                "C:\\Logs\\cafe.log",
                false,
            ),
        ];
        for (opened, listed, same) in cases {
            assert_eq!(
                same_path(Path::new(opened), Path::new(listed)),
                same,
                "{opened} {listed}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_root_owns_is_trusted_whoever_the_agent_is() {
        // `/proc/self` is a link to the process's own folder, and root made it.
        let found = resolve_prefix(Path::new("/proc/self/fd"), Some(u32::MAX)).unwrap();
        assert_eq!(found.links, [Path::new("/proc/self")]);
        assert_eq!(
            found.real,
            Path::new("/proc")
                .join(std::process::id().to_string())
                .join("fd")
        );
        assert!(own_uid().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_fixed_prefix_resolves_as_the_kernel_resolves_it_and_names_the_links_it_writes() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let own = Some(fs::metadata(&root).unwrap().uid());
        fs::create_dir_all(root.join("v2/logs")).unwrap();
        symlink("v2", root.join("current")).unwrap();
        symlink(root.join("current/logs"), root.join("logs")).unwrap();
        symlink("../v2/./logs", root.join("v2/up")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        // (path, the links it writes)
        let cases = [
            ("v2/logs", vec![]),
            ("current/logs", vec!["current"]),
            ("logs", vec!["logs"]),
            ("current/up", vec!["current", "current/up"]),
            ("current/../v2/logs", vec!["current"]),
        ];
        for (path, links) in cases {
            let path = root.join(path);
            let found = resolve_prefix(&path, own).unwrap();
            assert_eq!(found.real, fs::canonicalize(&path).unwrap(), "{path:?}");
            let links: Vec<PathBuf> = links.iter().map(|link| root.join(link)).collect();
            assert_eq!(found.links, links, "{path:?}");
        }
        for path in ["loop", "v2/none", "v2/none/deeper"] {
            assert_eq!(
                resolve_prefix(&root.join(path), own),
                Err(Unresolved::Missing),
                "{path}"
            );
        }
    }

    #[test]
    fn each_pattern_is_listed_up_to_the_entry_limit_whatever_another_holds() {
        let dir = tempfile::tempdir().unwrap();
        let folder = |name: &str, files: usize| {
            let path = dir.path().join(name);
            fs::create_dir_all(&path).unwrap();
            for i in 0..files {
                fs::write(path.join(format!("{i}.log")), "").unwrap();
            }
            path
        };
        let (full, other) = (folder("full", 5), folder("other", 2));
        let mut walk = Walk::new(Links::Skip);
        walk.max_entries = 3;
        let parts = [Part::Glob(Pattern::new("*.log").unwrap())];
        walk.expand(&full, &full, &parts);
        assert!(walk.capped);
        walk.expand(&other, &other, &parts);
        assert!(!walk.capped);
        let found = walk.found.keys().filter(|path| path.starts_with(&other));
        assert_eq!(found.count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_reached_again_through_a_link_is_listed_once() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let (logs, other) = (dir.path().join("logs"), dir.path().join("other"));
        for folder in [&logs, &other] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("app.log"), "").unwrap();
        }
        for (name, to) in [("a", &logs), ("b", &logs), ("c", &other), ("d", &other)] {
            symlink(to, logs.join(name)).unwrap();
        }
        let mut walk = Walk::new(Links::Follow);
        let pattern = logs.join("**/*.log").display().to_string();
        let (fixed, parts) = split_pattern(&pattern).unwrap();
        walk.expand(&fixed, &fixed, &parts);
        assert_eq!(
            walk.entries, 6,
            "a file and four links, and the other folder's file"
        );
        assert_eq!(walk.found.len(), 2);
    }

    #[test]
    fn a_folder_of_the_same_name_deeper_down_is_walked_with_links_followed_too() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        for folder in ["archive", "archive/sub/archive"] {
            fs::create_dir_all(logs.join(folder)).unwrap();
            fs::write(logs.join(folder).join("app.log"), "").unwrap();
        }
        let pattern = logs.join("**/archive/*.log").display().to_string();
        let (fixed, parts) = split_pattern(&pattern).unwrap();
        for links in [Links::Skip, Links::Follow] {
            let mut walk = Walk::new(links);
            walk.expand(&fixed, &fixed, &parts);
            assert_eq!(walk.found.len(), 2);
        }
    }

    #[test]
    fn a_compressed_file_or_a_journal_is_told_from_text_by_its_first_bytes() {
        for head in [
            &b"\x1f\x8b\x08\0\0"[..],
            b"\xfd7zXZ\0\0",
            b"\x28\xb5\x2f\xfd\x04",
            b"BZh91AY&SY\x01",
            b"LPKSHHRH\0\0",
        ] {
            assert!(is_binary(head), "{head:?}");
        }
        for head in [
            &b""[..],
            b"\x1f\x8b",
            b"BZh9 is a line",
            b"BZh91AY",
            b"LPK 1",
            b"2026-01-01 up",
            b"\xff\xfe2\0",
        ] {
            assert!(!is_binary(head), "{head:?}");
        }
    }

    #[test]
    fn padding_is_the_whole_characters_of_nuls_a_file_ends_with() {
        // (what was read, bytes past the first line, bytes in a character, bytes before it)
        let cases: [(&[u8], u64, usize, usize); 9] = [
            (b"ab\n", 0, 1, 3),
            (b"ab\n\0\0\0", 0, 1, 3),
            (b"a\0b\0", 0, 1, 3),
            (b"\0\0", 7, 1, 0),
            (b"", 0, 2, 0),
            (b"a\0\n\0", 0, 2, 4),
            (b"a\0\n\0\0\0\0\0", 0, 2, 4),
            (b"\0\n\0\0\0\0", 1, 2, 3),
            (b"\0\0\0\0", 4, 2, 0),
        ];
        for (chunk, past, unit, want) in cases {
            assert_eq!(before_padding(chunk, past, unit), want, "{chunk:?} {past}");
        }
        let ends = |bytes: &[u8], first: u64, text: Text| {
            let mut file = io::Cursor::new(bytes.to_vec());
            text_end(&mut file, bytes.len() as u64, first, text).unwrap()
        };
        assert_eq!(ends(b"ab\n", 0, Text::Utf8), 3);
        assert_eq!(ends(b"\xff\xfea\0\n\0", 2, Text::Utf16Le), 6);
        assert_eq!(ends(&[b'\n', 0, 0, 0, 0, 0], 0, Text::Utf16Le), 2);
        let mut padded = b"one\n".to_vec();
        padded.resize(70_000, 0);
        assert_eq!(ends(&padded, 0, Text::Utf8), 4);
        padded.resize(9 << 20, 0);
        assert_eq!(ends(&padded, 0, Text::Utf8), 4, "padding of several reads");
        for size in [40, 9 << 20] {
            assert_eq!(ends(&vec![0; size], 0, Text::Utf8), 0, "only padding");
        }
        let mut written = vec![b'x'; 5 << 20];
        written.resize(9 << 20, 0);
        assert_eq!(ends(&written, 0, Text::Utf8), 5 << 20);
        written[1 << 20..3 << 20].fill(0);
        assert_eq!(ends(&written, 0, Text::Utf8), 5 << 20, "past the hole");
        let mut short = io::Cursor::new(vec![0; 40]);
        assert!(text_end(&mut short, 9 << 20, 0, Text::Utf8).is_err());
    }

    #[test]
    fn a_hole_before_a_line_is_no_part_of_it_and_costs_no_line() {
        let hole = [&[0; 20][..], b"one\ntwo\n"].concat();
        let (_temp, mut tracked) = tracked_with(&hole, Text::Utf8);
        let got: Vec<(u64, Vec<u8>, bool)> = take_lines(&mut tracked, 8)
            .into_iter()
            .map(|line| (line.start, line.bytes, line.truncated))
            .collect();
        assert_eq!(
            got,
            [(20, b"one".to_vec(), false), (24, b"two".to_vec(), false)]
        );

        // The hole is read before the line after it is written.
        let (_temp, mut tracked) = tracked_with(&[0; 20], Text::Utf8);
        assert!(take_lines(&mut tracked, 8).is_empty());
        assert_eq!((tracked.consumed, tracked.skipping), (20, false));
        tracked.partial.extend_from_slice(b"one\n");
        assert_eq!(take_lines(&mut tracked, 8)[0].bytes, b"one");
    }

    #[test]
    fn a_file_rewritten_over_and_over_is_read_again_less_and_less_often() {
        let scan = Duration::from_secs(10);
        let waits: Vec<u64> = (1..=6).map(|n| rewrite_pause(n, scan).as_secs()).collect();
        assert_eq!(waits, [0, 0, 0, 20, 40, 80]);
        assert_eq!(rewrite_pause(u32::MAX, scan), MAX_REWRITE_PAUSE);
    }

    #[test]
    fn a_cursor_round_trips_in_each_form_and_a_damaged_one_does_not_load() {
        let head = Head::of(b"first line\n");
        let tail = Head::of(b"last line\n");
        let mut names = None;
        assert!(Format::W3c.takes_state("#Fields: date time", &mut names, false));
        let stored_len = names.as_ref().unwrap().stored().unwrap().len();
        let none = None::<Names>;
        let shapes = [
            (None, (0, 0), &none, 26),
            (None, (0, 0), &names, 26 + stored_len),
            (Some(tail), (0, 0), &none, 45),
            (Some(tail), (0, 0), &names, 45 + stored_len),
            (Some(tail), (7, 0), &none, 50),
            (Some(tail), (0, 1), &none, 50),
            (Some(tail), (0, 2), &none, 50),
            (Some(tail), (0, 4), &none, 50),
            (Some(tail), (u32::MAX, 7), &names, 50 + stored_len),
        ];
        for (tail, (rewrites, inside), names, len) in shapes {
            let position = Position {
                offset: 42,
                head: Some(head),
                tail,
                rewrites,
                skipping: inside & 1 != 0,
                dropping: [inside & 2 != 0, inside & 4 != 0],
                names: names.clone(),
            };
            let cursor = encode_position(&position);
            assert_eq!(cursor.0.len(), len);
            assert_eq!(decode_position(&cursor), Some(position));
        }
        let alone = Position {
            offset: 7,
            head: None,
            tail: None,
            rewrites: 0,
            skipping: false,
            dropping: [false, false],
            names: None,
        };
        let offset = Cursor(Bytes::copy_from_slice(&7_u64.to_le_bytes()));
        assert_eq!(decode_position(&offset), Some(alone.clone()));
        assert_eq!(encode_position(&alone).0, offset.0);
        let mut marked = encode_position(&Position {
            head: Some(head),
            tail: Some(tail),
            rewrites: 1,
            ..alone
        })
        .0
        .to_vec();
        let odd_state = [&marked[..], b"x"].concat();
        let no_state = marked[..45].to_vec();
        let mut state_unset = marked.clone();
        state_unset[45..].fill(0);
        let mut odd_skipping = marked.clone();
        odd_skipping[49] = 8;
        marked.truncate(40);
        for bad in [
            &b""[..],
            &[1, 2, 3],
            &[0; 9],
            &[0; 10],
            &[0; 27],
            &marked,
            &no_state,
            &odd_state,
            &state_unset,
            &odd_skipping,
        ] {
            assert_eq!(decode_position(&Cursor(Bytes::copy_from_slice(bad))), None);
        }
    }

    #[test]
    fn the_tail_mark_is_no_names_tag_so_names_never_read_as_a_tail() {
        assert!(Names::decode(&[TAIL_MARK]).is_none());
        let mut names = None;
        assert!(Format::W3c.takes_state("#Fields: a", &mut names, false));
        let stored = names.unwrap().stored().unwrap().to_vec();
        assert_ne!(stored[0], TAIL_MARK);
        assert!(FINGERPRINT_BYTES < usize::from(STATE_BIT));
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i * 7 % 251).unwrap())
            .collect()
    }

    #[test]
    fn a_tail_check_covers_the_bytes_before_the_offset_and_leaves_the_file_position() {
        let bytes = pattern(300);
        let mut file = io::Cursor::new(bytes.clone());
        file.set_position(11);
        // (offset, first, the bytes before the offset that the check covers).
        let cases: [(u64, u64, &[u8]); 5] = [
            (200, 0, &bytes[136..200]),
            (64, 0, &bytes[..64]),
            (10, 0, &bytes[..10]),
            (10, 10, b""),
            (0, 0, b""),
        ];
        for (offset, first, covered) in cases {
            let check = Head::of(&tail_bytes(&mut file, offset, first).unwrap());
            assert_eq!(check, Head::of(covered), "offset {offset} first {first}");
            assert!(tail_matches(&mut file, offset, check).unwrap());
            assert_eq!(file.position(), 11, "the position moved");
        }

        let check = Head::of(&tail_bytes(&mut file, 200, 0).unwrap());
        let mut other = bytes.clone();
        other[150] ^= 1;
        assert!(!tail_matches(&mut io::Cursor::new(other), 200, check).unwrap());
        let mut before = bytes.clone();
        before[135] ^= 1;
        assert!(
            tail_matches(&mut io::Cursor::new(before), 200, check).unwrap(),
            "a byte past the 64 is not checked"
        );
        assert!(
            !tail_matches(&mut file, 10, check).unwrap(),
            "offset before the check"
        );
        assert!(tail_matches(&mut io::Cursor::new(bytes[..100].to_vec()), 200, check).is_err());
    }

    #[test]
    fn a_cursor_tail_is_of_the_bytes_read_and_never_of_the_file_again() {
        use std::io::Write as _;
        let bytes = pattern(10_000);
        let (mut temp, mut tracked) = tracked_with(b"", Text::Utf8);
        temp.write_all(&bytes).unwrap();
        for (from, to) in [(4_000, 6_000), (6_000, 9_000)] {
            tracked
                .tail_window
                .take(from as u64, bytes[from..to].to_vec());
            tracked.read_at = to as u64;
        }
        let covered = |offset: usize| Head::of(&bytes[offset.saturating_sub(64)..offset]);
        // Another filling of the same file, written before the cursors are made.
        temp.as_file().set_len(0).unwrap();
        temp.rewind().unwrap();
        temp.write_all(&[b'x'; 10_000]).unwrap();
        assert_eq!(tracked.tail(0), Head::of(b""));
        for offset in [5_998, 5_999, 6_000, 6_001, 6_063, 6_064, 7_500, 9_000] {
            assert_eq!(tracked.tail(offset as u64), covered(offset), "{offset}");
        }
        tracked.runs = [(6_500, 6_600), (6_700, 6_800)].map(|(start, end)| {
            let line = Line {
                start,
                end,
                bytes: Vec::new(),
                truncated: false,
                origin: None,
            };
            Some(Run::begin(&line, String::new(), OffsetDateTime::UNIX_EPOCH))
        });
        tracked.hold();
        assert_eq!(tracked.tail_window.kept.len(), TAIL_KEPT);
        for offset in [6_500, 6_600, 6_700, 6_800, 8_999, 9_000] {
            assert_eq!(tracked.tail(offset as u64), covered(offset), "{offset}");
        }
        // A read shorter than what is kept.
        tracked
            .tail_window
            .take(9_000, bytes[9_000..9_010].to_vec());
        for offset in [9_000, 9_005, 9_010] {
            assert_eq!(tracked.tail(offset as u64), covered(offset), "{offset}");
        }
        tracked.tail_window.trim();
        assert_eq!(tracked.tail(9_010), covered(9_010));

        let cut = |from, to| Cut { from, to };
        tracked.cuts[1] = vec![cut(40, Some(60)), cut(100, None)];
        for (offset, inside) in [
            (39, false),
            (40, true),
            (59, true),
            (60, false),
            (100, true),
        ] {
            let position = tracked.position(offset, Head::of(b""));
            assert_eq!(position.dropping, [false, inside], "{offset}");
        }
    }

    /// What `read_stream` does with a chunk, up to sending its lines.
    fn read(tracked: &mut Tracked, chunk: &[u8]) -> Vec<Line> {
        tracked.partial.extend_from_slice(chunk);
        tracked.tail_window.take(tracked.read_at, chunk.to_vec());
        tracked.read_at += chunk.len() as u64;
        let lines = take_lines(tracked, 100);
        tracked.move_mark();
        lines
    }

    #[test]
    fn a_line_over_several_reads_keeps_the_check_of_where_it_starts() {
        let long = |nuls: usize| [&vec![0; nuls][..], &[b'y'; 150]].concat();
        // UTF-16 text with a stray byte before it puts its newline on the other byte.
        let stray = [&b"z"[..], &b"y\0".repeat(60), b"\n\0"].concat();
        for (text, body) in [
            (Text::Utf8, long(0)),
            (Text::Utf8, long(10)),
            (Text::Utf8, long(90)),
            (Text::Utf8, [&long(10)[..], b"\nmore\n"].concat()),
            (Text::Utf16Le, stray),
        ] {
            let bytes = [&pattern(80).repeat(2)[..], text.newline(), &body].concat();
            let covered = |at: u64| {
                let at = usize::try_from(at).unwrap();
                Head::of(&bytes[at.saturating_sub(64)..at])
            };
            for step in [1, 7, 90, bytes.len()] {
                let (_temp, mut tracked) = tracked_with(b"", text);
                for chunk in bytes.chunks(step) {
                    let from = tracked.mark.at;
                    for line in read(&mut tracked, chunk) {
                        for at in [line.start, line.end] {
                            assert_eq!(tracked.tail(at), covered(at), "{step} {at}");
                        }
                    }
                    for at in [from, tracked.consumed] {
                        assert_eq!(tracked.tail(at), covered(at), "{step} {at}");
                    }
                    tracked.hold();
                }
            }
        }
    }

    #[test]
    fn a_file_settled_empty_settles_again_when_a_read_brings_its_byte_order_mark() {
        use std::io::Write as _;
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let config = crate::config::FileSection::new("t", Vec::new()).to_tail_config(&host, &agent);
        let (mut temp, mut tracked) = tracked_with(b"", Text::Utf8);
        temp.write_all(b"\xFF\xFEh\0\r\0\n\0").unwrap();
        assert!(!resettle(&mut tracked, &config, 0), "a read of nothing");
        assert!(resettle(&mut tracked, &config, 8));
        assert_eq!(
            (tracked.text, tracked.read_at, tracked.settled_len),
            (Text::Utf16Le, 2, 8)
        );
        assert!(!resettle(&mut tracked, &config, 8), "a settled file");
        let (_temp, mut consumed) = tracked_with(b"", Text::Utf8);
        consumed.consumed = 1;
        assert!(
            !resettle(&mut consumed, &config, 8),
            "a file with lines taken"
        );
    }

    #[test]
    fn a_head_matches_a_file_that_grew_and_not_one_that_changed() {
        let head = Head::of(b"abcdef");
        assert!(head.matches(b"abcdef"));
        assert!(head.matches(b"abcdefghi"));
        assert!(!head.matches(b"abcxef"));
        assert!(!head.matches(b"abc"));
        assert!(Head::of(b"").matches(b"anything"));
    }

    #[test]
    fn a_gap_has_one_id_for_one_stream_reason_and_offset() {
        let stream = StreamId("file:logs:1-2".into());
        let other = StreamId("file:logs:1-3".into());
        let id = gap_id("host", &stream, "truncated", (100, 0));
        assert_eq!(id, gap_id("host", &stream, "truncated", (100, 0)));
        for different in [
            gap_id("host", &stream, "rewritten", (100, 0)),
            gap_id("host", &stream, "truncated", (101, 0)),
            gap_id("host", &stream, "truncated", (100, 1)),
            gap_id("host", &other, "truncated", (100, 0)),
        ] {
            assert_ne!(id, different);
        }
    }

    #[test]
    fn a_line_id_follows_the_install_and_what_it_read() {
        let stream = StreamId("file:logs:1-2".into());
        let other = StreamId("file:logs:1-3".into());
        let id = line_id("install-a", &stream, (42, 0), b"same line");
        assert_eq!(
            id,
            line_id("install-a", &stream, (42, 0), b"same line"),
            "a replay keeps the id"
        );
        assert_eq!(
            id,
            derive_id(&[
                b"install-a",
                b"file:logs:1-2",
                &42_u64.to_le_bytes(),
                b"same line"
            ]),
            "a file never rewritten has the ids it had before rewrites were counted"
        );
        let moved = [
            line_id("install-b", &stream, (42, 0), b"same line"),
            line_id("install-a", &other, (42, 0), b"same line"),
            line_id("install-a", &stream, (43, 0), b"same line"),
            line_id("install-a", &stream, (42, 1), b"same line"),
            line_id("install-a", &stream, (42, 0), b"other line"),
        ];
        for other in moved {
            assert_ne!(id, other);
        }
        assert_ne!(
            gap_id("install-a", &stream, "truncated", (100, 0)),
            gap_id("install-b", &stream, "truncated", (100, 0))
        );
    }

    /// Gives five bytes, then fails.
    struct Flaky {
        at: u64,
        reads: u32,
    }

    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads > 1 {
                return Err(io::Error::other("the disk went away"));
            }
            let n = buf.len().min(5);
            buf[..n].fill(b'x');
            self.at += n as u64;
            Ok(n)
        }
    }

    impl Seek for Flaky {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(at) = to else {
                return Err(io::Error::other("only absolute seeks"));
            };
            self.at = at;
            Ok(at)
        }
    }

    #[test]
    fn a_failed_read_leaves_the_reader_where_it_started() {
        let mut reader = Flaky { at: 7, reads: 0 };
        assert!(read_chunk(&mut reader, 7).is_err());
        assert_eq!(reader.at, 7, "bytes read before the error were skipped");
    }

    fn tracked_with(partial: &[u8], text: Text) -> (tempfile::NamedTempFile, Tracked) {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let tracked = Tracked {
            path: temp.path().to_path_buf(),
            real: temp.path().to_path_buf(),
            path_text: String::new(),
            pod: None,
            file: Held::new(temp.reopen().unwrap()),
            text,
            head: Head::of(b""),
            settled_len: 0,
            read_at: partial.len() as u64,
            consumed: 0,
            partial: partial.to_vec(),
            skipping: false,
            grew_at: Instant::now(),
            padding: 0,
            mark: Mark::default(),
            held: Vec::new(),
            rewrites: 0,
            index: None,
            first: 0,
            pending: None,
            runs: [None, None],
            cuts: [Vec::new(), Vec::new()],
            holding: None,
            names: None,
            tail_window: TailWindow::default(),
        };
        (temp, tracked)
    }

    #[test]
    fn lines_are_split_with_their_offsets_and_the_unterminated_tail_is_kept() {
        let (_temp, mut tracked) = tracked_with(b"one\r\ntwo\nthree", Text::Utf8);
        let lines = take_lines(&mut tracked, 1024);
        let got: Vec<(u64, u64, &[u8])> = lines
            .iter()
            .map(|l| (l.start, l.end, l.bytes.as_slice()))
            .collect();
        assert_eq!(got, [(0, 5, &b"one"[..]), (5, 9, &b"two"[..])]);
        assert_eq!(tracked.consumed, 9);
        assert_eq!(tracked.partial, b"three");
    }

    #[test]
    fn a_joined_record_stops_growing_at_the_limit_on_a_character_boundary() {
        let line = |bytes: &[u8]| Line {
            start: 0,
            end: bytes.len() as u64,
            bytes: bytes.to_vec(),
            truncated: false,
            origin: None,
        };
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };

        let mut record = Pending::begin(line(b"abcd"));
        record.join(&line(b"efg"), Text::Utf8, 10);
        assert_eq!(record.joined, b"abcd\nefg");
        assert!(!record.truncated);
        record.join(&line(b"hijklm"), Text::Utf8, 10);
        assert_eq!(record.joined, b"abcd\nefg\nh");
        assert!(record.truncated && record.full);
        record.join(&line(b"zzz"), Text::Utf8, 10);
        assert_eq!((record.joined.len(), record.lines), (10, 4));

        let mut record = Pending::begin(line(&utf16("ab")));
        record.join(&line(&utf16("cd")), Text::Utf16Le, 8);
        assert_eq!(record.joined, utf16("ab\nc"));
        assert!(record.truncated);
    }

    #[test]
    fn pieces_join_with_nothing_between_and_the_cursor_waits_at_the_first_of_any_stream() {
        let piece = |start: u64, end: u64| Line {
            start,
            end,
            bytes: Vec::new(),
            truncated: false,
            origin: None,
        };
        let mut run = Run::begin(&piece(10, 20), "t".to_owned(), AT);
        run.add(&piece(10, 20), b"abcd", 10);
        run.add(&piece(20, 30), b"efg", 10);
        assert_eq!(
            (run.content.as_slice(), run.start, run.end),
            (&b"abcdefg"[..], 10, 30)
        );
        assert!(!run.truncated);
        assert!(run.add(&piece(30, 40), b"hijkl", 10), "the piece was cut");
        assert_eq!(run.content, b"abcdefghij");
        assert!(run.truncated);
        assert!(run.add(&piece(40, 50), b"zzz", 10));
        assert_eq!((run.content.len(), run.end), (10, 50));

        let (_temp, mut tracked) = tracked_with(b"", Text::Utf8);
        tracked.consumed = 100;
        assert_eq!(tracked.safe(), 100);
        tracked.runs[Stream::Stderr.slot()] = Some(Run::begin(&piece(60, 70), "t".to_owned(), AT));
        assert_eq!(tracked.safe(), 60);
        tracked.runs[Stream::Stdout.slot()] = Some(Run::begin(&piece(40, 50), "t".to_owned(), AT));
        tracked.pending = Some(Pending::begin(piece(80, 90)));
        assert_eq!(
            tracked.safe(),
            40,
            "the earliest of the runs and the record"
        );
        tracked.runs[Stream::Stdout.slot()] = None;
        assert_eq!(tracked.safe(), 60);
    }

    #[test]
    fn a_line_past_the_limit_is_cut_once_and_its_rest_skipped() {
        let (_temp, mut tracked) = tracked_with(b"abcdefghij", Text::Utf8);
        let lines = take_lines(&mut tracked, 4);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].bytes, b"abcd");
        assert!(lines[0].truncated);
        assert!(tracked.skipping);
        assert_eq!(tracked.consumed, 10);
        tracked.partial.extend_from_slice(b"klm\nnext\n");
        let lines = take_lines(&mut tracked, 4);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].bytes, b"next");
    }

    #[test]
    fn a_stray_byte_in_utf16_is_skipped_past_and_the_newlines_line_up_again() {
        let le = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut bytes = le("ok\n");
        bytes.push(b'x');
        bytes.extend(le("abcdefgh\nnext\n"));
        let (_temp, mut tracked) = tracked_with(&bytes, Text::Utf16Le);
        let lines = take_lines(&mut tracked, 8);
        let texts: Vec<String> = lines
            .iter()
            .map(|line| Text::Utf16Le.decode(&line.bytes).into_owned())
            .collect();
        assert_eq!(texts.first().map(String::as_str), Some("ok"));
        assert_eq!(texts.last().map(String::as_str), Some("next"), "{texts:?}");
        assert!(!tracked.skipping);
        assert_eq!(tracked.consumed, bytes.len() as u64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn network_mounts_are_known_by_type_whether_or_not_fuse_serves_them() {
        let mounts = network_mounts_in(
            "36 35 98:0 / / rw - ext4 /dev/sda1 rw\n\
             40 36 0:45 / /srv/nfs rw master:1 - nfs4 host:/x rw\n\
             41 36 0:46 / /srv/gluster rw - fuse.glusterfs host:/x rw\n\
             42 36 0:47 / /srv/ssh rw - fuse.sshfs host:/x rw\n\
             43 36 0:48 / /srv/portal rw - fuse.portal portal rw\n",
        );
        for (path, network) in [
            ("/srv/nfs/a.log", true),
            ("/srv/gluster/a.log", true),
            ("/srv/ssh/a.log", true),
            ("/srv/portal/a.log", false),
            ("/var/log/a.log", false),
        ] {
            assert_eq!(mounts.covers(Path::new(path)), network, "{path}");
        }
    }

    /// A tail over `folder`, with what it sends. It polls when the test says so.
    fn tail_over(folder: &Path) -> (Tail, mpsc::Receiver<Envelope>) {
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let pattern = folder.join("*.log").display().to_string();
        let mut section = crate::config::FileSection::new("t", vec![pattern]);
        section.identity = crate::config::IdentitySection::Native;
        section.start = crate::config::StartSection::Oldest;
        let (out, sent) = mpsc::channel(5000);
        let ctx = SourceCtx {
            cursors: Cursors::new(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        let config = Arc::new(section.to_tail_config(&host, &agent));
        (Tail::new(config, "file:t:".into(), ctx), sent)
    }

    #[test]
    fn a_file_caught_up_on_keeps_no_more_than_a_small_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let line = format!("{}\n", "x".repeat(1023));
        fs::write(dir.path().join("a.log"), line.repeat(1500)).unwrap();
        let (mut tail, _sent) = tail_over(dir.path());
        assert!(tail.scan().is_ok());
        assert!(tail.read_all().is_ok_and(|more| more), "a whole chunk");
        let tracked = tail.tracked.values().next().unwrap();
        assert!(
            tracked.partial.capacity() <= PARTIAL_KEEP,
            "{} bytes kept for a line of {}",
            tracked.partial.capacity(),
            tracked.partial.len()
        );
    }

    #[test]
    fn a_read_that_keeps_failing_is_reported_once_a_cause_and_the_file_is_opened_again() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.log"), "one\n").unwrap();
        let (mut tail, _sent) = tail_over(dir.path());
        assert!(tail.scan().is_ok());
        assert!(tail.read_all().is_ok());
        let stream = tail.tracked.keys().next().unwrap().clone();
        let errors = |tail: &Tail| tail.stats.snapshot("t").errors;
        let stale = io::Error::from(io::ErrorKind::StaleNetworkFileHandle);
        for n in 1..REOPEN_AFTER_ERRORS {
            assert!(tail.read_failed(&stream, "a.log", &stale).is_ok());
            assert_eq!(errors(&tail), 1, "after {n} failures");
        }
        let other = io::Error::from(io::ErrorKind::TimedOut);
        assert!(tail.read_failed(&stream, "a.log", &other).is_ok());
        assert_eq!(errors(&tail), 2, "another cause");
        assert!(!tail.tracked.contains_key(&stream), "closed");
        assert!(tail.scan().is_ok());
        assert!(
            tail.tracked
                .get(&stream)
                .is_some_and(|tracked| tracked.consumed == 4),
            "and opened again where it was"
        );
    }

    #[test]
    fn a_file_the_first_listing_could_not_read_starts_at_its_end_and_a_new_one_at_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (
            dir.path().join("old.log"),
            dir.path().join("sub").join("new.log"),
        );
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(&old, "history\n").unwrap();
        let (mut tail, _sent) = tail_over(dir.path());
        let mut config = (*tail.config).clone();
        config.start = Start::Now;
        config.paths = vec![dir.path().join("**/*.log").display().to_string()];
        tail.config = Arc::new(config);
        // A folder in the place of the file can't be opened as one, whatever account runs this.
        let refused = |tail: &mut Tail, path: &Path| {
            tail.unopened
                .insert(path.to_path_buf(), io::ErrorKind::PermissionDenied);
            tail.left_out.insert(path.to_path_buf(), None);
        };
        tail.last_scan = Some(Instant::now());
        tail.listed = Some(Listed {
            since: unix_millis(SystemTime::now()) + 1,
            unread: true,
            patterns: Listed::patterns(&tail.config),
        });
        refused(&mut tail, &old);
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&new, "made since\n").unwrap();
        tail.left_out.insert(dir.path().join("sub"), None);

        assert!(tail.scan().is_ok());
        let at = |path: &Path| {
            let found = tail.tracked.values().find(|t| t.path == path);
            found.map(|tracked| tracked.consumed)
        };
        assert_eq!(at(&old), Some(8), "what it held is history");
        // With no creation time, a file can't be told from one that was there before.
        if fs::metadata(&new).unwrap().created().is_ok() {
            assert_eq!(at(&new), Some(0));
        }
        assert!(tail.left_out.is_empty(), "both have been read");
    }

    /// A second link refuses the file, whatever account runs this.
    #[cfg(unix)]
    #[test]
    fn a_file_refused_at_first_is_read_from_the_size_it_had_then() {
        let padded = |text: &str| format!("{text:\0<23}");
        // (the file at first, once it can be opened and when it is read, and what is sent)
        let cases = [
            (
                "history\n".into(),
                "history\nlive\n".into(),
                "history\nlive\n".into(),
                "live",
            ),
            ("history\n".into(), "new\n".into(), "new\n".into(), "new"),
            (
                padded("history\n"),
                padded("history\n"),
                padded("history\nin it\n"),
                "in it",
            ),
        ];
        for (at_first, opened, at_last, want) in cases {
            let dir = tempfile::tempdir().unwrap();
            let (path, link) = (dir.path().join("a.log"), dir.path().join("link"));
            fs::write(&path, at_first).unwrap();
            fs::hard_link(&path, &link).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let (mut tail, mut sent) = tail_over(dir.path());
            let mut config = (*tail.config).clone();
            config.start = Start::Now;
            tail.config = Arc::new(config);
            assert!(tail.scan().is_ok());
            assert!(tail.tracked.is_empty(), "a second link refuses it");

            fs::write(&path, opened).unwrap();
            fs::remove_file(&link).unwrap();
            assert!(tail.scan().is_ok());
            fs::write(&path, at_last).unwrap();
            assert!(tail.read_all().is_ok());
            let records = std::iter::from_fn(|| sent.try_recv().ok()).filter_map(|e| e.record);
            let read: Vec<Value> = records.map(|r| r.event["message"].clone()).collect();
            assert_eq!(read, [want]);
        }
    }

    #[test]
    fn a_copied_and_emptied_file_goes_on_in_its_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let first = "the first\n".repeat(200);
        fs::write(&path, &first).unwrap();
        let (mut tail, mut sent) = tail_over(dir.path());
        let mut config = (*tail.config).clone();
        config.identity = Identity::Fingerprint;
        tail.config = Arc::new(config);
        let mut read = |tail: &mut Tail| {
            for _ in 0..2 {
                assert!(tail.scan().is_ok());
                assert!(tail.read_all().is_ok());
            }
            let records = std::iter::from_fn(|| sent.try_recv().ok()).filter_map(|e| e.record);
            records
                .filter(|r| r.event.get("gap").is_none())
                .map(|r| r.event["message"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(read(&mut tail).len(), 200);

        fs::write(dir.path().join("b.log"), first + "the last\n").unwrap();
        fs::write(&path, "").unwrap();
        assert_eq!(read(&mut tail), ["the last"], "only what had not been read");
    }

    /// A tail over `folder` by fingerprint, started from `cursors`.
    fn fingerprint_tail(folder: &Path, cursors: &Cursors) -> (Tail, mpsc::Receiver<Envelope>) {
        let (mut tail, sent) = tail_over(folder);
        let mut config = (*tail.config).clone();
        config.identity = Identity::Fingerprint;
        tail.config = Arc::new(config);
        tail.ctx.cursors = cursors.clone();
        (tail, sent)
    }

    /// Scans and reads twice, then does as [`store`] does.
    fn read_twice(
        tail: &mut Tail,
        sent: &mut mpsc::Receiver<Envelope>,
        cursors: &mut Cursors,
    ) -> Vec<String> {
        for _ in 0..2 {
            assert!(tail.scan().is_ok());
            assert!(tail.read_all().is_ok());
        }
        store(sent, cursors)
    }

    /// Stores the cursors sent in `cursors`, and gives the lines sent.
    fn store(sent: &mut mpsc::Receiver<Envelope>, cursors: &mut Cursors) -> Vec<String> {
        let mut lines = Vec::new();
        for envelope in std::iter::from_fn(|| sent.try_recv().ok()) {
            if envelope.cursor.is_forget() {
                cursors.remove(&envelope.stream);
            } else {
                cursors.insert(envelope.stream, envelope.cursor);
            }
            let event = envelope.record.map(|record| record.event);
            let line = event.as_ref().and_then(|event| event["message"].as_str());
            if let Some(line) = line.filter(|line| line.starts_with("the ")) {
                lines.push(line.to_owned());
            }
        }
        lines
    }

    #[test]
    fn a_refilled_file_is_read_whole_after_a_restart() {
        let filled = "the first\n".repeat(200);
        for is_opened_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.log");
            fs::write(&path, &filled).unwrap();
            let mut cursors = Cursors::new();
            let (mut tail, mut sent) = fingerprint_tail(dir.path(), &cursors);
            assert_eq!(read_twice(&mut tail, &mut sent, &mut cursors).len(), 200);

            fs::write(&path, "").unwrap();
            assert_eq!(read_twice(&mut tail, &mut sent, &mut cursors).len(), 0);
            fs::write(&path, &filled).unwrap();
            if is_opened_first {
                assert!(tail.scan().is_ok());
                assert_eq!(tail.tracked.len(), 1);
                assert_eq!(store(&mut sent, &mut cursors).len(), 0);
            }
            drop(tail);
            for want in [200, 0] {
                let (mut tail, mut sent) = fingerprint_tail(dir.path(), &cursors);
                let read = read_twice(&mut tail, &mut sent, &mut cursors);
                assert_eq!(read.len(), want, "opened first: {is_opened_first}");
            }
        }
    }

    #[test]
    fn only_a_true_copy_goes_on_from_a_file_emptied_after_a_restart() {
        let first = "the first\n".repeat(200);
        let copy = first.clone() + "the last\n";
        let other = "the first\n".repeat(110) + &"the other\n".repeat(200);
        for (holds, want) in [(copy, 1), (other, 310)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.log");
            fs::write(&path, &first).unwrap();
            let mut cursors = Cursors::new();
            for want in [200, 0] {
                let (mut tail, mut sent) = fingerprint_tail(dir.path(), &cursors);
                let read = read_twice(&mut tail, &mut sent, &mut cursors);
                assert_eq!(read.len(), want);
                if want == 0 {
                    fs::write(&path, "").unwrap();
                    assert_eq!(read_twice(&mut tail, &mut sent, &mut cursors).len(), 0);
                }
            }

            fs::write(dir.path().join("b.log"), holds).unwrap();
            let (mut tail, mut sent) = fingerprint_tail(dir.path(), &cursors);
            let read = read_twice(&mut tail, &mut sent, &mut cursors);
            assert_eq!(read.len(), want);
        }
    }

    #[test]
    fn a_file_refilled_to_the_same_length_is_read_before_it_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        fs::write(&path, "the first\n").unwrap();
        let (mut tail, mut sent) = tail_over(dir.path());
        let mut cursors = Cursors::new();
        assert!(tail.scan().is_ok());
        assert!(tail.read_all().is_ok());
        assert_eq!(store(&mut sent, &mut cursors), ["the first"]);

        fs::write(&path, "the other\n").unwrap();
        let close_after = Duration::from_secs(5);
        let mut config = (*tail.config).clone();
        config.poll = Duration::from_millis(50);
        config.close_after_idle_polls = 100;
        tail.config = Arc::new(config);
        for tracked in tail.tracked.values_mut() {
            tracked.grew_at = tracked.grew_at.checked_sub(close_after).unwrap();
        }
        // No listing: the look before the file is closed is the one to see it.
        for _ in 0..2 {
            assert!(tail.read_all().is_ok());
        }
        assert_eq!(store(&mut sent, &mut cursors), ["the other"]);
    }

    #[test]
    fn what_the_first_listing_could_not_read_is_left_out_until_it_can_be() {
        let dir = tempfile::tempdir().unwrap();
        let (mut tail, _sent) = tail_over(dir.path());
        let mut config = (*tail.config).clone();
        config.start = Start::Now;
        tail.config = Arc::new(config);
        let path = |name: &str| dir.path().join(name);
        // (the listing's unlisted folders, its unopened files, what stays left out)
        let listings = [
            (&["sub"][..], &["a.log"][..], &["sub", "a.log"][..]),
            // The folder lists at last, and a file in it still doesn't open.
            (
                &[],
                &["a.log", "sub/b.log", "new.log"],
                &["a.log", "sub/b.log"],
            ),
            // A folder that listed before was read then, so it isn't left out itself.
            (&["sub"], &[], &["sub/b.log"]),
            (&[], &["sub/b.log"], &["sub/b.log"]),
            (&[], &["later.log"], &[]),
        ];
        for (n, (unlisted, unopened, want)) in listings.into_iter().enumerate() {
            let denied = |names: &[&str]| {
                let paths = names.iter().map(|name| path(name));
                paths
                    .map(|p| (p, io::ErrorKind::PermissionDenied))
                    .collect()
            };
            tail.unlisted = denied(unlisted);
            tail.unopened = denied(unopened);
            tail.keep_left_out(n == 0);
            let want: HashSet<PathBuf> = want.iter().map(|name| path(name)).collect();
            let left_out: HashSet<PathBuf> = tail.left_out.keys().cloned().collect();
            assert_eq!(left_out, want, "listing {n}");
        }
    }

    #[test]
    fn a_fingerprinted_file_that_holds_its_earlier_lines_again_is_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let (mut tail, mut sent) = tail_over(dir.path());
        let mut config = (*tail.config).clone();
        config.identity = Identity::Fingerprint;
        tail.config = Arc::new(config);
        for filled in ["the first", "the other", "the first"] {
            fs::write(&path, format!("{filled}\n").repeat(200)).unwrap();
            for _ in 0..2 {
                assert!(tail.scan().is_ok());
                assert!(tail.read_all().is_ok());
            }
            let records = std::iter::from_fn(|| sent.try_recv().ok()).filter_map(|e| e.record);
            let read = records.filter(|r| r.event["message"] == filled);
            assert_eq!(read.count(), 200, "{filled}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_reached_is_not_let_go_and_one_another_replaced_is() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.log"), "one\nhalf a li").unwrap();
        let (mut tail, _sent) = tail_over(dir.path());
        assert!(tail.scan().is_ok());
        assert!(tail.read_all().is_ok());
        let stream = tail.tracked.keys().next().unwrap().clone();

        let mut seen = HashSet::new();
        tail.keep_hidden(&mut seen);
        assert!(seen.is_empty(), "every folder was listed");
        tail.unlisted
            .insert(dir.path().to_path_buf(), io::ErrorKind::PermissionDenied);
        tail.keep_hidden(&mut seen);
        assert_eq!(seen, HashSet::from([stream.clone()]));

        tail.unlisted.clear();
        let path = dir.path().join("a.log");
        tail.unopened
            .insert(path.clone(), io::ErrorKind::PermissionDenied);
        for (replaced, kept) in [(false, true), (true, false)] {
            if replaced {
                fs::rename(&path, dir.path().join("a.log.1")).unwrap();
                fs::write(&path, "").unwrap();
            }
            let mut seen = HashSet::new();
            tail.keep_hidden(&mut seen);
            assert_eq!(seen.contains(&stream), kept, "replaced: {replaced}");
        }
    }

    #[test]
    fn the_old_stream_of_a_rewritten_fingerprinted_file_is_dropped_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let fill = |with: &str| fs::write(&path, format!("{with}\n").repeat(200)).unwrap();
        fill("the first");
        let (mut tail, mut sent) = tail_over(dir.path());
        let mut config = (*tail.config).clone();
        config.identity = Identity::Fingerprint;
        config.clean_removed = Duration::ZERO;
        tail.config = Arc::new(config);
        let mut drain = || std::iter::from_fn(|| sent.try_recv().ok()).collect::<Vec<_>>();
        assert!(tail.scan().is_ok());
        let old = tail.tracked.keys().next().unwrap().clone();
        assert!(tail.read_all().is_ok());
        drain();

        fill("the other");
        assert!(tail.scan().is_ok());
        assert!(tail.tracked.keys().all(|stream| *stream != old));
        let forgotten = drain()
            .iter()
            .any(|sent| sent.stream == old && sent.cursor.is_forget());
        assert!(forgotten, "its position is dropped without a restart");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(unescape_mountinfo(r"/mnt/my\040share"), "/mnt/my share");
        assert_eq!(unescape_mountinfo(r"/mnt/a\134b"), r"/mnt/a\b");
        assert_eq!(unescape_mountinfo(r"/mnt/odd\04"), r"/mnt/odd\04");
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_in_place_of_a_file_is_refused_and_does_not_block_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = fs::canonicalize(dir.path()).unwrap().join("app.log");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());

        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo;
        std::thread::spawn(move || {
            let _ = tx.send(open_held(&path, Links::Skip, &path, None).is_err());
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the open of a pipe blocked or succeeded"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_folder_swapped_for_a_link_after_the_listing_is_not_opened() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let outside = dir.path().join("outside");
        fs::create_dir_all(logs.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(logs.join("sub").join("app.log"), "inside\n").unwrap();
        fs::write(outside.join("app.log"), "outside\n").unwrap();

        let path = logs.join("sub").join("app.log");
        let expected = fs::canonicalize(&logs).unwrap().join("sub").join("app.log");
        assert!(open_held(&path, Links::Skip, &expected, None).is_ok());

        fs::remove_dir_all(logs.join("sub")).unwrap();
        symlink(&outside, logs.join("sub")).unwrap();
        assert!(open_held(&path, Links::Skip, &expected, None).is_err());
        assert!(
            open_held(&path, Links::Follow, &expected, None).is_ok(),
            "followed links are the config's choice"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_with_a_second_hard_link_is_refused_unless_links_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        let folder = fs::canonicalize(dir.path()).unwrap();
        let path = folder.join("app.log");
        let other = folder.join("other.log");
        fs::write(&path, "line\n").unwrap();
        assert!(open_held(&path, Links::Skip, &path, None).is_ok());

        fs::hard_link(&path, &other).unwrap();
        for name in [&path, &other] {
            let refused = open_held(name, Links::Skip, name, None).err().unwrap();
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        }
        assert!(
            open_held(&path, Links::Follow, &path, None).is_ok(),
            "followed links are the config's choice"
        );

        fs::remove_file(&other).unwrap();
        assert!(open_held(&path, Links::Skip, &path, None).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_is_opened_only_when_one_of_the_owners_given_owns_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(dir.path()).unwrap().join("app.log");
        fs::write(&path, "line\n").unwrap();
        let id = std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap();
        let me = String::from_utf8(id.stdout).unwrap().trim().to_owned();
        let other = if me == "root" { "nobody" } else { "root" }.to_owned();
        // (owners, opens): an account the host lacks owns nothing.
        let cases = [
            (None, true),
            (Some(vec![me.clone()]), true),
            (Some(vec![other.clone(), me]), true),
            (Some(vec![other]), false),
            (Some(vec!["no-such-account-hyperi".to_owned()]), false),
        ];
        for (names, opens) in cases {
            let owners = names.as_deref().map(Owners::resolve);
            match open_held(&path, Links::Skip, &path, owners.as_ref()) {
                Ok(_) => assert!(opens, "{names:?} opened"),
                Err(refused) => {
                    assert!(!opens, "{names:?}: {refused}");
                    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
                }
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    impl kani::Arbitrary for Head {
        fn any() -> Self {
            Self {
                len: kani::any(),
                hash: kani::any(),
            }
        }
    }

    /// Stands in for [`Names::decode`], which a cursor with no names never reaches.
    #[allow(
        dead_code,
        reason = "a compile-only build of the proofs swaps no stub in"
    )]
    fn never_names(_: &[u8]) -> Option<Names> {
        unreachable!("no byte of this cursor is a name's")
    }

    /// Stands in for [`Names::decode`], which `fuzz_targets/position.rs` covers.
    #[allow(
        dead_code,
        reason = "a compile-only build of the proofs swaps no stub in"
    )]
    fn no_names(_: &[u8]) -> Option<Names> {
        None
    }

    /// Stands in for [`encode_position`], which the proofs of each layout run.
    #[allow(
        dead_code,
        reason = "a compile-only build of the proofs swaps no stub in"
    )]
    fn no_bytes(_: &Position) -> Cursor {
        Cursor(Bytes::new())
    }

    /// Whether every position of one layout, with no field names, decodes to what was encoded.
    /// Give `skipping` and `dropping` as plain values: left open, so is the length, and CI never
    /// finishes the proof.
    fn round_trip(tail: Option<Head>, rewrites: u32, skipping: bool, dropping: [bool; 2]) {
        let head: Head = kani::any();
        // A head is `FINGERPRINT_BYTES` at most, so its length never has the bit.
        kani::assume(head.len & STATE_BIT == 0);
        let position = Position {
            offset: kani::any(),
            head: Some(head),
            tail,
            rewrites,
            skipping,
            dropping,
            names: None,
        };
        kani::cover!(true);
        assert!(decode_position(&encode_position(&position)) == Some(position));
    }

    /// The layout written before heads were stored.
    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn an_offset_alone_decodes_to_what_was_encoded_with_names_stubbed() {
        let position = Position {
            offset: kani::any(),
            head: None,
            tail: None,
            rewrites: 0,
            skipping: false,
            dropping: [false, false],
            names: None,
        };
        assert!(decode_position(&encode_position(&position)) == Some(position));
    }

    /// The layout written before tail checks were stored.
    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn a_position_with_its_head_alone_decodes_to_what_was_encoded_with_names_stubbed() {
        round_trip(None, 0, false, [false, false]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn a_position_with_a_tail_decodes_to_what_was_encoded_with_names_stubbed() {
        round_trip(Some(kani::any()), 0, false, [false, false]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn a_position_inside_a_long_line_decodes_to_what_was_encoded_with_names_stubbed() {
        round_trip(Some(kani::any()), kani::any(), true, [false, false]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn a_position_inside_a_cut_stdout_line_decodes_to_what_was_encoded_with_names_stubbed() {
        round_trip(Some(kani::any()), kani::any(), false, [true, false]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    #[kani::stub(Names::decode, never_names)]
    fn a_position_inside_a_cut_stderr_line_decodes_to_what_was_encoded_with_names_stubbed() {
        round_trip(Some(kani::any()), kani::any(), false, [false, true]);
    }

    #[kani::proof]
    #[kani::unwind(54)]
    #[kani::stub(Names::decode, no_names)]
    #[kani::stub(encode_position, no_bytes)]
    fn decode_position_never_panics_up_to_52_bytes_with_names_and_encoder_stubbed() {
        let bytes: [u8; 52] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = decode_position(&Cursor(Bytes::copy_from_slice(&bytes[..len])));
        kani::cover!(len == bytes.len());
    }

    #[kani::proof]
    #[kani::unwind(26)]
    fn a_listing_decodes_to_what_was_encoded() {
        let listed = Listed {
            since: kani::any(),
            unread: kani::any(),
            patterns: kani::any(),
        };
        assert!(Listed::decode(&listed.encode()) == Some(listed));
    }
}
