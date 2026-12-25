// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/fuzz.rs
// Purpose:   Fuzzing entry points for the file tail's parsers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Entry points that feed bytes to the file tail's parsers and assert what each promises.
//! The cargo-fuzz targets in `fuzz/` and the seed replay test call these, so both check the
//! same things. A byte or two at the front of the input picks the parser's settings.

use std::cell::RefCell;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Instant;

use bytes::Bytes;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use super::container::{parse_cri, parse_docker, pod_fields};
use super::dns::{self, DateOrder, MAX_LABEL_BYTES, MAX_NAME_BYTES};
use super::format::{Format, MAX_NAMES_BYTES, Names, split_csv};
use super::held::Held;
use super::{
    Encoding, Head, Text, Tracked, align, decode_position, encode_position, line_limit, take_lines,
};
use crate::cursor::Cursor;

/// A Windows DNS debug log line. The first byte picks the date order and the second the host's
/// UTC offset in quarter hours from -12:00 to +14:00, so `0X` is month first at +10:00.
pub fn dns(data: &[u8]) {
    let [order, offset, line @ ..] = data else {
        return;
    };
    let order = match order % 3 {
        0 => DateOrder::Mdy,
        1 => DateOrder::Dmy,
        _ => DateOrder::Ymd,
    };
    let quarter_hours = i32::from(offset % 105) - 48;
    let Ok(host) = UtcOffset::from_whole_seconds(quarter_hours * 15 * 60) else {
        return;
    };
    let line = String::from_utf8_lossy(line);
    let Some(Ok(packet)) = dns::parse(&line, order, |_| Some(host)) else {
        return;
    };
    assert!(line.contains("PACKET"));
    if let Ok(at) = packet.at {
        assert_eq!(at.offset(), host);
        assert!((1970..=2999).contains(&at.year()));
    }
    let mut event = json!({});
    packet.add_to(&mut event);
    if let Some(name) = event["dns"]["question"]["name"].as_str() {
        assert!(name.len() <= MAX_NAME_BYTES);
        assert!(name.split('.').all(|label| label.len() <= MAX_LABEL_BYTES));
    }
}

/// A container log line as CRI text, as Docker json-file, and as a kubelet log path.
pub fn container(data: &[u8]) {
    if let Ok(piece) = parse_cri(data) {
        assert!(data.ends_with(&piece.content));
        assert!(piece.content.len() < data.len());
        assert_eq!(
            OffsetDateTime::parse(&piece.time, &Rfc3339).ok(),
            Some(piece.at)
        );
    }
    if let Ok(piece) = parse_docker(data) {
        assert!(piece.content.len() <= data.len());
        assert_eq!(
            OffsetDateTime::parse(&piece.time, &Rfc3339).ok(),
            Some(piece.at)
        );
    }
    let path = String::from_utf8_lossy(data);
    if let Some(fields) = pod_fields(Path::new(path.as_ref())) {
        assert!(path.contains(".log"));
        let strings = ["namespace", "pod", "pod_uid", "container"];
        assert_eq!(fields.len(), strings.len() + 1);
        for key in strings {
            assert!(fields[key].as_str().is_some_and(|s| !s.is_empty()), "{key}");
        }
        assert!(fields["restart"].is_u64());
    }
}

/// A stored file position, and the field names a position may end with.
pub fn position(data: &[u8]) {
    let cursor = Cursor(Bytes::copy_from_slice(data));
    if let Some(position) = decode_position(&cursor) {
        match position.head {
            Some(head) => {
                let again = encode_position(
                    position.offset,
                    head,
                    position.tail,
                    position.rewrites,
                    position.names.as_ref(),
                );
                assert_eq!(
                    again, cursor,
                    "a position encodes to the bytes it came from"
                );
                let _ = head.matches(data);
            }
            None => assert_eq!(data.len(), 8),
        }
    }
    if let Some(names) = Names::decode(data) {
        assert_eq!(names.stored(), Some(data));
    }
}

/// A file's bytes split into lines. The first byte picks the encoding and the second the
/// longest line kept, and the rest is the file.
pub fn lines(data: &[u8]) {
    let [encoding, limit, file @ ..] = data else {
        return;
    };
    let encoding = match encoding % 4 {
        0 => Encoding::Auto,
        1 => Encoding::Utf8,
        2 => Encoding::Utf16Le,
        _ => Encoding::Utf16Be,
    };
    let (text, bom) = Text::settle(encoding, file);
    let skip = usize::try_from(bom).unwrap_or(usize::MAX);
    assert!(
        skip <= file.len(),
        "the byte order mark is longer than the file"
    );
    let body = &file[skip..];
    let unit = text.unit();

    let offset = bom + body.len() as u64;
    let aligned = align(offset, bom, text);
    assert!((bom..=offset).contains(&aligned));
    assert_eq!((aligned - bom) % unit as u64, 0);

    // `take_lines` reads only `text`, `partial`, `consumed` and `skipping`, but a `Tracked`
    // holds an open file.
    let Ok(file) = std::env::current_exe().and_then(File::open) else {
        return;
    };
    let mut tracked = Tracked {
        path: PathBuf::new(),
        real: PathBuf::new(),
        path_text: String::new(),
        pod: None,
        file: Held::new(file),
        text,
        head: Head::of(b""),
        settled_len: 0,
        read_at: body.len() as u64,
        consumed: 0,
        partial: body.to_vec(),
        skipping: false,
        grew_at: Instant::now(),
        padding: 0,
        mark: (0, Head::of(b"")),
        rewrites: 0,
        index: None,
        first: 0,
        pending: None,
        runs: [None, None],
        dropping: [false, false],
        holding: None,
        names: None,
        tail_window: RefCell::default(),
    };
    let max_line_bytes = usize::from(*limit);
    let bound = line_limit(max_line_bytes, unit);
    let lines = take_lines(&mut tracked, max_line_bytes);

    let mut floor = 0;
    for line in &lines {
        assert!(line.bytes.len() <= bound);
        assert!(floor <= line.start && line.start <= line.end);
        floor = line.end;
        assert_eq!(line.bytes.len() % unit, 0);
        assert!(text.find_newline(&line.bytes).is_none());
        assert!(text.decode(&line.bytes).len() <= line.bytes.len() * 3);
    }
    assert_eq!(
        tracked.consumed + tracked.partial.len() as u64,
        body.len() as u64,
        "every byte is consumed or still held"
    );
    assert!(text.find_newline(&tracked.partial).is_none());
    if tracked.skipping {
        assert!(tracked.partial.len() < unit);
    } else {
        assert!(tracked.partial.len() <= bound);
    }
}

/// W3C and CSV lines. The first byte picks the format and the rest is its lines, taken in
/// file order through the header path and then the data path.
pub fn fields(data: &[u8]) {
    let [pick, rest @ ..] = data else {
        return;
    };
    let format = match pick % 3 {
        0 => Format::W3c,
        1 => Format::Csv { columns: None },
        _ => Format::Csv {
            columns: Some(vec!["a".into(), "b".into(), "c".into()]),
        },
    };
    let text = String::from_utf8_lossy(rest);
    if !text.contains('"') {
        // A line end at the end of the text is no part of the last field.
        let line = text.trim_end_matches(['\n', '\r']);
        let plain: Vec<String> = line.split(',').map(str::to_owned).collect();
        assert_eq!(split_csv(&text), Ok(plain));
    }
    let mut names = format.initial_names();
    for (i, line) in text.split('\n').enumerate() {
        if !format.takes_state(line, &mut names, i == 0) {
            let _ = format.fields(line, names.as_ref());
        }
    }
    if let Some(stored) = names.as_ref().and_then(Names::stored) {
        assert!(stored.len() <= MAX_NAMES_BYTES);
        assert_eq!(Names::decode(stored).as_ref(), names.as_ref());
    }
}
