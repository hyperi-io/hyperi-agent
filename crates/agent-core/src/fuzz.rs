// Project:   hyperi-agent
// File:      crates/agent-core/src/fuzz.rs
// Purpose:   Fuzzing entry points for the core's parsers of untrusted input
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Entry points that feed bytes to the core's parsers and assert what each promises. The
//! cargo-fuzz targets in `fuzz/` and the seed replay test call these, so both check the same
//! things. Where an entry takes settings, a byte at the front of the input picks them.

use std::path::{Component, Path};

use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

pub use crate::file_tail::fuzz::{container, dns, fields, lines, position};

use crate::catalogue::conf::{
    MAX_BLOCK_DEPTH, Node, Unset, documented_default, fold, has_extension, logical_lines,
    name_value, natural_key, parse_blocks, resolve, substitute, unquote, words, xml_settings,
};
use crate::config::AgentConfig;
use crate::cursor::{from_hex, parse_file, to_hex};
use crate::http_sink::retry_after as parse_retry_after;

/// The bytes of the cursor store's file.
pub fn cursor_file(data: &[u8]) {
    if let Some(Ok(cursors)) = parse_file(data) {
        for (_, cursor, _) in cursors {
            assert_eq!(from_hex(&to_hex(&cursor.0)).as_deref(), Some(&cursor.0[..]));
        }
    }
}

/// A config file, read as the agent reads it and then checked.
pub fn config(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let loaded = scalo::yaml::from_str_reporting::<AgentConfig>(
        &text,
        "agent.yaml",
        scalo::yaml::Profile::Config,
    );
    if let Ok(loaded) = loaded
        && loaded.unknown_keys.is_empty()
    {
        let _ = loaded.value.validate("agent.yaml");
    }
}

/// A service definition.
pub fn definition(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = crate::catalogue::parse(&text, "definition.yaml");
}

/// A service's config file, read by each text helper the catalogue has. The first byte picks
/// whether `//` and `/* */` start comments in a brace format.
pub fn conf(data: &[u8]) {
    let [pick, rest @ ..] = data else {
        return;
    };
    let text = String::from_utf8_lossy(rest);

    if let Ok(nodes) = parse_blocks(&text, pick % 2 == 1) {
        assert!(depth(&nodes) <= MAX_BLOCK_DEPTH + 1);
    }
    let _ = xml_settings(&text);

    for line in logical_lines(&text, "#;") {
        assert!(!line.is_empty() && line == line.trim());
        let split = words(&line);
        assert!(split.iter().map(String::len).sum::<usize>() <= line.len());
        if let Some((name, value)) = name_value(&line) {
            assert!(name == name.trim() && value.len() <= line.len());
        }
        assert!(unquote(&line).len() <= line.len());
        let _ = natural_key(&line);
        assert!(!fold(&line).contains([' ', '-', '_']));
        let _ = has_extension(&line, "conf");
        let known = |name: &str| name.len().is_multiple_of(2).then(|| name.to_owned());
        for unset in [Unset::Keep, Unset::Empty, Unset::Fail] {
            let _ = substitute(&line, &known, unset);
        }
        let path = resolve(Path::new("/etc/service"), &line);
        assert!(
            path.components()
                .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
        );
    }
    let tag = text.split_whitespace().next().unwrap_or_default();
    let _ = documented_default(&text, tag);
}

/// How many levels of blocks `nodes` holds.
fn depth(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|node| 1 + depth(&node.children))
        .max()
        .unwrap_or(0)
}

/// The value of a `Retry-After` header.
pub fn retry_after(data: &[u8]) {
    let Ok(value) = HeaderValue::from_bytes(data) else {
        return;
    };
    let mut headers = HeaderMap::new();
    headers.insert(RETRY_AFTER, value);
    if let Some(wait) = parse_retry_after(&headers) {
        let text = String::from_utf8_lossy(data);
        assert_eq!(text.trim().parse::<u64>().ok(), Some(wait.as_secs()));
        assert_eq!(wait.subsec_nanos(), 0);
    }
}
