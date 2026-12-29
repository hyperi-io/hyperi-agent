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

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde_json::Value;

pub use crate::file_tail::fuzz::{container, dns, fields, lines, position};

use crate::catalogue::conf::{
    MAX_BLOCK_DEPTH, Node, Unset, documented_default, fold, has_extension, json_settings,
    logical_lines, name_value, natural_key, parse_blocks, resolve, substitute, unquote, words,
    xml_settings, yaml_settings,
};
use crate::checks::live::{Answer, read_answer};
use crate::config::AgentConfig;
use crate::cursor::{from_hex, parse_file, to_hex};
use crate::service_metrics::{self, Dropped, MOST_POINTS, PageFormat};

/// The bytes of the cursor store's file.
pub fn cursor_file(data: &[u8]) {
    if let Some(Ok(cursors)) = parse_file(data) {
        let written: Vec<Value> = serde_json::from_slice(data).unwrap_or_default();
        assert_eq!(written.len(), cursors.len());
        for ((_, cursor, _), entry) in cursors.iter().zip(&written) {
            // serde reads a cursor written as an array of its fields too.
            let hex = entry.get("cursor_hex").or_else(|| entry.get(1));
            let hex = hex.and_then(Value::as_str).unwrap_or_default();
            assert!(hex.eq_ignore_ascii_case(&to_hex(&cursor.0)));
            assert_eq!(from_hex(hex).as_deref(), Some(&cursor.0[..]));
        }
    }
}

/// What a service answers the live test's hello with. The first byte picks where the bytes stop
/// for a first look, and an answer found there is the answer to all of them.
pub fn tls_answer(data: &[u8]) {
    let [pick, rest @ ..] = data else {
        return;
    };
    let whole = read_answer(rest);
    let part = read_answer(rest.get(..usize::from(*pick)).unwrap_or(rest));
    if !matches!(part, Ok(Answer::Unfinished)) {
        assert_eq!(part, whole);
    }
}

/// A service's status page, which the helper reads and sends on to the agent. The first byte
/// picks the kind of page. Gives how many points the page has.
pub fn status_page(data: &[u8]) -> usize {
    let [pick, rest @ ..] = data else {
        return 0;
    };
    let format = match pick % 3 {
        0 => PageFormat::StubStatus,
        1 => PageFormat::ServerStatus,
        _ => PageFormat::Prometheus,
    };
    let text = String::from_utf8_lossy(rest);
    let mut dropped = Dropped::default();
    let Ok(mut points) = service_metrics::parse(format, &text, &mut dropped) else {
        return 0;
    };
    service_metrics::fit(&mut points, MOST_POINTS, &mut dropped);
    let sent: Vec<usize> = points.iter().map(|family| family.points.len()).collect();
    let all = sent.iter().sum();
    assert!(all <= MOST_POINTS);
    let answer = service_metrics::Answer {
        target: 0,
        points: Ok(points),
        dropped: BTreeMap::new(),
        lacks: None,
        page: 0,
        age_ms: 0,
    };
    let line = service_metrics::line(answer).unwrap_or_default();
    let read: Option<service_metrics::Answer> = serde_json::from_slice(&line).ok();
    assert!(line.ends_with(b"\n") && read.is_some());
    // One too long for a line is an error in its place.
    if let Some(Ok(points)) = read.map(|answer| answer.points) {
        assert!(points.iter().map(|family| family.points.len()).eq(sent));
    }
    all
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
    let _ = json_settings(&text);
    let _ = yaml_settings(&text, "service.yaml");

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
        let is_known = |name: &str| !name.is_empty() && name.len().is_multiple_of(2);
        let known = |name: &str| is_known(name).then(|| name.to_owned());
        for unset in [Unset::Keep, Unset::Empty, Unset::Fail] {
            let _ = substitute(&line, &known, unset);
        }
        let path = resolve(Path::new("/etc/service"), &line);
        assert!(
            path.components()
                .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
        );
    }
    let tag_of = |line: &str| -> Option<String> {
        let tag = line.trim_start_matches('#').trim().strip_prefix("TAG:")?;
        Some(tag.trim().to_owned())
    };
    for tag in text.lines().filter_map(tag_of).take(8) {
        if let Some(default) = documented_default(&text, &tag) {
            assert!(default == default.trim() && text.contains(&default));
        }
    }
}

/// How many levels of blocks `nodes` holds.
fn depth(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|node| 1 + depth(&node.children))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_written_either_way_serde_reads_is_no_fault() {
        for entry in [
            r#"{"stream":"s","cursor_hex":"01","format":1,"seq":0}"#,
            r#"["s","01",1,0]"#,
        ] {
            let file = format!("[{entry}]");
            let read = parse_file(file.as_bytes());
            assert!(read.is_some_and(|read| read.is_ok()), "{file}");
            cursor_file(file.as_bytes());
        }
    }

    #[test]
    fn a_config_seed_named_for_a_check_gets_as_far_as_that_check() {
        for (seed, text, problem) in [
            (
                "bad_regex",
                include_str!("../../../fuzz/seeds/config/bad_regex.yaml"),
                "exclude",
            ),
            (
                "duplicate_names",
                include_str!("../../../fuzz/seeds/config/duplicate_names.yaml"),
                "used twice",
            ),
        ] {
            let profile = scalo::yaml::Profile::Config;
            let read = scalo::yaml::from_str_reporting::<AgentConfig>(text, "agent.yaml", profile);
            let refused = read
                .unwrap()
                .value
                .validate("agent.yaml")
                .unwrap_err()
                .to_string();
            assert!(refused.contains(problem), "{seed}: {refused}");
        }
    }
}
