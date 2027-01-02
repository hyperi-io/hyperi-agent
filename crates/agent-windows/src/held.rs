// Project:   hyperi-agent
// File:      crates/agent-windows/src/held.rs
// Purpose:   Whether each log the sources read holds a day of events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether each log the sources read holds a day of events.
//!
//! Windows writes over the oldest events of a full log, so an agent stopped for longer than the log
//! holds loses some.

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// How far back a log has to go: a host is seldom left with its agent stopped for longer.
const LEAST: Duration = Duration::days(1);
/// The size `wevtutil` is told is a multiple of this.
const MIB: u64 = 1 << 20;
/// The largest log Microsoft advises.
const MOST: u64 = 4096 * MIB;
/// How far a full log's file may be under its limit: a chunk and the file's header.
const SLACK: u64 = 2 * 65_536;

/// The logs read by `chosen` that hold less than [`LEAST`], one line each.
#[cfg(windows)]
#[must_use]
pub fn gaps(chosen: &[&agent_core::config::SourceSection]) -> Vec<String> {
    let now = OffsetDateTime::now_utc();
    let short = |channel: &String| {
        let file = crate::ffi::log_file(channel).ok()?;
        let size = crate::ffi::max_size(channel).ok()?;
        if !loses(file.oldest, file.bytes, size) {
            return None;
        }
        let query = crate::query::from_xpath(channel, None).xml;
        let oldest = crate::ffi::oldest(&query, 1).ok()?;
        let event = crate::event::parse(oldest.first()?).ok()?;
        gap(channel, &event.time_created, size, now)
    };
    channels(chosen).iter().filter_map(short).collect()
}

/// Each channel `chosen` reads, once.
#[cfg(windows)]
fn channels(chosen: &[&agent_core::config::SourceSection]) -> Vec<String> {
    let mut channels: Vec<String> = Vec::new();
    for section in chosen {
        let agent_core::config::SourceSection::WindowsEventLog(log) = section else {
            continue;
        };
        let list = log.query_list_text.clone();
        let list = list.or_else(|| crate::read_query_list(log.query_list.as_ref()?).ok());
        let queries = list.and_then(|list| crate::query::from_query_list(&list).ok());
        let named = queries.into_iter().flatten().map(|query| query.channel);
        for channel in named.chain(log.channel.clone()) {
            let is_same = |one: &String| one.eq_ignore_ascii_case(&channel);
            if !channels.iter().any(is_same) {
                channels.push(channel);
            }
        }
    }
    channels
}

/// Whether a log of `bytes` with a limit of `size` writes over events, its oldest being number
/// `oldest`. One with room left was cleared or made larger since it last did.
const fn loses(oldest: u64, bytes: u64, size: u64) -> bool {
    oldest > 1 && bytes.saturating_add(SLACK) >= size
}

/// What is said of `channel`, whose log is full at `size` bytes with its oldest event written at
/// `written`.
fn gap(channel: &str, written: &str, size: u64, now: OffsetDateTime) -> Option<String> {
    let held = now - OffsetDateTime::parse(written, &Rfc3339).ok()?;
    if held.is_negative() || held >= LEAST {
        return None;
    }
    let secs = u64::try_from(held.whole_seconds()).ok()?.max(1);
    let day = u64::try_from(LEAST.whole_seconds()).ok()?;
    let wanted = size.saturating_mul(day).div_ceil(secs);
    let given = wanted.min(MOST).next_multiple_of(MIB);
    let more = if size >= given {
        String::new()
    } else {
        let short = if wanted > MOST {
            let most = MOST.saturating_mul(secs) / size.max(1);
            format!(", which holds about {}", span(most))
        } else {
            String::new()
        };
        format!(": raise its size with `wevtutil sl \"{channel}\" /ms:{given}`{short}")
    };
    Some(format!(
        "the {channel} log holds the last {} of events, so the agent loses some when it is \
         stopped for longer{more}",
        span(secs)
    ))
}

fn span(secs: u64) -> String {
    match secs / 60 {
        0 => format!("{secs} s"),
        minutes @ 1..120 => format!("{minutes} min"),
        minutes => format!("{} h", minutes / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_log_that_holds_less_than_a_day_is_named() {
        let now = OffsetDateTime::parse("2026-12-31T12:00:00Z", &Rfc3339).unwrap();
        // (its oldest event's time, its size in MiB, what is said of it)
        for (written, size, want) in [
            ("2026-12-31T06:00:00.1234567Z", 20, Some("the last 5 h")),
            ("2026-12-31T06:00:00Z", 20, Some("/ms:83886080`")),
            ("2026-12-31T11:15:00Z", 20, Some("the last 45 min")),
            (
                "2026-12-31T11:59:59Z",
                20,
                Some("/ms:4294967296`, which holds about 3 min"),
            ),
            ("2026-12-31T06:00:00Z", 4096, Some("stopped for longer")),
            ("2026-12-30T12:00:00Z", 20, None),
            ("2026-12-31T12:30:00Z", 20, None),
            ("", 20, None),
        ] {
            let said = gap("Security", written, size * MIB, now);
            match want {
                Some(want) => {
                    let said = said.unwrap();
                    assert!(said.contains(want), "{said}");
                    assert_eq!(said.contains("wevtutil"), size < 4096, "{said}");
                }
                None => assert_eq!(said, None, "{written}"),
            }
        }
    }

    #[test]
    fn a_log_with_room_or_its_first_event_loses_none() {
        for (oldest, bytes, want) in [
            (1314, 20 * MIB, true),
            (1314, 20 * MIB - 65_536, true),
            (1314, 5 * MIB, false),
            (1, 20 * MIB, false),
        ] {
            assert_eq!(loses(oldest, bytes, 20 * MIB), want, "{oldest} {bytes}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn each_log_is_looked_at_once() {
        let source = |channel: &str| {
            let json =
                serde_json::json!({ "type": "windows_event_log", "name": "w", "channel": channel });
            serde_json::from_value::<agent_core::config::SourceSection>(json).unwrap()
        };
        let sources = ["System", "system", "No-Such-Log/Operational"].map(source);
        let sources: Vec<_> = sources.iter().collect();
        assert_eq!(channels(&sources), ["System", "No-Such-Log/Operational"]);
        assert!(gaps(&sources).len() <= 1);
        assert!(crate::ffi::max_size("System").unwrap() >= MIB);
        let file = crate::ffi::log_file("System").unwrap();
        assert!(file.oldest >= 1 && file.bytes >= 65_536, "{file:?}");
        assert!(crate::ffi::log_file("No-Such-Log/Operational").is_err());
    }
}
