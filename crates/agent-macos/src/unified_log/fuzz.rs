// Project:   hyperi-agent
// File:      crates/agent-macos/src/unified_log/fuzz.rs
// Purpose:   Fuzzing entry point for the unified log's lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The entry point the cargo-fuzz target in `fuzz/` and the seed replay test share, so both
//! check the same things.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::parse_entry;

/// What `log --style ndjson` prints, one entry a line.
pub fn unified_log(data: &[u8]) {
    for line in data.split(|&b| b == b'\n') {
        if let Ok(Some(entry)) = parse_entry(line, "fuzz") {
            assert_eq!(entry.event["host"], "fuzz");
            let time = entry.event["time"].as_str().unwrap_or_default();
            assert_eq!(OffsetDateTime::parse(time, &Rfc3339).ok(), Some(entry.time));
            assert_eq!(entry.place.len(), 5);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_unified_log_seed_passes_the_fuzz_target() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/unified_log");
        let seeds: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
        assert!(!seeds.is_empty(), "unified_log has no seeds");
        for seed in seeds {
            unified_log(&std::fs::read(seed.unwrap().path()).unwrap());
        }
    }
}
