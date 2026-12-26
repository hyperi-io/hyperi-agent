// Project:   hyperi-agent
// File:      crates/agent-linux/src/journald/fuzz.rs
// Purpose:   Fuzzing entry point for the journal's entries
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The entry point the cargo-fuzz target in `fuzz/` and the seed replay test share, so both
//! check the same things.

use super::{first_entry_is, parse_entry, upstream_loss};

/// What `journalctl -o json` prints, one entry a line.
pub fn journal(data: &[u8]) {
    for line in data.split(|&b| b == b'\n') {
        if let Ok(entry) = parse_entry(line) {
            assert!(!entry.cursor.is_empty() && entry.event.is_object());
            assert_eq!(entry.event["__CURSOR"], entry.cursor);
            assert!(first_entry_is(line, &entry.cursor));
            let _ = upstream_loss(&entry.event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_journal_seed_passes_the_fuzz_target() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/journal");
        let seeds: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
        assert!(!seeds.is_empty(), "journal has no seeds");
        for seed in seeds {
            journal(&std::fs::read(seed.unwrap().path()).unwrap());
        }
    }
}
