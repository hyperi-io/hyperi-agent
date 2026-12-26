// Project:   hyperi-agent
// File:      crates/agent-macos/src/audit_spool/fuzz.rs
// Purpose:   Fuzzing entry point for the audit spool's lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The entry point the cargo-fuzz target in `fuzz/` and the seed replay test share, so both
//! check the same things.

use super::parse_line;

/// A segment of the audit spool, one event a line.
pub fn spool(data: &[u8]) {
    const MARK: &[u8] = b"\xEF\xBB\xBF";
    for line in data.split(|&b| b == b'\n') {
        let read = parse_line(line);
        assert!(read.as_ref().map_or(true, serde_json::Value::is_object));
        if !line.starts_with(MARK) {
            assert_eq!(parse_line(&[MARK, line].concat()), read);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spool_seed_passes_the_fuzz_target() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/spool");
        let seeds: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
        assert!(!seeds.is_empty(), "spool has no seeds");
        for seed in seeds {
            spool(&std::fs::read(seed.unwrap().path()).unwrap());
        }
    }
}
