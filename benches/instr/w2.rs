// Project:   hyperi-agent
// File:      benches/instr/w2.rs
// Purpose:   W2, the scrub each source runs by default
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! - `copy_b64`: the batch cloned, the control arm and the first step of the others.
//! - `secrets_b64`: then the scrub with `pii: false`.
//! - `default_b64`: then the scrub as it ships, secrets and personal data.

use std::sync::Arc;

use agent_core::config::{ScrubModeSection, ScrubSection};
use agent_core::filter::{RecordFilter, Scrubbing};
use agent_core::scrub::Scrubbers;
use bench_harness::{Arm, BatchIteration};

use crate::arms::arm;
use crate::digests::{MESSAGES, SCRUBBED, SECRETS};
use crate::records::{copy, digest, lines, message, records};

/// The scrub `section` sets, whose output is the file `want` line for line.
fn scrub(section: &ScrubSection, want: &str) -> BatchIteration {
    let scrubbers = Scrubbers::new(section, None, Arc::default()).expect("the scrubbers build");
    let scrubbing = Scrubbing {
        scrubbers: Arc::new(scrubbers),
        fallback: Some(ScrubModeSection::Enforce),
    };
    let filter = RecordFilter::with_scrubbing(&[], false, Arc::new(|| {}), Some(scrubbing))
        .expect("the filter builds")
        .expect("the scrub is on");
    let batch = records();
    let run = move || {
        let mut copy = batch.clone();
        for record in &mut copy {
            filter.apply(record);
        }
        copy
    };
    for (got, want) in run().iter().zip(lines(want)) {
        assert_eq!(
            String::from_utf8_lossy(message(got)),
            String::from_utf8_lossy(&want)
        );
    }
    Box::new(move |_| {
        let scrubbed = run();
        (digest(&scrubbed), scrubbed.len() as u64)
    })
}

/// W2's arms.
pub fn arms() -> Vec<Arm> {
    vec![
        arm("W2", "copy_b64", MESSAGES, copy),
        arm("W2", "secrets_b64", SECRETS, || {
            let mut section = ScrubSection::default();
            section.pii = false;
            scrub(&section, "secrets.txt")
        }),
        arm("W2", "default_b64", SCRUBBED, || {
            scrub(&ScrubSection::default(), "scrubbed.txt")
        }),
    ]
}
