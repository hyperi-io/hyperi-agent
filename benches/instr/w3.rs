// Project:   hyperi-agent
// File:      benches/instr/w3.rs
// Purpose:   W3, the filter rules a config adds
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! - `copy_b64`: the batch cloned, the control arm and the first step of the others.
//! - `drop_b64`: then one drop rule on the level.
//! - `mask_b64`: one mask rule on the message instead, an A/B against `drop_b64`.

use std::sync::Arc;

use agent_core::config::{FilterActionSection, FilterSection};
use agent_core::filter::RecordFilter;
use bench_harness::BatchIteration;

use crate::arms::Row;
use crate::digests::{KEPT, MASKED, MESSAGES};
use crate::records::{B, check, copy, digest, records};

/// `rule` over the batch. Every record is judged, so every one counts, kept or dropped.
fn filter(rule: &FilterSection, want: &str) -> BatchIteration {
    let filter = RecordFilter::new(std::slice::from_ref(rule), false, Arc::new(|| {}))
        .expect("the rule compiles")
        .expect("there is a rule");
    let batch = records();
    let run = move || {
        let mut copy = batch.clone();
        copy.retain_mut(|record| filter.apply(record));
        copy
    };
    check(&run(), want);
    Box::new(move |_| (digest(&run()), B as u64))
}

/// W3's arms.
pub fn rows() -> Vec<Row> {
    vec![
        Row::new("W3", "copy_b64", MESSAGES, copy),
        Row::new("W3", "drop_b64", KEPT, || {
            filter(
                &FilterSection::drop(r#"event.level == "debug""#),
                "kept.txt",
            )
        }),
        Row::new("W3", "mask_b64", MASKED, || {
            let rule = FilterSection {
                action: FilterActionSection::Mask,
                field: Some("event.message".into()),
                pattern: Some("request_id=[0-9a-f]+".into()),
                replace: Some("request_id=***".into()),
                ..FilterSection::drop(r#"source.name == "logs""#)
            };
            filter(&rule, "masked.txt")
        }),
    ]
}
