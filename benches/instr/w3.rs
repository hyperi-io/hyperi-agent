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
//! - `label_b64`: the built-in ATT&CK rules instead, which find nothing in these lines.

use std::sync::Arc;

use agent_core::attack::Labeller;
use agent_core::config::{FilterActionSection, FilterSection};
use agent_core::filter::RecordFilter;
use bench_harness::{Arm, BatchIteration};

use crate::arms::arm;
use crate::digests::{KEPT, MASKED, MESSAGES};
use crate::records::{copy, digest, records};

fn filter(rule: &FilterSection) -> BatchIteration {
    let rules = std::slice::from_ref(rule);
    judge(RecordFilter::new(rules, false, Arc::new(|| {})).expect("the rule compiles"))
}

fn label() -> BatchIteration {
    let labeller = Arc::new(Labeller::new(&[], false).expect("the built-in rules load"));
    let filter = RecordFilter::with_labels(&[], false, Arc::new(|| {}), None, Some(labeller));
    judge(filter.expect("the filter builds"))
}

/// `filter` over the batch. Every record is judged, so every one counts, kept or dropped.
fn judge(filter: Option<Arc<RecordFilter>>) -> BatchIteration {
    let filter = filter.expect("the filter has something to do");
    let batch = records();
    Box::new(move |_| {
        let mut copy = batch.clone();
        let judged = copy.len() as u64;
        copy.retain_mut(|record| filter.apply(record));
        (digest(&copy), judged)
    })
}

/// W3's arms.
pub fn arms() -> Vec<Arm> {
    vec![
        arm("W3", "copy_b64", MESSAGES, copy),
        arm("W3", "drop_b64", KEPT, || {
            filter(&FilterSection::drop(r#"event.level == "debug""#))
        }),
        arm("W3", "mask_b64", MASKED, || {
            filter(&FilterSection {
                action: FilterActionSection::Mask,
                field: Some("event.message".into()),
                pattern: Some("request_id=[0-9a-f]+".into()),
                replace: Some("request_id=***".into()),
                ..FilterSection::drop(r#"source.name == "logs""#)
            })
        }),
        arm("W3", "label_b64", MESSAGES, label),
    ]
}
